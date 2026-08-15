import { fail, renderBytes } from './errors.js';
import { computeLayout, type FrameLayout } from './frame.js';
import { requireSuite, type SuiteName, type SuiteSpec } from './suites.js';

export interface KeyEntry {
  /**
   * The id written into every frame sealed with this key.
   *
   * Printable ASCII, and the same byte length as every other id in the
   * keyring, because the frame carries no length field to tell a reader
   * where the id ends.
   */
  readonly id: string;
  /** Raw key bytes, exactly as long as the suite requires. */
  readonly key: Uint8Array;
}

export interface FramePinConfig {
  readonly suite: SuiteName;
  readonly keys: readonly KeyEntry[];
  /** Written into the frame and compared on open. Defaults to 1. */
  readonly formatVersion?: number;
  /** Defaults to the suite's standard nonce length, which is 12 for all three suites. */
  readonly ivLength?: number;
  /** Defaults to the suite's full tag length, which is 16 for all three suites. */
  readonly tagLength?: number;
  /**
   * Required before `tagLength` may be set below the suite's full length.
   *
   * Truncating a tag is a security decision (it trades forgery resistance
   * for bytes on the wire), not a formatting one, so it cannot be reached
   * by setting a number. Even with this set, tags below 96 bits are
   * refused outright: see `suites.ts`.
   */
  readonly allowTruncatedTag?: boolean;
  /** Pins the key id width explicitly. Derived from the keyring when omitted. */
  readonly keyIdLength?: number;
  /**
   * The number of frames one key may seal in this process before sealing
   * refuses.
   *
   * The default is 2^32. With a random 96 bit nonce, the chance that two
   * of N messages share a nonce passes 2^-32 at roughly N = 2^32, and a
   * repeated nonce under one GCM key does not merely repeat keystream: it
   * exposes the GHASH authentication subkey, after which tags can be
   * forged for arbitrary messages.
   */
  readonly maxSealsPerKey?: number;
}

/** The pinned parameters, exposed so a caller can log or assert on them. */
export interface PinnedPolicy {
  readonly suite: SuiteName;
  readonly suiteId: number;
  readonly formatVersion: number;
  readonly ivLength: number;
  readonly tagLength: number;
  readonly keyIdLength: number;
  readonly maxSealsPerKey: number;
  readonly keyIds: readonly string[];
}

export interface ResolvedPolicy {
  readonly policy: PinnedPolicy;
  readonly suite: SuiteSpec;
  readonly layout: FrameLayout;
  /** id to key bytes. */
  readonly keys: ReadonlyMap<string, Buffer>;
  /** id to the exact bytes written into the header. */
  readonly keyIdBytes: ReadonlyMap<string, Buffer>;
  /** lowercase hex of the header bytes, to the id, for lookups on open. */
  readonly keyIdByHex: ReadonlyMap<string, string>;
}

const MAX_KEY_ID_LENGTH = 64;

function requireInteger(value: number, label: string, min: number, max: number): number {
  if (!Number.isInteger(value) || value < min || value > max) {
    fail(
      'badPolicy',
      `${label} must be an integer between ${min} and ${max}, but it was ` +
        `${JSON.stringify(value)}. This value is pinned into the frame layout, so an ` +
        `approximate or fractional one has no meaning here.`,
    );
  }
  return value;
}

function validateKeyId(id: string, seen: Set<string>): Buffer {
  if (typeof id !== 'string' || id.length === 0) {
    fail(
      'badPolicy',
      `Every key needs a non empty string id, because the id is written into each frame ` +
        `and is how the opener finds the key again. Received ${JSON.stringify(id)}.`,
    );
  }
  if (seen.has(id)) {
    fail(
      'badPolicy',
      `The key id ${JSON.stringify(id)} appears twice in the keyring. Two keys under one ` +
        `id cannot both be the answer when a frame names it, and picking either one ` +
        `silently would make some frames fail to open for reasons nobody could trace.`,
    );
  }

  const bytes = Buffer.from(id, 'utf8');
  for (const byte of bytes) {
    if (byte < 0x21 || byte > 0x7e) {
      fail(
        'badPolicy',
        `The key id ${JSON.stringify(id)} contains a byte outside printable ASCII. Key ` +
          `ids are compared byte for byte after travelling inside the frame, and text ` +
          `outside ASCII does not survive that reliably: the same id written in NFC in ` +
          `one service and NFD in another is two different byte strings and two ` +
          `different lookups. Use letters, digits and punctuation only.`,
      );
    }
  }
  return bytes;
}

function isAllZero(bytes: Uint8Array): boolean {
  let accumulator = 0;
  for (const byte of bytes) accumulator |= byte;
  return accumulator === 0;
}

export function resolveConfig(config: FramePinConfig): ResolvedPolicy {
  if (typeof config !== 'object' || config === null) {
    fail('badPolicy', 'createFramePin needs a configuration object naming a suite and a keyring.');
  }

  const suite = requireSuite(config.suite);
  const formatVersion = requireInteger(config.formatVersion ?? 1, 'formatVersion', 0, 255);

  const ivLength = config.ivLength ?? suite.defaultIvLength;
  if (!suite.ivLengths.includes(ivLength)) {
    fail(
      'badPolicy',
      `An IV length of ${JSON.stringify(ivLength)} is not permitted for ${suite.name}. ` +
        `Permitted lengths are ${suite.ivLengths.join(', ')} and the default is ` +
        `${suite.defaultIvLength}. Node's cipher factory would accept almost any length ` +
        `here, including one byte, which is precisely why this module checks instead of ` +
        `passing the number through: a 1 byte nonce gives 256 distinct values and ` +
        `guarantees reuse, and a reused nonce under one key breaks confidentiality and ` +
        `authenticity together.`,
    );
  }

  const tagLength = config.tagLength ?? suite.fullTagLength;
  if (!suite.tagLengths.includes(tagLength)) {
    fail(
      'badPolicy',
      `A tag length of ${JSON.stringify(tagLength)} is not permitted for ${suite.name}. ` +
        `Permitted lengths are ${suite.tagLengths.join(', ')}. Node will accept 4 and 8 ` +
        `byte GCM tags with only a deprecation warning, and this module will not, ` +
        `because a 4 byte tag means one forgery attempt in four billion succeeds and an ` +
        `attacker who can retry has hours of work, not centuries.`,
    );
  }
  if (tagLength < suite.fullTagLength && config.allowTruncatedTag !== true) {
    fail(
      'badPolicy',
      `A tag length of ${tagLength} bytes truncates the ${suite.fullTagLength} byte tag ` +
        `${suite.name} produces, which lowers forgery resistance from 2^${suite.fullTagLength * 8} ` +
        `to 2^${tagLength * 8}. That is a security tradeoff rather than a formatting ` +
        `choice, so set allowTruncatedTag: true alongside it to record that the tradeoff ` +
        `was deliberate, or leave tagLength unset to get the full tag.`,
    );
  }

  const keys = config.keys;
  if (!Array.isArray(keys) || keys.length === 0) {
    fail(
      'badPolicy',
      `The keyring is empty. There is no useful default key: a module that invented one ` +
        `would encrypt real data under a value nobody chose. Pass at least one ` +
        `{ id, key } entry with ${suite.keyLength} bytes of key material.`,
    );
  }

  const seenIds = new Set<string>();
  const keyMap = new Map<string, Buffer>();
  const keyIdBytesMap = new Map<string, Buffer>();
  const keyIdByHex = new Map<string, string>();
  let derivedKeyIdLength = config.keyIdLength;
  if (derivedKeyIdLength !== undefined) {
    requireInteger(derivedKeyIdLength, 'keyIdLength', 1, MAX_KEY_ID_LENGTH);
  }

  for (const entry of keys) {
    if (typeof entry !== 'object' || entry === null) {
      fail('badPolicy', `Every keyring entry must be an object of the shape { id, key }.`);
    }
    const idBytes = validateKeyId(entry.id, seenIds);
    seenIds.add(entry.id);

    if (derivedKeyIdLength === undefined) {
      derivedKeyIdLength = idBytes.length;
      if (derivedKeyIdLength > MAX_KEY_ID_LENGTH) {
        fail(
          'badPolicy',
          `The key id ${JSON.stringify(entry.id)} is ${idBytes.length} bytes, and key ids ` +
            `are capped at ${MAX_KEY_ID_LENGTH} because every byte of the id is carried ` +
            `by every frame.`,
        );
      }
    } else if (idBytes.length !== derivedKeyIdLength) {
      fail(
        'badPolicy',
        `The key id ${JSON.stringify(entry.id)} is ${idBytes.length} bytes but this ` +
          `keyring is pinned to ${derivedKeyIdLength} byte ids. Ids must all be the same ` +
          `width because the frame carries no length field to say where the id ends: ` +
          `every boundary in a frame is fixed by policy, which is what stops a rewritten ` +
          `length from moving the IV or the tag. Pad the ids to a common width, or set ` +
          `keyIdLength explicitly and make them all match it.`,
      );
    }

    const material = entry.key;
    if (!(material instanceof Uint8Array)) {
      fail(
        'badPolicy',
        `The key for id ${JSON.stringify(entry.id)} must be a Uint8Array of raw bytes. A ` +
          `string is refused because it is ambiguous: "0a0b" is four ASCII bytes or two ` +
          `hex bytes depending on who is reading, and getting that wrong silently ` +
          `weakens the key. Decode it yourself with Buffer.from(value, 'hex') or ` +
          `Buffer.from(value, 'base64').`,
      );
    }
    if (material.length !== suite.keyLength) {
      fail(
        'badPolicy',
        `The key for id ${JSON.stringify(entry.id)} is ${material.length} bytes and ` +
          `${suite.name} needs exactly ${suite.keyLength}. Node would reject this too, ` +
          `but only at the first seal, which may be long after startup.`,
      );
    }
    if (isAllZero(material)) {
      fail(
        'badPolicy',
        `The key for id ${JSON.stringify(entry.id)} is entirely zero bytes. Random key ` +
          `material is never all zeroes, so this is an uninitialised Buffer.alloc, an ` +
          `environment variable that resolved to nothing, or a placeholder that reached ` +
          `production. Generate real material with crypto.randomBytes(${suite.keyLength}).`,
      );
    }

    keyMap.set(entry.id, Buffer.from(material));
    keyIdBytesMap.set(entry.id, idBytes);
    keyIdByHex.set(idBytes.toString('hex'), entry.id);
  }

  const keyIdLength = derivedKeyIdLength ?? 0;
  if (keyIdLength === 0) {
    fail('internal', 'The key id width was not resolved. This is a bug in aead-frame-pin.');
  }

  const maxSealsPerKey = config.maxSealsPerKey ?? 2 ** 32;
  if (!Number.isInteger(maxSealsPerKey) || maxSealsPerKey < 1) {
    fail(
      'badPolicy',
      `maxSealsPerKey must be a positive integer, but it was ` +
        `${JSON.stringify(config.maxSealsPerKey)}. It caps how many frames one key may ` +
        `seal before nonce collision stops being negligible, so zero or a fraction has ` +
        `no meaning. Omit it to accept the default of 2^32.`,
    );
  }

  const policy: PinnedPolicy = Object.freeze({
    suite: suite.name,
    suiteId: suite.id,
    formatVersion,
    ivLength,
    tagLength,
    keyIdLength,
    maxSealsPerKey,
    keyIds: Object.freeze([...keyMap.keys()]),
  });

  return Object.freeze({
    policy,
    suite,
    layout: computeLayout(keyIdLength, ivLength, tagLength),
    keys: keyMap,
    keyIdBytes: keyIdBytesMap,
    keyIdByHex,
  });
}

/**
 * Resolves the key id carried by a frame.
 *
 * Lookup is by hex of the raw bytes rather than by decoding them to a
 * string first. A forged frame can put any byte sequence in the id field,
 * and decoding arbitrary bytes as UTF-8 replaces invalid sequences with
 * U+FFFD, which maps many distinct byte strings onto one string and could
 * therefore make an id resolve that was never configured.
 */
export function resolveKeyId(resolved: ResolvedPolicy, keyIdBytes: Buffer): string {
  const id = resolved.keyIdByHex.get(keyIdBytes.toString('hex'));
  if (id === undefined) {
    fail(
      'unknownKey',
      `The frame names key id ${renderBytes(keyIdBytes)}, which is not in this keyring. ` +
        `The configured ids are ${resolved.policy.keyIds.map((k) => JSON.stringify(k)).join(', ')}. ` +
        `Opening is refused rather than falling back to another key, even when the ` +
        `keyring holds exactly one: a fallback would mean the frame opened under a key ` +
        `it was never sealed with, and the caller would have no way to tell.`,
    );
  }
  return id;
}
