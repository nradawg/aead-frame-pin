import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';

import { buildAad, type Aad } from './aad.js';
import { AeadFrameError, fail, renderBytes } from './errors.js';
import {
  FRAME_MAGIC,
  MAGIC_OFFSET,
  SUITE_OFFSET,
  VERSION_OFFSET,
  asBuffer,
  parseHeader,
  writeHeader,
  type FrameLayout,
} from './frame.js';
import { resolveKeyId, type PinnedPolicy, type ResolvedPolicy } from './policy.js';
import { suiteById, type SuiteName, type SuiteSpec } from './suites.js';

/**
 * The `authTagLength` option is what makes the tag length pinned rather
 * than negotiated, so both factories are wrapped here to guarantee no
 * call site can forget it. The branch exists only because the option
 * lives on a different overload for each cipher family.
 */
function makeCipher(suite: SuiteSpec, key: Buffer, iv: Buffer, authTagLength: number) {
  if (suite.nodeCipher === 'chacha20-poly1305') {
    return createCipheriv(suite.nodeCipher, key, iv, { authTagLength });
  }
  return createCipheriv(suite.nodeCipher, key, iv, { authTagLength });
}

function makeDecipher(suite: SuiteSpec, key: Buffer, iv: Buffer, authTagLength: number) {
  if (suite.nodeCipher === 'chacha20-poly1305') {
    return createDecipheriv(suite.nodeCipher, key, iv, { authTagLength });
  }
  return createDecipheriv(suite.nodeCipher, key, iv, { authTagLength });
}

export interface SealInput {
  /** Which key to seal under. Chosen by the caller, never by a message. */
  readonly keyId: string;
  readonly plaintext: Uint8Array;
  /** Bound into the tag alongside the header. The opener must supply the same value. */
  readonly aad?: Aad;
  /**
   * An explicit nonce, for deterministic tests or a counter based nonce
   * scheme. Must be exactly the pinned IV length. Omit it to get one from
   * `crypto.randomBytes`.
   */
  readonly iv?: Uint8Array;
}

export interface OpenOptions {
  readonly aad?: Aad;
}

export interface OpenResult {
  readonly plaintext: Buffer;
  /**
   * The key id the frame was sealed under.
   *
   * Safe to route on, because it is covered by the authentication tag:
   * the header bytes carrying it are associated data, so a frame whose id
   * was rewritten does not open at all.
   */
  readonly keyId: string;
  readonly formatVersion: number;
  readonly suite: SuiteName;
}

/**
 * What can be said about a frame without opening it.
 *
 * Every field here is UNAUTHENTICATED. Anyone who can hand you a buffer
 * can choose all of it. It is for diagnostics, for telling a version
 * mismatch apart from a forgery in a log, and for nothing else. In
 * particular the key id in this report must not be used to route, meter
 * or authorise anything: use the one `open` returns, which the tag has
 * vouched for.
 */
export interface FrameReport {
  readonly totalLength: number;
  readonly declaredVersion: number;
  readonly declaredSuiteId: number;
  readonly declaredSuite: SuiteName | null;
  /** Printable form of the raw id bytes, for logs. */
  readonly declaredKeyId: string;
  /** The matching keyring id, or null when the frame names one that is not configured. */
  readonly knownKeyId: string | null;
  /** Derived from the policy and the buffer length, not from any field in the frame. */
  readonly ciphertextLength: number;
  readonly matchesPolicy: boolean;
  readonly mismatches: readonly string[];
}

function requireBytes(value: unknown, label: string): Uint8Array {
  if (!(value instanceof Uint8Array)) {
    fail(
      'badArgument',
      `${label} must be a Uint8Array. Strings are refused because the encoding would ` +
        `have to be guessed, and a guess makes the same text produce different frames on ` +
        `different platforms: encode it yourself with new TextEncoder().encode(text) or ` +
        `Buffer.from(text, 'utf8').`,
    );
  }
  return value;
}

export class FramePin {
  readonly policy: PinnedPolicy;
  readonly layout: FrameLayout;

  private readonly resolved: ResolvedPolicy;
  private readonly sealCounts = new Map<string, number>();
  /** The pinned sizes, authenticated even though they never travel in the frame. */
  private readonly pinnedBinding: Buffer;

  constructor(resolved: ResolvedPolicy) {
    this.resolved = resolved;
    this.policy = resolved.policy;
    this.layout = resolved.layout;
    this.pinnedBinding = Buffer.from([resolved.policy.ivLength, resolved.policy.tagLength]);
  }

  /** How many frames this process has sealed under a key id. */
  sealedCount(keyId: string): number {
    return this.sealCounts.get(keyId) ?? 0;
  }

  seal(input: SealInput): Buffer {
    if (typeof input !== 'object' || input === null) {
      fail('badArgument', 'seal takes an object of the shape { keyId, plaintext }.');
    }

    const key = this.resolved.keys.get(input.keyId);
    const keyIdBytes = this.resolved.keyIdBytes.get(input.keyId);
    if (key === undefined || keyIdBytes === undefined) {
      fail(
        'unknownKey',
        `There is no key with id ${JSON.stringify(input.keyId)} in this keyring. The ` +
          `configured ids are ${this.policy.keyIds.map((k) => JSON.stringify(k)).join(', ')}.`,
      );
    }

    const plaintext = requireBytes(input.plaintext, 'plaintext');
    const suite = this.resolved.suite;
    if (plaintext.length > suite.maxPlaintextBytes) {
      fail(
        'plaintextTooLarge',
        `The plaintext is ${plaintext.length} bytes and ${suite.name} can encrypt at most ` +
          `${suite.maxPlaintextBytes} under one key and nonce. Past that limit the block ` +
          `counter wraps and keystream repeats, which reveals the exclusive or of two ` +
          `plaintexts to anyone holding the ciphertext. Split the value into separately ` +
          `sealed frames.`,
      );
    }

    const used = this.sealCounts.get(input.keyId) ?? 0;
    if (used >= this.policy.maxSealsPerKey) {
      fail(
        'nonceBudgetExhausted',
        `Key ${JSON.stringify(input.keyId)} has sealed ${used} frames in this process, ` +
          `which is the configured maximum of ${this.policy.maxSealsPerKey}. Sealing is ` +
          `refused rather than continued because nonce collision probability grows with ` +
          `the square of the message count, and a repeated nonce under one key exposes ` +
          `the authentication subkey, not merely one plaintext. Rotate to a new key id.`,
      );
    }

    const iv = this.resolveIv(input.iv);
    // Counted before the cipher runs, so a caller who retries a failing
    // seal cannot spin past the budget on errors that happen after the
    // nonce was already drawn.
    this.sealCounts.set(input.keyId, used + 1);

    const header = writeHeader(this.layout, this.policy.formatVersion, suite, keyIdBytes);
    const aad = buildAad(header, this.pinnedBinding, input.aad);

    // authTagLength is passed on the sealing side as well as the opening
    // side. Without it a truncated tag policy would silently produce full
    // length tags here and short ones there, and the mismatch would only
    // show up as frames that do not open.
    const cipher = makeCipher(suite, key, iv, this.policy.tagLength);
    cipher.setAAD(aad);
    const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    const tag = cipher.getAuthTag();

    if (tag.length !== this.policy.tagLength) {
      fail(
        'internal',
        `The cipher produced a ${tag.length} byte tag where the policy pins ` +
          `${this.policy.tagLength}. This is a bug in aead-frame-pin: the frame layout ` +
          `assumes the two agree, so writing this frame would put the ciphertext and the ` +
          `tag boundary in the wrong place.`,
      );
    }

    return Buffer.concat([header, iv, ciphertext, tag]);
  }

  open(frame: Uint8Array, options: OpenOptions = {}): OpenResult {
    const bytes = asBuffer(requireBytes(frame, 'frame'));
    const layout = this.layout;
    const suite = this.resolved.suite;

    const header = parseHeader(layout, bytes, this.policy.formatVersion, suite);
    const keyId = resolveKeyId(this.resolved, header.keyIdBytes);
    const key = this.resolved.keys.get(keyId);
    if (key === undefined) {
      fail('internal', 'A resolved key id had no key. This is a bug in aead-frame-pin.');
    }

    // Every boundary below is arithmetic on policy constants and the
    // buffer length. Nothing in the frame says how long the IV is, how
    // long the tag is, or where the ciphertext ends, so there is no field
    // an attacker can rewrite to move them.
    const iv = bytes.subarray(layout.ivOffset, layout.ivOffset + layout.ivLength);
    const tagOffset = bytes.length - layout.tagLength;
    const ciphertext = bytes.subarray(layout.ciphertextOffset, tagOffset);
    const tag = bytes.subarray(tagOffset);

    const decipher = makeDecipher(suite, key, iv, layout.tagLength);

    try {
      // With authTagLength pinned above, this rejects any other length.
      // Created without that option, a GCM decipher accepts 4, 8, 12, 13,
      // 14, 15 and 16 byte tags and emits only a deprecation warning, so
      // the option is the difference between a 2^128 forgery cost and a
      // 2^32 one. It cannot fire here in any case, because the slice is
      // exactly layout.tagLength bytes long.
      decipher.setAuthTag(tag);
    } catch (cause) {
      fail(
        'internal',
        `The pinned ${layout.tagLength} byte tag was rejected by the cipher: ` +
          `${cause instanceof Error ? cause.message : String(cause)}. This is a bug in ` +
          `aead-frame-pin, since the slice length is fixed by the policy.`,
      );
    }

    decipher.setAAD(buildAad(header.headerBytes, this.pinnedBinding, options.aad));

    let plaintext: Buffer;
    try {
      plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    } catch {
      // One message for every cause. A decoder that distinguished "wrong
      // key" from "wrong associated data" from "modified ciphertext"
      // would answer questions an attacker cannot otherwise ask, and a
      // forgery search is a sequence of exactly those questions. The
      // original error is dropped rather than chained for the same
      // reason: OpenSSL's text is itself a signal.
      fail(
        'authFailed',
        `The frame did not authenticate under key ${JSON.stringify(keyId)}. Either the ` +
          `bytes were altered after sealing, or they were sealed under a different key, ` +
          `or the associated data supplied here differs from the associated data ` +
          `supplied at seal time. This module does not report which, because a decoder ` +
          `that names the cause lets an attacker test one guess at a time. Check first ` +
          `that both sides pass an identical aad value, since that is the usual cause ` +
          `when the frame is genuinely yours.`,
      );
    }

    return {
      plaintext,
      keyId,
      formatVersion: header.declaredVersion,
      suite: suite.name,
    };
  }

  /**
   * Reports the unauthenticated header of a buffer without decrypting it.
   *
   * This exists so that "your producer is on format version 2 and this
   * consumer is pinned to version 1" is a diagnosable condition rather
   * than an indistinguishable authentication failure. It deliberately
   * does not throw on a version or suite mismatch, because those are the
   * cases it is for.
   */
  inspect(frame: Uint8Array): FrameReport {
    const bytes = asBuffer(requireBytes(frame, 'frame'));
    const layout = this.layout;

    if (bytes.length < layout.minimumFrameLength) {
      fail(
        'frameTooShort',
        `The buffer is ${bytes.length} bytes and a frame under this policy is at least ` +
          `${layout.minimumFrameLength}, so there is no header to report on. Frames ` +
          `shorter than the minimum are truncated or belong to another policy.`,
      );
    }
    if (bytes.subarray(MAGIC_OFFSET, MAGIC_OFFSET + FRAME_MAGIC.length).compare(FRAME_MAGIC) !== 0) {
      fail(
        'notAFrame',
        `The buffer does not begin with the magic bytes ${renderBytes(FRAME_MAGIC)}, so it ` +
          `is not a frame of this format and there is no header to report on.`,
      );
    }

    const declaredVersion = bytes.readUInt8(VERSION_OFFSET);
    const declaredSuiteId = bytes.readUInt8(SUITE_OFFSET);
    const declaredSuite = suiteById(declaredSuiteId);
    const keyIdBytes = bytes.subarray(layout.keyIdOffset, layout.keyIdOffset + layout.keyIdLength);
    const knownKeyId = this.resolved.keyIdByHex.get(keyIdBytes.toString('hex')) ?? null;

    const mismatches: string[] = [];
    if (declaredVersion !== this.policy.formatVersion) {
      mismatches.push(
        `declares format version ${declaredVersion}, policy pins ${this.policy.formatVersion}`,
      );
    }
    if (declaredSuiteId !== this.policy.suiteId) {
      mismatches.push(
        `declares suite id ${declaredSuiteId}, policy pins ${this.policy.suiteId} (${this.policy.suite})`,
      );
    }
    if (knownKeyId === null) {
      mismatches.push(`names key id ${renderBytes(keyIdBytes)}, which is not in the keyring`);
    }

    return Object.freeze({
      totalLength: bytes.length,
      declaredVersion,
      declaredSuiteId,
      declaredSuite: declaredSuite?.name ?? null,
      declaredKeyId: renderBytes(keyIdBytes),
      knownKeyId,
      ciphertextLength: bytes.length - layout.minimumFrameLength,
      matchesPolicy: mismatches.length === 0,
      mismatches: Object.freeze(mismatches),
    });
  }

  private resolveIv(supplied: Uint8Array | undefined): Buffer {
    if (supplied === undefined) return randomBytes(this.policy.ivLength);

    const iv = requireBytes(supplied, 'iv');
    if (iv.length !== this.policy.ivLength) {
      fail(
        'badArgument',
        `The supplied IV is ${iv.length} bytes and this policy pins ${this.policy.ivLength}. ` +
          `Node's cipher factory would accept the short one without complaint and produce ` +
          `a frame that round trips perfectly, while the nonce space shrank to ` +
          `${iv.length === 0 ? 'nothing' : `2^${iv.length * 8}`} values. The length is ` +
          `checked here so that never happens quietly.`,
      );
    }
    return Buffer.from(iv);
  }
}

export { AeadFrameError };
