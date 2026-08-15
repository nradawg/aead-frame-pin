import { fail } from './errors.js';

/**
 * Associated data: the bytes an AEAD authenticates but does not encrypt.
 *
 * Two things get bound here, and they are bound for different reasons.
 *
 * The FRAME HEADER is bound because the header is what steers decoding.
 * It carries the format version, the suite id and the key id, and the key
 * id is what picks the key. A decoder that reads the key id out of the
 * header, looks up a key, and then authenticates only the ciphertext has
 * left the steering field itself unauthenticated: an attacker can rewrite
 * it, and if the two ids happen to resolve to the same key bytes (which
 * is exactly what happens during a rotation that aliases an old id to a
 * new one) the frame opens and is attributed to the wrong id. Everything
 * downstream that routes on key id, tenant, or format version is then
 * routing on a value the attacker chose.
 *
 * The CALLER CONTEXT is bound because a frame that decrypts correctly can
 * still be replayed somewhere it does not belong. Binding, say, the
 * record id and the column name means a ciphertext lifted from one row
 * will not open in another, even though the key is right.
 */
export type AadContext = Readonly<Record<string, string>>;
export type Aad = Uint8Array | AadContext;

const KIND_BYTES = 0x00;
const KIND_CONTEXT = 0x01;

/** Guards the u32 length prefixes below. Nothing legitimate comes near it. */
const MAX_FIELD_BYTES = 0xffffffff;

function u32be(value: number): Buffer {
  const out = Buffer.allocUnsafe(4);
  out.writeUInt32BE(value, 0);
  return out;
}

/**
 * Encodes a context map so that no two distinct maps can produce the same
 * bytes.
 *
 * The tempting version of this is `Object.entries(ctx).map(([k, v]) =>
 * k + '=' + v).join('&')`, and it is forgeable. `{ user: 'a&role=admin' }`
 * and `{ user: 'a', role: 'admin' }` render to the identical string, so a
 * value a user controls can manufacture a field the user does not. Length
 * prefixing every key and every value removes the possibility: the
 * decoder of the encoding, if there were one, would never have to guess
 * where a field ends.
 *
 * Sorting is by UTF-8 byte order, not by the default `Array.sort`, which
 * compares UTF-16 code units. Those two orders disagree for astral plane
 * characters, which sort above U+FFFF in UTF-8 bytes but below U+E000 as
 * surrogate pairs in UTF-16. A sender and a receiver that disagree about
 * the order produce different associated data and every frame fails to
 * open, which is a maddening bug to find in production.
 */
function encodeContext(context: AadContext): Buffer {
  const entries: { key: Buffer; value: Buffer }[] = [];

  for (const name of Object.keys(context)) {
    const value = context[name];
    if (typeof value !== 'string') {
      fail(
        'badArgument',
        `The associated data context entry ${JSON.stringify(name)} has type ` +
          `${typeof value} rather than string. Context values are encoded as UTF-8 and ` +
          `bound into the authentication tag, so there is no correct way to guess bytes ` +
          `for a number, a boolean or an object here: two callers would guess differently ` +
          `and their frames would stop opening. Convert the value to a string yourself, ` +
          `choosing the format you want authenticated.`,
      );
    }
    const key = Buffer.from(name, 'utf8');
    const encodedValue = Buffer.from(value, 'utf8');
    if (key.length > MAX_FIELD_BYTES || encodedValue.length > MAX_FIELD_BYTES) {
      fail(
        'badArgument',
        `The associated data context entry ${JSON.stringify(name)} does not fit the ` +
          `32 bit length prefix used to make the encoding unambiguous. Keep each key and ` +
          `each value under 4294967295 bytes.`,
      );
    }
    entries.push({ key, value: encodedValue });
  }

  entries.sort((left, right) => Buffer.compare(left.key, right.key));

  const parts: Buffer[] = [u32be(entries.length)];
  for (const entry of entries) {
    parts.push(u32be(entry.key.length), entry.key, u32be(entry.value.length), entry.value);
  }
  return Buffer.concat(parts);
}

function encodeCallerAad(aad: Aad | undefined): { kind: number; body: Buffer } {
  // An omitted aad and an empty byte string mean the same thing (no extra
  // context), so they encode the same way. Giving them separate encodings
  // would mean `seal({ aad: new Uint8Array(0) })` produced a frame that
  // `open(frame)` could not read, which is a trap and not a defence.
  if (aad === undefined) return { kind: KIND_BYTES, body: Buffer.alloc(0) };

  if (aad instanceof Uint8Array) {
    if (aad.length > MAX_FIELD_BYTES) {
      fail(
        'badArgument',
        `The associated data is ${aad.length} bytes, which does not fit the 32 bit ` +
          `length prefix this encoding uses. Bind a digest of the large value instead of ` +
          `the value itself.`,
      );
    }
    return { kind: KIND_BYTES, body: Buffer.from(aad) };
  }

  if (typeof aad !== 'object' || aad === null || Array.isArray(aad)) {
    fail(
      'badArgument',
      `The associated data must be a Uint8Array or a plain object of string to string ` +
        `entries, but it was ${Array.isArray(aad) ? 'an array' : typeof aad}. An array ` +
        `has no field names to bind and would authenticate positions instead, which ` +
        `silently changes meaning the first time somebody reorders it.`,
    );
  }

  return { kind: KIND_CONTEXT, body: encodeContext(aad) };
}

/**
 * Builds the exact byte string handed to `setAAD`, on both the sealing and
 * the opening side.
 *
 * `pinned` carries the policy parameters that are NOT in the frame: the
 * IV length and the tag length. Binding them matters because the tag
 * lengths GCM supports are prefixes of each other, a 12 byte tag being
 * literally the first 12 bytes of the 16 byte one. Without this, a frame
 * sealed with a 16 byte tag and then truncated by four bytes would verify
 * against a decoder pinned to 12, and an attacker who can get one
 * deployment to read another deployment's traffic has quietly halved the
 * forgery cost. With the lengths in the associated data, two policies
 * that pin different sizes produce different tags over the same
 * plaintext, and neither can read the other at all.
 *
 * The kind byte separates the two caller shapes. Without it, a caller who
 * passes raw bytes could hand over the exact encoding of some context map
 * and get a frame that opens under either interpretation, which is the
 * same confusion the length prefixes exist to prevent, one level up.
 */
export function buildAad(header: Uint8Array, pinned: Uint8Array, aad: Aad | undefined): Buffer {
  const { kind, body } = encodeCallerAad(aad);
  return Buffer.concat([
    Buffer.from(header),
    Buffer.from(pinned),
    Buffer.from([kind]),
    u32be(body.length),
    body,
  ]);
}
