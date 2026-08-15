import { fail, renderBytes } from './errors.js';
import type { SuiteSpec } from './suites.js';
import { suiteById } from './suites.js';

/**
 * The frame layout, and the single idea this module is built around:
 *
 *   magic(4) | version(1) | suite(1) | keyId(K) | iv(N) | ciphertext(...) | tag(T)
 *
 * There is no length field anywhere in it. Not for the IV, not for the
 * tag, not for the key id, not for the ciphertext. K, N and T come from
 * the policy the consumer was configured with, and the ciphertext length
 * is whatever is left over once those are subtracted from the buffer.
 *
 * That absence is the whole design. The obvious layout puts a tag length
 * byte in the header and reads the trailing tag accordingly, and Node
 * will go along with it: a GCM decipher created without an
 * `authTagLength` option accepts a 4 byte tag from `setAuthTag` and emits
 * a deprecation warning, nothing more. A frame rewritten to declare a
 * 4 byte tag therefore drops the cost of a forgery to one in four billion
 * attempts, decrypt still returns plaintext, and no error is logged. The
 * same layout with an IV length field fails in the mirror image: the
 * cipher factory accepts a 1 byte IV as readily as a 12 byte one, so a
 * frame that declares a short IV round trips perfectly while the nonce
 * space collapses to 256 values.
 *
 * Neither bug is reachable if the reader never asks the message how long
 * anything is. The version and suite bytes do travel in the frame, but
 * they are compared against the policy and then discarded, never used to
 * select behaviour, and they are covered by the authentication tag.
 */

/** ASCII "AEFP". Present so a wrong stream reports as a wrong stream. */
export const FRAME_MAGIC: Buffer = Buffer.from('AEFP', 'ascii');

export const MAGIC_OFFSET = 0;
export const VERSION_OFFSET = 4;
export const SUITE_OFFSET = 5;
export const KEY_ID_OFFSET = 6;

export interface FrameLayout {
  readonly magicLength: number;
  readonly keyIdOffset: number;
  readonly keyIdLength: number;
  readonly headerLength: number;
  readonly ivOffset: number;
  readonly ivLength: number;
  readonly ciphertextOffset: number;
  readonly tagLength: number;
  /** A frame carrying an empty plaintext. Anything shorter cannot be one. */
  readonly minimumFrameLength: number;
}

export function computeLayout(
  keyIdLength: number,
  ivLength: number,
  tagLength: number,
): FrameLayout {
  const headerLength = KEY_ID_OFFSET + keyIdLength;
  const ivOffset = headerLength;
  const ciphertextOffset = ivOffset + ivLength;
  return Object.freeze({
    magicLength: FRAME_MAGIC.length,
    keyIdOffset: KEY_ID_OFFSET,
    keyIdLength,
    headerLength,
    ivOffset,
    ivLength,
    ciphertextOffset,
    tagLength,
    minimumFrameLength: ciphertextOffset + tagLength,
  });
}

export function writeHeader(
  layout: FrameLayout,
  formatVersion: number,
  suite: SuiteSpec,
  keyIdBytes: Uint8Array,
): Buffer {
  const header = Buffer.allocUnsafe(layout.headerLength);
  FRAME_MAGIC.copy(header, MAGIC_OFFSET);
  header.writeUInt8(formatVersion, VERSION_OFFSET);
  header.writeUInt8(suite.id, SUITE_OFFSET);
  Buffer.from(keyIdBytes).copy(header, layout.keyIdOffset);
  return header;
}

export interface ParsedHeader {
  /** The header bytes exactly as they appeared, which is what gets authenticated. */
  readonly headerBytes: Buffer;
  readonly declaredVersion: number;
  readonly declaredSuiteId: number;
  readonly keyIdBytes: Buffer;
}

/**
 * Wraps any Uint8Array as a Buffer over the same memory.
 *
 * `Buffer.from(uint8array)` copies, which would double the memory cost of
 * every open for no benefit, and would also mean the slices below pointed
 * at a copy rather than at the caller's buffer.
 */
export function asBuffer(bytes: Uint8Array): Buffer {
  if (Buffer.isBuffer(bytes)) return bytes;
  return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength);
}

/**
 * Reads the fixed header and refuses anything that is not this exact
 * format at this exact version under this exact suite.
 *
 * All three refusals happen before any key material is loaded, so none of
 * them is a decryption oracle: they report on bytes the sender chose and
 * can already see.
 */
export function parseHeader(
  layout: FrameLayout,
  frame: Buffer,
  expectedVersion: number,
  expectedSuite: SuiteSpec,
): ParsedHeader {
  if (frame.length < layout.minimumFrameLength) {
    fail(
      'frameTooShort',
      `The buffer is ${frame.length} bytes, but a frame under this policy is at least ` +
        `${layout.minimumFrameLength} bytes: ${layout.headerLength} of header ` +
        `(4 magic, 1 version, 1 suite, ${layout.keyIdLength} key id), ` +
        `${layout.ivLength} of IV and ${layout.tagLength} of tag, around a ciphertext ` +
        `that may be empty. A shorter buffer is a truncated frame, a frame from a ` +
        `different policy, or not a frame at all. It is never a frame with a smaller ` +
        `IV or a smaller tag, because those sizes are fixed by policy and are not ` +
        `read from the message.`,
    );
  }

  const headerBytes = frame.subarray(0, layout.headerLength);

  if (headerBytes.subarray(MAGIC_OFFSET, MAGIC_OFFSET + FRAME_MAGIC.length).compare(FRAME_MAGIC) !== 0) {
    fail(
      'notAFrame',
      `The buffer does not start with the magic bytes ${renderBytes(FRAME_MAGIC)} that ` +
        `every frame begins with, so it was produced by something other than this ` +
        `format. Check that the value was not double encoded (base64 of a frame, or a ` +
        `JSON string containing one) before it reached here.`,
    );
  }

  const declaredVersion = headerBytes.readUInt8(VERSION_OFFSET);
  if (declaredVersion !== expectedVersion) {
    fail(
      'versionMismatch',
      `The frame declares format version ${declaredVersion} and this decoder is pinned ` +
        `to version ${expectedVersion}. The version is refused rather than accommodated ` +
        `because accommodating it would mean the message chose which parser ran. If you ` +
        `are migrating, run a decoder per version and pick between them by where the ` +
        `frame came from, not by what the frame says about itself.`,
    );
  }

  const declaredSuiteId = headerBytes.readUInt8(SUITE_OFFSET);
  if (declaredSuiteId !== expectedSuite.id) {
    const named = suiteById(declaredSuiteId);
    fail(
      'suiteMismatch',
      `The frame declares cipher suite id ${declaredSuiteId} ` +
        `(${named === undefined ? 'not a suite this module knows' : named.name}) and this ` +
        `decoder is pinned to ${expectedSuite.name}, id ${expectedSuite.id}. The declared ` +
        `id is compared and discarded, never used to choose a cipher, because a message ` +
        `that chooses its own cipher can choose a weaker one.`,
    );
  }

  return {
    headerBytes,
    declaredVersion,
    declaredSuiteId,
    keyIdBytes: headerBytes.subarray(layout.keyIdOffset, layout.keyIdOffset + layout.keyIdLength),
  };
}
