/**
 * Every refusal in this module is an `AeadFrameError` carrying a machine
 * readable `code` alongside a sentence a human can act on.
 *
 * The codes are split deliberately into two groups, and the split matters
 * for what a caller is allowed to log:
 *
 *   STRUCTURAL codes (`notAFrame`, `frameTooShort`, `versionMismatch`,
 *   `suiteMismatch`, `unknownKey`) are decided before a single byte of key
 *   material is touched. They describe facts an attacker already knows,
 *   because the attacker wrote those bytes. Logging them in full is safe
 *   and is the only way an operator can tell "somebody pointed a v2
 *   producer at a v1 consumer" apart from "somebody is forging tags".
 *
 *   `authFailed` is the opposite. It is the single answer for every way a
 *   frame can fail to authenticate: wrong key, flipped ciphertext bit,
 *   rewritten header, mismatched associated data. The cause is never
 *   reported, because a decoder that says which part failed is an oracle,
 *   and an oracle turns a forgery search into a series of cheap yes or no
 *   questions.
 */

export type AeadFrameErrorCode =
  /** The configuration handed to `createFramePin` cannot be pinned to a single meaning. */
  | 'badPolicy'
  /** A runtime argument was the wrong type, the wrong length, or otherwise unusable. */
  | 'badArgument'
  /** The frame names a key id that is not in the keyring. */
  | 'unknownKey'
  /** The buffer is too small to contain a header, an IV and a tag of the pinned sizes. */
  | 'frameTooShort'
  /** The leading magic bytes are not this format at all. */
  | 'notAFrame'
  /** The frame declares a format version other than the pinned one. */
  | 'versionMismatch'
  /** The frame declares a cipher suite other than the pinned one. */
  | 'suiteMismatch'
  /** The tag did not verify. Deliberately says nothing about why. */
  | 'authFailed'
  /** This key has sealed as many frames as the policy permits under one key. */
  | 'nonceBudgetExhausted'
  /** The plaintext exceeds the maximum the chosen suite can safely encrypt under one key and nonce. */
  | 'plaintextTooLarge'
  /** An invariant this module is responsible for did not hold. Report it as a bug. */
  | 'internal';

export class AeadFrameError extends Error {
  readonly code: AeadFrameErrorCode;

  constructor(code: AeadFrameErrorCode, message: string) {
    super(message);
    this.name = 'AeadFrameError';
    this.code = code;
  }
}

export function fail(code: AeadFrameErrorCode, message: string): never {
  throw new AeadFrameError(code, message);
}

/**
 * Renders arbitrary bytes for an error message.
 *
 * Key ids travel inside the frame, so by the time one reaches an error
 * message it is attacker controlled and may be any 8 bit sequence at all.
 * Printing it raw would let a forged frame inject control characters,
 * ANSI escapes or newlines into an operator's log and forge log lines
 * around itself, so anything outside printable ASCII is shown as hex.
 */
export function renderBytes(bytes: Uint8Array): string {
  let printable = bytes.length > 0;
  for (const byte of bytes) {
    if (byte < 0x21 || byte > 0x7e) {
      printable = false;
      break;
    }
  }
  if (printable) return JSON.stringify(Buffer.from(bytes).toString('latin1'));
  return `0x${Buffer.from(bytes).toString('hex')}`;
}
