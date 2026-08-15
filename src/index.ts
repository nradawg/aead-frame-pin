/**
 * aead-frame-pin: an AEAD envelope format whose reader never asks the
 * message how long anything is.
 *
 * The frame is
 *
 *   magic(4) | version(1) | suite(1) | keyId(K) | iv(N) | ciphertext | tag(T)
 *
 * and K, N and T are properties of the policy the consumer was configured
 * with, not fields inside the buffer. Three bugs follow from putting them
 * in the buffer instead, and all three produce a decoder that passes every
 * round trip test, because a round trip test only ever feeds the decoder
 * frames its own encoder produced.
 *
 * TAG LENGTH. The obvious decoder takes the tag as the trailing bytes
 * indicated by a length field, and Node goes along with it: with no
 * `authTagLength` option, `setAuthTag` on a GCM decipher accepts 4, 8, 12,
 * 15 and 16 byte tags and emits nothing louder than a deprecation
 * warning. A frame rewritten to declare a 4 byte tag drops the cost of a
 * forgery to one attempt in four billion, `final()` returns plaintext,
 * and no error is logged anywhere.
 *
 * IV LENGTH. The same shape of bug pointing the other way. The cipher
 * factory accepts a 1 byte IV exactly as readily as a 12 byte one, so a
 * frame that declares a short IV round trips perfectly while the nonce
 * space collapses to 256 values, and a repeated GCM nonce under one key
 * gives up the authentication subkey rather than just one plaintext.
 *
 * HEADER BINDING. The obvious layout puts the key id and the format
 * version in a header, uses them to select the key, and never passes them
 * to `setAAD`. The fields that steer key selection are then covered by no
 * authentication at all, and can be swapped between valid frames: where a
 * rotation has aliased two ids onto the same key material, the swapped
 * frame opens and is attributed to whichever id the attacker wrote.
 *
 * This module pins the sizes in the policy, compares the version and
 * suite bytes and then discards them, and passes the whole header to
 * `setAAD` so that rewriting a single byte of it makes the frame fail to
 * open.
 *
 * ```ts
 * import { createFramePin } from 'aead-frame-pin';
 *
 * const pin = createFramePin({
 *   suite: 'aes-256-gcm',
 *   keys: [{ id: 'k2026a', key: process.env.KEY_BYTES_AS_BUFFER }],
 * });
 *
 * const frame = pin.seal({
 *   keyId: 'k2026a',
 *   plaintext: new TextEncoder().encode('account balance'),
 *   aad: { table: 'ledger', row: '4821' },
 * });
 *
 * const { plaintext, keyId } = pin.open(frame, { aad: { table: 'ledger', row: '4821' } });
 * ```
 */

import { FramePin } from './codec.js';
import { resolveConfig, type FramePinConfig } from './policy.js';

export { AeadFrameError, type AeadFrameErrorCode } from './errors.js';
export { FRAME_MAGIC, type FrameLayout } from './frame.js';
export { listSuites, type SuiteName } from './suites.js';
export type { Aad, AadContext } from './aad.js';
export type { FramePinConfig, KeyEntry, PinnedPolicy } from './policy.js';
export type { FrameReport, OpenOptions, OpenResult, SealInput } from './codec.js';
export { FramePin };

/**
 * Validates a configuration into a pinned policy and returns a sealer and
 * opener bound to it.
 *
 * Every check that can be made once is made here rather than per frame:
 * the suite exists in this Node build, the IV and tag lengths are ones
 * this module is willing to pin to, the keys are the right length and are
 * not an uninitialised buffer of zeroes, and the key ids are all the same
 * width, since the frame carries no length field to say where an id ends.
 *
 * A configuration error therefore surfaces at startup, where it is a
 * crash somebody notices, rather than at the first seal, where it is an
 * exception on one request path at three in the morning.
 */
export function createFramePin(config: FramePinConfig): FramePin {
  return new FramePin(resolveConfig(config));
}
