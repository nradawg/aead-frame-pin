import { getCiphers, type CipherChaCha20Poly1305Types, type CipherGCMTypes } from 'node:crypto';

import { fail } from './errors.js';

/**
 * Narrowed to literals rather than `string` so that the call sites in
 * `codec.ts` reach the overloads of `createCipheriv` that accept an
 * `authTagLength` option. A widened `string` silently falls through to
 * the generic overload, which does not take the option at all, and the
 * option is the entire tag length defence.
 */
export type NodeCipherName = CipherGCMTypes | CipherChaCha20Poly1305Types;

/**
 * The catalogue of cipher suites this module is willing to pin to.
 *
 * A suite is not just a Node cipher name. It is the cipher name together
 * with the set of IV lengths and tag lengths that are defensible for that
 * cipher, because Node itself will happily accept lengths that are not.
 * `createCipheriv('aes-256-gcm', key, Buffer.alloc(1))` returns a working
 * cipher with a one byte nonce, and `setAuthTag` on a GCM decipher that
 * was created without an `authTagLength` option accepts a four byte tag
 * with nothing louder than a deprecation warning. Neither of those is a
 * mode a caller should be able to reach by accident, so the permitted
 * lengths live here rather than being whatever the caller passed in.
 */
export type SuiteName = 'aes-128-gcm' | 'aes-256-gcm' | 'chacha20-poly1305';

export interface SuiteSpec {
  readonly name: SuiteName;
  /**
   * One byte written into every frame.
   *
   * It exists so a consumer can say "this is a chacha frame and I am an
   * AES consumer" instead of reporting an authentication failure for a
   * configuration mistake. It is compared against the pinned suite and
   * discarded. It never selects a cipher, because a byte that selects the
   * cipher is a byte an attacker gets to choose the cipher with.
   */
  readonly id: number;
  readonly nodeCipher: NodeCipherName;
  readonly keyLength: number;
  /** IV lengths this module will pin to, shortest first. */
  readonly ivLengths: readonly number[];
  readonly defaultIvLength: number;
  /** Tag lengths this module will pin to, shortest first. */
  readonly tagLengths: readonly number[];
  readonly fullTagLength: number;
  /**
   * The largest plaintext the suite can encrypt under a single key and
   * nonce without the counter wrapping and repeating keystream.
   */
  readonly maxPlaintextBytes: number;
}

/**
 * GCM tag lengths below 96 bits are excluded outright rather than being
 * gated behind an option. NIST SP 800-38D permits 32 and 64 bit tags only
 * for a narrow set of applications with a bounded number of verification
 * attempts, and the forgery probability at 32 bits is one in four billion
 * per try, which an online attacker reaches in hours. A library that
 * offers the value at all will eventually have it set by somebody who
 * read the number as a size rather than as a security level.
 */
const GCM_TAG_LENGTHS = [12, 13, 14, 15, 16] as const;

/**
 * GCM with a 96 bit IV uses it directly as the initial counter block.
 * Every other length is folded through GHASH first, which is defined but
 * is a path far less exercised in practice, and short IVs collide: an 8
 * byte random nonce reaches a fifty percent chance of repeating after
 * about 2^32 messages, and a repeated GCM nonce under one key leaks the
 * authentication subkey, not just the plaintext.
 */
const GCM_IV_LENGTHS = [12, 13, 14, 15, 16] as const;

const SUITES: readonly SuiteSpec[] = [
  {
    name: 'aes-128-gcm',
    id: 1,
    nodeCipher: 'aes-128-gcm',
    keyLength: 16,
    ivLengths: GCM_IV_LENGTHS,
    defaultIvLength: 12,
    tagLengths: GCM_TAG_LENGTHS,
    fullTagLength: 16,
    // 2^39 - 256 bits, the GCM limit on plaintext under one key and nonce.
    maxPlaintextBytes: 68719476704,
  },
  {
    name: 'aes-256-gcm',
    id: 2,
    nodeCipher: 'aes-256-gcm',
    keyLength: 32,
    ivLengths: GCM_IV_LENGTHS,
    defaultIvLength: 12,
    tagLengths: GCM_TAG_LENGTHS,
    fullTagLength: 16,
    maxPlaintextBytes: 68719476704,
  },
  {
    name: 'chacha20-poly1305',
    id: 3,
    nodeCipher: 'chacha20-poly1305',
    keyLength: 32,
    // RFC 8439 fixes the nonce at 96 bits. There is no other length.
    ivLengths: [12],
    defaultIvLength: 12,
    // Poly1305 produces a 128 bit tag and truncating it is not a defined
    // construction, so there is nothing to offer but the full length.
    tagLengths: [16],
    fullTagLength: 16,
    // 2^32 - 1 counter blocks of 64 bytes.
    maxPlaintextBytes: 274877906880,
  },
];

const BY_NAME = new Map<string, SuiteSpec>(SUITES.map((suite) => [suite.name, suite]));
const BY_ID = new Map<number, SuiteSpec>(SUITES.map((suite) => [suite.id, suite]));

export function listSuites(): readonly SuiteName[] {
  return SUITES.map((suite) => suite.name);
}

export function suiteById(id: number): SuiteSpec | undefined {
  return BY_ID.get(id);
}

export function requireSuite(name: string): SuiteSpec {
  const suite = BY_NAME.get(name);
  if (suite === undefined) {
    fail(
      'badPolicy',
      `The cipher suite ${JSON.stringify(name)} is not one this module will pin to. ` +
        `Suites are enumerated rather than passed through to Node because the set of ` +
        `IV and tag lengths that are safe differs per cipher, and a pass through would ` +
        `have nothing to check those lengths against. Choose one of: ${listSuites().join(', ')}.`,
    );
  }
  // A Node build without the suite compiled in would otherwise surface as a
  // confusing "Unknown cipher" from deep inside createCipheriv, at seal time,
  // in production, rather than at configuration time in a startup check.
  if (!getCiphers().includes(suite.nodeCipher)) {
    fail(
      'badPolicy',
      `The cipher suite ${suite.name} is not available in this Node build, so no frame ` +
        `could be sealed or opened with it. This usually means the process is linked ` +
        `against an OpenSSL configuration that excludes it, for example a FIPS module. ` +
        `Pick a suite this build reports in crypto.getCiphers(), or run on a build that ` +
        `includes ${suite.nodeCipher}.`,
    );
  }
  return suite;
}
