import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import { describe, expect, it } from 'vitest';

import { createFramePin } from '../src/index.js';
import { ID_A, ID_B, bytes, caught, flipByte, keyOf, patchBytes, pinFor, text } from './helpers.js';

/**
 * The obvious implementation, written out so the tests can demonstrate
 * that it really does what the README says it does rather than asserting
 * it from memory.
 *
 *   magic(4) | version(1) | suite(1) | keyId(8) | ivLen(1) | tagLen(1) | iv | ct | tag
 *
 * Three things are wrong with it, and all three are invisible to a round
 * trip test: it reads the tag length out of the message, it reads the IV
 * length out of the message, and it never passes the header to setAAD
 * even though the header is what chooses the key.
 */
const NAIVE_MAGIC = Buffer.from('NAIV', 'ascii');
const NAIVE_IV_LEN_OFFSET = 14;
const NAIVE_TAG_LEN_OFFSET = 15;
const NAIVE_IV_OFFSET = 16;

function naiveSeal(
  key: Buffer,
  keyId: string,
  plaintext: Buffer,
  options: { ivLength?: number; tagLength?: number; version?: number } = {},
): Buffer {
  const ivLength = options.ivLength ?? 12;
  const tagLength = options.tagLength ?? 16;
  const iv = randomBytes(ivLength);
  const cipher = createCipheriv('aes-256-gcm', key, iv, { authTagLength: tagLength });
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const header = Buffer.concat([
    NAIVE_MAGIC,
    Buffer.from([options.version ?? 1, 2]),
    Buffer.from(keyId, 'ascii'),
    Buffer.from([ivLength, tagLength]),
  ]);
  return Buffer.concat([header, iv, ciphertext, cipher.getAuthTag()]);
}

function naiveOpen(keyring: Map<string, Buffer>, frame: Buffer): { keyId: string; plaintext: Buffer } {
  const keyId = frame.subarray(6, 14).toString('ascii');
  const key = keyring.get(keyId);
  if (key === undefined) throw new Error('unknown key');
  const ivLength = frame.readUInt8(NAIVE_IV_LEN_OFFSET);
  const tagLength = frame.readUInt8(NAIVE_TAG_LEN_OFFSET);
  const iv = frame.subarray(NAIVE_IV_OFFSET, NAIVE_IV_OFFSET + ivLength);
  const tag = frame.subarray(frame.length - tagLength);
  const ciphertext = frame.subarray(NAIVE_IV_OFFSET + ivLength, frame.length - tagLength);
  const decipher = createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(tag);
  return { keyId, plaintext: Buffer.concat([decipher.update(ciphertext), decipher.final()]) };
}

describe('what Node actually permits', () => {
  it('accepts a 1 byte IV from the cipher factory', () => {
    const key = keyOf(32);
    const cipher = createCipheriv('aes-256-gcm', key, Buffer.alloc(1, 7));
    const ciphertext = Buffer.concat([cipher.update(bytes('secret')), cipher.final()]);
    const decipher = createDecipheriv('aes-256-gcm', key, Buffer.alloc(1, 7));
    decipher.setAuthTag(cipher.getAuthTag());
    expect(text(Buffer.concat([decipher.update(ciphertext), decipher.final()]))).toBe('secret');
  });

  it('accepts a 4 byte GCM tag when authTagLength is left off the decipher', () => {
    const key = keyOf(32);
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', key, iv);
    const ciphertext = Buffer.concat([cipher.update(bytes('secret')), cipher.final()]);
    const decipher = createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAuthTag(cipher.getAuthTag().subarray(0, 4));
    expect(text(Buffer.concat([decipher.update(ciphertext), decipher.final()]))).toBe('secret');
  });

  it('rejects the same 4 byte tag once authTagLength is pinned to 16', () => {
    const key = keyOf(32);
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', key, iv);
    cipher.update(bytes('secret'));
    cipher.final();
    const decipher = createDecipheriv('aes-256-gcm', key, iv, { authTagLength: 16 });
    expect(() => decipher.setAuthTag(cipher.getAuthTag().subarray(0, 4))).toThrow();
  });
});

describe('tag length downgrade', () => {
  it('succeeds against the obvious decoder', () => {
    const key = keyOf(32);
    const keyring = new Map([[ID_A, key]]);
    const frame = naiveSeal(key, ID_A, bytes('transfer approved'));

    // Declare a 4 byte tag and drop the other twelve. A GCM tag truncation
    // is a prefix, so the four bytes that remain still verify, and from
    // here a forger needs to guess 32 bits rather than 128.
    const downgraded = Buffer.concat([
      patchBytes(frame, NAIVE_TAG_LEN_OFFSET, Buffer.from([4])).subarray(0, frame.length - 12),
    ]);
    expect(text(naiveOpen(keyring, downgraded).plaintext)).toBe('transfer approved');
  });

  it('has no equivalent against a pinned frame, because there is no length to rewrite', () => {
    const pin = pinFor();
    const frame = pin.seal({ keyId: ID_A, plaintext: bytes('transfer approved') });
    // The same truncation. The opener still takes the trailing sixteen
    // bytes as the tag, so it is now reading ciphertext as tag material.
    expect(caught(() => pin.open(frame.subarray(0, frame.length - 12))).code).toBe('authFailed');
  });

  it('refuses a frame whose tag was truncated by a single byte', () => {
    const pin = pinFor();
    const frame = pin.seal({ keyId: ID_A, plaintext: bytes('transfer approved') });
    expect(caught(() => pin.open(frame.subarray(0, frame.length - 1))).code).toBe('authFailed');
  });

  it('refuses a frame with bytes appended after the tag', () => {
    const pin = pinFor();
    const frame = pin.seal({ keyId: ID_A, plaintext: bytes('transfer approved') });
    expect(caught(() => pin.open(Buffer.concat([frame, Buffer.alloc(4)]))).code).toBe('authFailed');
  });

  it('keeps a 12 byte tag policy from reading a 16 byte tag policy truncated to fit', () => {
    // Without the pinned sizes in the associated data this would open: a
    // 12 byte GCM tag is literally the first 12 bytes of the 16 byte one.
    const key = keyOf(32);
    const full = createFramePin({ suite: 'aes-256-gcm', keys: [{ id: ID_A, key }] });
    const short = createFramePin({
      suite: 'aes-256-gcm',
      keys: [{ id: ID_A, key }],
      tagLength: 12,
      allowTruncatedTag: true,
    });
    const frame = full.seal({ keyId: ID_A, plaintext: bytes('transfer approved') });
    expect(caught(() => short.open(frame.subarray(0, frame.length - 4))).code).toBe('authFailed');
  });

  it('keeps a 16 byte tag policy from reading a 12 byte tag policy', () => {
    const key = keyOf(32);
    const full = createFramePin({ suite: 'aes-256-gcm', keys: [{ id: ID_A, key }] });
    const short = createFramePin({
      suite: 'aes-256-gcm',
      keys: [{ id: ID_A, key }],
      tagLength: 12,
      allowTruncatedTag: true,
    });
    const frame = short.seal({ keyId: ID_A, plaintext: bytes('transfer approved') });
    expect(caught(() => full.open(frame)).code).toBe('authFailed');
  });

  it('reports a short tag frame that cannot even reach the minimum length as too short', () => {
    const key = keyOf(32);
    const full = createFramePin({ suite: 'aes-256-gcm', keys: [{ id: ID_A, key }] });
    const short = createFramePin({
      suite: 'aes-256-gcm',
      keys: [{ id: ID_A, key }],
      tagLength: 12,
      allowTruncatedTag: true,
    });
    expect(caught(() => full.open(short.seal({ keyId: ID_A, plaintext: bytes('x') }))).code).toBe(
      'frameTooShort',
    );
  });
});

describe('IV length collapse', () => {
  it('round trips perfectly through the obvious encoder with a 1 byte nonce', () => {
    const key = keyOf(32);
    const keyring = new Map([[ID_A, key]]);
    const frame = naiveSeal(key, ID_A, bytes('balance 41.20'), { ivLength: 1 });
    expect(text(naiveOpen(keyring, frame).plaintext)).toBe('balance 41.20');
    expect(frame.readUInt8(NAIVE_IV_LEN_OFFSET)).toBe(1);
  });

  it('cannot be configured here, because the policy checks the length', () => {
    const error = caught(() =>
      createFramePin({ suite: 'aes-256-gcm', keys: [{ id: ID_A, key: keyOf(32) }], ivLength: 1 }),
    );
    expect(error.code).toBe('badPolicy');
  });

  it('cannot be reached per call either', () => {
    const pin = pinFor();
    const error = caught(() =>
      pin.seal({ keyId: ID_A, plaintext: bytes('x'), iv: Buffer.alloc(1, 7) }),
    );
    expect(error.code).toBe('badArgument');
    expect(error.message).toContain('2^8 values');
  });

  it('refuses an IV that is one byte too long', () => {
    const pin = pinFor();
    expect(caught(() => pin.seal({ keyId: ID_A, plaintext: bytes('x'), iv: randomBytes(13) })).code).toBe(
      'badArgument',
    );
  });

  it('refuses an empty IV', () => {
    const pin = pinFor();
    const error = caught(() => pin.seal({ keyId: ID_A, plaintext: bytes('x'), iv: new Uint8Array(0) }));
    expect(error.message).toContain('nothing');
  });

  it('writes an explicit IV of the pinned length verbatim', () => {
    const pin = pinFor();
    const iv = randomBytes(12);
    const frame = pin.seal({ keyId: ID_A, plaintext: bytes('x'), iv });
    expect(frame.subarray(14, 26).equals(iv)).toBe(true);
    expect(text(pin.open(frame).plaintext)).toBe('x');
  });

  it('refuses a frame whose IV bytes were altered', () => {
    const pin = pinFor();
    const frame = pin.seal({ keyId: ID_A, plaintext: bytes('x') });
    expect(caught(() => pin.open(flipByte(frame, 14))).code).toBe('authFailed');
  });
});

describe('header binding', () => {
  it('lets the obvious decoder be lied to about which key sealed a frame', () => {
    // One key, two ids: what a rotation looks like halfway through, when
    // the new id has been published and both resolve to the same bytes.
    const key = keyOf(32);
    const keyring = new Map([
      [ID_A, key],
      [ID_B, key],
    ]);
    const frame = naiveSeal(key, ID_A, bytes('tenant a payload'));
    const relabelled = patchBytes(frame, 6, Buffer.from(ID_B, 'ascii'));
    const opened = naiveOpen(keyring, relabelled);
    expect(text(opened.plaintext)).toBe('tenant a payload');
    expect(opened.keyId).toBe(ID_B); // attributed to a key it was never sealed under
  });

  it('refuses the same relabelling here', () => {
    const key = keyOf(32);
    const pin = createFramePin({
      suite: 'aes-256-gcm',
      keys: [
        { id: ID_A, key },
        { id: ID_B, key },
      ],
    });
    const frame = pin.seal({ keyId: ID_A, plaintext: bytes('tenant a payload') });
    expect(caught(() => pin.open(patchBytes(frame, 6, Buffer.from(ID_B, 'ascii')))).code).toBe(
      'authFailed',
    );
  });

  it('returns a key id the tag has vouched for', () => {
    const key = keyOf(32);
    const pin = createFramePin({
      suite: 'aes-256-gcm',
      keys: [
        { id: ID_A, key },
        { id: ID_B, key },
      ],
    });
    expect(pin.open(pin.seal({ keyId: ID_B, plaintext: bytes('x') })).keyId).toBe(ID_B);
  });

  it('lets the obvious decoder be lied to about the format version', () => {
    const key = keyOf(32);
    const keyring = new Map([[ID_A, key]]);
    const frame = naiveSeal(key, ID_A, bytes('v1 payload'), { version: 1 });
    const relabelled = patchBytes(frame, 4, Buffer.from([2]));
    expect(text(naiveOpen(keyring, relabelled).plaintext)).toBe('v1 payload');
  });

  it('refuses a version relabelling even when a decoder is pinned to the new version', () => {
    const key = keyOf(32);
    const v1 = createFramePin({ suite: 'aes-256-gcm', keys: [{ id: ID_A, key }], formatVersion: 1 });
    const v2 = createFramePin({ suite: 'aes-256-gcm', keys: [{ id: ID_A, key }], formatVersion: 2 });
    const frame = v1.seal({ keyId: ID_A, plaintext: bytes('v1 payload') });
    // The v1 decoder refuses on structure alone.
    expect(caught(() => v1.open(patchBytes(frame, 4, Buffer.from([2])))).code).toBe('versionMismatch');
    // The v2 decoder gets past structure and is stopped by the tag.
    expect(caught(() => v2.open(patchBytes(frame, 4, Buffer.from([2])))).code).toBe('authFailed');
  });

  it('refuses a suite relabelling for the same reason', () => {
    const key = keyOf(32);
    const gcm = createFramePin({ suite: 'aes-256-gcm', keys: [{ id: ID_A, key }] });
    const frame = gcm.seal({ keyId: ID_A, plaintext: bytes('x') });
    expect(caught(() => gcm.open(patchBytes(frame, 5, Buffer.from([1])))).code).toBe('suiteMismatch');
  });
});

describe('splicing between valid frames', () => {
  it('refuses a ciphertext moved into another frame with an identical header', () => {
    const pin = pinFor();
    const first = pin.seal({ keyId: ID_A, plaintext: bytes('approve 100') });
    const second = pin.seal({ keyId: ID_A, plaintext: bytes('approve 900') });
    const spliced = patchBytes(first, 26, second.subarray(26, second.length - 16));
    expect(caught(() => pin.open(spliced)).code).toBe('authFailed');
  });

  it('refuses an IV swapped between two frames', () => {
    const pin = pinFor();
    const first = pin.seal({ keyId: ID_A, plaintext: bytes('approve 100') });
    const second = pin.seal({ keyId: ID_A, plaintext: bytes('approve 900') });
    expect(caught(() => pin.open(patchBytes(first, 14, second.subarray(14, 26)))).code).toBe(
      'authFailed',
    );
  });

  it('refuses a tag lifted from another frame', () => {
    const pin = pinFor();
    const first = pin.seal({ keyId: ID_A, plaintext: bytes('approve 100') });
    const second = pin.seal({ keyId: ID_A, plaintext: bytes('approve 900') });
    expect(
      caught(() => pin.open(patchBytes(first, first.length - 16, second.subarray(second.length - 16)))).code,
    ).toBe('authFailed');
  });

  it('refuses a single flipped ciphertext bit', () => {
    const pin = pinFor();
    const frame = pin.seal({ keyId: ID_A, plaintext: bytes('approve 100') });
    expect(caught(() => pin.open(flipByte(frame, 26))).code).toBe('authFailed');
  });

  it('refuses a single flipped tag bit', () => {
    const pin = pinFor();
    const frame = pin.seal({ keyId: ID_A, plaintext: bytes('approve 100') });
    expect(caught(() => pin.open(flipByte(frame, frame.length - 1))).code).toBe('authFailed');
  });
});

describe('the failure message is not an oracle', () => {
  it('says the same thing for a wrong key, a wrong aad and altered bytes', () => {
    const first = createFramePin({ suite: 'aes-256-gcm', keys: [{ id: ID_A, key: keyOf(32) }] });
    const second = createFramePin({ suite: 'aes-256-gcm', keys: [{ id: ID_A, key: keyOf(32) }] });
    const frame = first.seal({ keyId: ID_A, plaintext: bytes('x'), aad: { row: '1' } });

    const wrongKey = caught(() => second.open(frame, { aad: { row: '1' } }));
    const wrongAad = caught(() => first.open(frame, { aad: { row: '2' } }));
    const altered = caught(() => first.open(flipByte(frame, 30), { aad: { row: '1' } }));

    expect(wrongKey.code).toBe('authFailed');
    expect(wrongKey.message).toBe(wrongAad.message);
    expect(wrongKey.message).toBe(altered.message);
  });

  it('does not name the cause in the message', () => {
    const pin = pinFor();
    const frame = pin.seal({ keyId: ID_A, plaintext: bytes('x') });
    const error = caught(() => pin.open(flipByte(frame, 30)));
    expect(error.message).toContain('does not report which');
  });

  it('still distinguishes structural refusals, which are not secrets', () => {
    const pin = pinFor();
    const frame = pin.seal({ keyId: ID_A, plaintext: bytes('x') });
    expect(caught(() => pin.open(patchBytes(frame, 4, Buffer.from([9])))).code).toBe('versionMismatch');
    expect(caught(() => pin.open(patchBytes(frame, 6, Buffer.from('unknown!')))).code).toBe('unknownKey');
  });
});
