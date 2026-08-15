import { describe, expect, it } from 'vitest';

import { FRAME_MAGIC, createFramePin } from '../src/index.js';
import { ID_A, ID_B, bytes, caught, flipByte, keyOf, patchBytes, pinFor, text } from './helpers.js';

describe('frame layout', () => {
  it('derives every boundary from the policy', () => {
    const pin = pinFor();
    expect(pin.layout).toMatchObject({
      magicLength: 4,
      keyIdOffset: 6,
      keyIdLength: 8,
      headerLength: 14,
      ivOffset: 14,
      ivLength: 12,
      ciphertextOffset: 26,
      tagLength: 16,
      minimumFrameLength: 42,
    });
  });

  it('shifts every offset when the key id width changes', () => {
    const pin = createFramePin({
      suite: 'aes-256-gcm',
      keys: [{ id: 'k1', key: keyOf(32) }],
    });
    expect(pin.layout.headerLength).toBe(8);
    expect(pin.layout.ciphertextOffset).toBe(20);
    expect(pin.layout.minimumFrameLength).toBe(36);
  });

  it('produces a frame of exactly header plus IV plus plaintext plus tag', () => {
    const pin = pinFor();
    for (const size of [0, 1, 15, 16, 17, 1000]) {
      const frame = pin.seal({ keyId: ID_A, plaintext: Buffer.alloc(size, 0x41) });
      expect(frame.length).toBe(14 + 12 + size + 16);
    }
  });

  it('writes the magic, version, suite id and key id in that order', () => {
    const pin = pinFor();
    const frame = pin.seal({ keyId: ID_A, plaintext: bytes('x') });
    expect(frame.subarray(0, 4).equals(FRAME_MAGIC)).toBe(true);
    expect(frame.readUInt8(4)).toBe(1);
    expect(frame.readUInt8(5)).toBe(2);
    expect(frame.subarray(6, 14).toString('ascii')).toBe(ID_A);
  });

  it('round trips an empty plaintext at exactly the minimum frame length', () => {
    const pin = pinFor();
    const frame = pin.seal({ keyId: ID_A, plaintext: new Uint8Array(0) });
    expect(frame.length).toBe(pin.layout.minimumFrameLength);
    expect(pin.open(frame).plaintext.length).toBe(0);
  });
});

describe('structural refusals', () => {
  it('refuses a buffer shorter than the minimum frame', () => {
    const pin = pinFor();
    const error = caught(() => pin.open(Buffer.alloc(41)));
    expect(error.code).toBe('frameTooShort');
    expect(error.message).toContain('at least 42 bytes');
  });

  it('explains that a short buffer is never a frame with smaller sizes', () => {
    const pin = pinFor();
    expect(caught(() => pin.open(Buffer.alloc(10))).message).toContain('fixed by policy');
  });

  it('refuses a buffer that does not begin with the magic bytes', () => {
    const pin = pinFor();
    const frame = pin.seal({ keyId: ID_A, plaintext: bytes('x') });
    expect(caught(() => pin.open(flipByte(frame, 0))).code).toBe('notAFrame');
  });

  it('refuses a frame declaring another format version', () => {
    const pin = pinFor();
    const frame = pin.seal({ keyId: ID_A, plaintext: bytes('x') });
    const error = caught(() => pin.open(patchBytes(frame, 4, Buffer.from([2]))));
    expect(error.code).toBe('versionMismatch');
    expect(error.message).toContain('pinned to version 1');
  });

  it('refuses a frame declaring another suite', () => {
    const pin = pinFor();
    const frame = pin.seal({ keyId: ID_A, plaintext: bytes('x') });
    const error = caught(() => pin.open(patchBytes(frame, 5, Buffer.from([3]))));
    expect(error.code).toBe('suiteMismatch');
    expect(error.message).toContain('chacha20-poly1305');
  });

  it('names an unrecognised suite id as unknown rather than guessing', () => {
    const pin = pinFor();
    const frame = pin.seal({ keyId: ID_A, plaintext: bytes('x') });
    expect(caught(() => pin.open(patchBytes(frame, 5, Buffer.from([99])))).message).toContain(
      'not a suite this module knows',
    );
  });

  it('refuses an unknown key id instead of falling back to the only key', () => {
    const pin = pinFor();
    const frame = pin.seal({ keyId: ID_A, plaintext: bytes('x') });
    const error = caught(() => pin.open(patchBytes(frame, 6, Buffer.from('zzzzzzzz'))));
    expect(error.code).toBe('unknownKey');
    expect(error.message).toContain('even when the keyring holds exactly one');
  });

  it('renders a non printable key id as hex so a forged frame cannot inject log lines', () => {
    const pin = pinFor();
    const frame = pin.seal({ keyId: ID_A, plaintext: bytes('x') });
    const forged = patchBytes(frame, 6, Buffer.from([0x0a, 0x1b, 0x5b, 0x33, 0x31, 0x6d, 0x00, 0x00]));
    const error = caught(() => pin.open(forged));
    expect(error.message).toContain('0x0a1b5b33316d0000');
    expect(error.message).not.toContain('\n');
  });

  it('refuses a frame argument that is not a Uint8Array', () => {
    const pin = pinFor();
    expect(caught(() => pin.open('AEFP...' as never)).code).toBe('badArgument');
  });
});

describe('inspect', () => {
  it('reports a matching frame with no mismatches', () => {
    const pin = pinFor();
    const frame = pin.seal({ keyId: ID_A, plaintext: bytes('hello there') });
    const report = pin.inspect(frame);
    expect(report).toMatchObject({
      totalLength: frame.length,
      declaredVersion: 1,
      declaredSuiteId: 2,
      declaredSuite: 'aes-256-gcm',
      knownKeyId: ID_A,
      ciphertextLength: 11,
      matchesPolicy: true,
    });
    expect(report.mismatches).toEqual([]);
  });

  it('derives the ciphertext length from the policy rather than from a field', () => {
    const pin = pinFor();
    const frame = pin.seal({ keyId: ID_A, plaintext: Buffer.alloc(300) });
    expect(pin.inspect(frame).ciphertextLength).toBe(300);
  });

  it('reports a version mismatch instead of throwing, because that is what it is for', () => {
    const pin = pinFor();
    const frame = pin.seal({ keyId: ID_A, plaintext: bytes('x') });
    const report = pin.inspect(patchBytes(frame, 4, Buffer.from([7])));
    expect(report.matchesPolicy).toBe(false);
    expect(report.declaredVersion).toBe(7);
    expect(report.mismatches.join(' ')).toContain('format version 7');
  });

  it('reports every mismatch at once', () => {
    const pin = pinFor();
    const frame = pin.seal({ keyId: ID_A, plaintext: bytes('x') });
    let forged = patchBytes(frame, 4, Buffer.from([7]));
    forged = patchBytes(forged, 5, Buffer.from([3]));
    forged = patchBytes(forged, 6, Buffer.from('unknown!'));
    const report = pin.inspect(forged);
    expect(report.mismatches).toHaveLength(3);
    expect(report.knownKeyId).toBeNull();
  });

  it('throws on a buffer too short to hold a header', () => {
    const pin = pinFor();
    expect(caught(() => pin.inspect(Buffer.alloc(20))).code).toBe('frameTooShort');
  });

  it('throws on a buffer without the magic bytes', () => {
    const pin = pinFor();
    expect(caught(() => pin.inspect(Buffer.alloc(64))).code).toBe('notAFrame');
  });

  it('freezes the report so a caller cannot pass a mutated one around as authenticated', () => {
    const pin = pinFor();
    const report = pin.inspect(pin.seal({ keyId: ID_A, plaintext: bytes('x') }));
    expect(Object.isFrozen(report)).toBe(true);
  });
});

describe('multi key frames', () => {
  it('writes and resolves each configured key id', () => {
    const pin = createFramePin({
      suite: 'aes-256-gcm',
      keys: [
        { id: ID_A, key: keyOf(32) },
        { id: ID_B, key: keyOf(32) },
      ],
    });
    const first = pin.seal({ keyId: ID_A, plaintext: bytes('one') });
    const second = pin.seal({ keyId: ID_B, plaintext: bytes('two') });
    expect(first.subarray(6, 14).toString('ascii')).toBe(ID_A);
    expect(pin.open(first).keyId).toBe(ID_A);
    expect(text(pin.open(second).plaintext)).toBe('two');
    expect(pin.open(second).keyId).toBe(ID_B);
  });

  it('refuses to seal under an id that is not in the keyring', () => {
    const pin = pinFor();
    const error = caught(() => pin.seal({ keyId: 'nope', plaintext: bytes('x') }));
    expect(error.code).toBe('unknownKey');
  });
});
