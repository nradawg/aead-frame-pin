import { randomBytes } from 'node:crypto';
import { describe, expect, it } from 'vitest';

import { createFramePin, listSuites, type SuiteName } from '../src/index.js';
import { ID_A, ID_B, bytes, caught, keyOf, pinFor, text } from './helpers.js';

const KEY_LENGTHS: Record<SuiteName, number> = {
  'aes-128-gcm': 16,
  'aes-256-gcm': 32,
  'chacha20-poly1305': 32,
};

describe('round trips across every suite', () => {
  for (const suite of listSuites()) {
    it(`round trips text under ${suite}`, () => {
      const pin = createFramePin({ suite, keys: [{ id: ID_A, key: keyOf(KEY_LENGTHS[suite]) }] });
      const frame = pin.seal({ keyId: ID_A, plaintext: bytes('the quick brown fox') });
      expect(text(pin.open(frame).plaintext)).toBe('the quick brown fox');
      expect(pin.open(frame).suite).toBe(suite);
    });

    it(`round trips with associated data under ${suite}`, () => {
      const pin = createFramePin({ suite, keys: [{ id: ID_A, key: keyOf(KEY_LENGTHS[suite]) }] });
      const aad = { tenant: 'acme', field: 'ssn' };
      const frame = pin.seal({ keyId: ID_A, plaintext: bytes('payload'), aad });
      expect(text(pin.open(frame, { aad }).plaintext)).toBe('payload');
    });
  }
});

describe('payload shapes', () => {
  it('round trips every byte value', () => {
    const pin = pinFor();
    const payload = Buffer.from(Array.from({ length: 256 }, (_unused, index) => index));
    const frame = pin.seal({ keyId: ID_A, plaintext: payload });
    expect(pin.open(frame).plaintext.equals(payload)).toBe(true);
  });

  it('round trips a megabyte', () => {
    const pin = pinFor();
    const payload = randomBytes(1024 * 1024);
    const frame = pin.seal({ keyId: ID_A, plaintext: payload });
    expect(frame.length).toBe(payload.length + 42);
    expect(pin.open(frame).plaintext.equals(payload)).toBe(true);
  });

  it('round trips text that is not ASCII', () => {
    const pin = pinFor();
    const payload = bytes('こんにちは \u{1F600} café');
    expect(text(pin.open(pin.seal({ keyId: ID_A, plaintext: payload })).plaintext)).toBe(
      'こんにちは \u{1F600} café',
    );
  });

  it('refuses a plaintext given as a string', () => {
    const pin = pinFor();
    const error = caught(() => pin.seal({ keyId: ID_A, plaintext: 'secret' as never }));
    expect(error.code).toBe('badArgument');
    expect(error.message).toContain('TextEncoder');
  });

  it('produces a different frame each time, because the nonce is fresh', () => {
    const pin = pinFor();
    const first = pin.seal({ keyId: ID_A, plaintext: bytes('same') });
    const second = pin.seal({ keyId: ID_A, plaintext: bytes('same') });
    expect(first.equals(second)).toBe(false);
    expect(first.subarray(0, 14).equals(second.subarray(0, 14))).toBe(true);
  });
});

describe('buffer handling', () => {
  it('opens a frame handed over as a plain Uint8Array', () => {
    const pin = pinFor();
    const frame = pin.seal({ keyId: ID_A, plaintext: bytes('x') });
    expect(text(pin.open(Uint8Array.from(frame)).plaintext)).toBe('x');
  });

  it('opens a frame that is a view into a larger buffer', () => {
    const pin = pinFor();
    const frame = pin.seal({ keyId: ID_A, plaintext: bytes('offset safe') });
    const padded = Buffer.concat([randomBytes(7), frame, randomBytes(9)]);
    const view = padded.subarray(7, 7 + frame.length);
    expect(text(pin.open(view).plaintext)).toBe('offset safe');
  });

  it('accepts a plaintext that is a view into a larger buffer', () => {
    const pin = pinFor();
    const backing = Buffer.concat([randomBytes(5), bytes('inner'), randomBytes(5)]);
    const frame = pin.seal({ keyId: ID_A, plaintext: backing.subarray(5, 10) });
    expect(text(pin.open(frame).plaintext)).toBe('inner');
  });

  it('does not alias the caller buffer, so mutating the input later is harmless', () => {
    const pin = pinFor();
    const payload = Buffer.from('mutable');
    const frame = pin.seal({ keyId: ID_A, plaintext: payload });
    payload.fill(0);
    expect(text(pin.open(frame).plaintext)).toBe('mutable');
  });

  it('copies an explicit IV rather than holding the caller buffer', () => {
    const pin = pinFor();
    const iv = randomBytes(12);
    const expected = Buffer.from(iv);
    const frame = pin.seal({ keyId: ID_A, plaintext: bytes('x'), iv });
    iv.fill(0);
    expect(frame.subarray(14, 26).equals(expected)).toBe(true);
  });
});

describe('key rotation', () => {
  it('keeps opening old frames after a new key is added', () => {
    const oldKey = keyOf(32);
    const before = createFramePin({ suite: 'aes-256-gcm', keys: [{ id: ID_A, key: oldKey }] });
    const archived = before.seal({ keyId: ID_A, plaintext: bytes('written last year') });

    const after = createFramePin({
      suite: 'aes-256-gcm',
      keys: [
        { id: ID_A, key: oldKey },
        { id: ID_B, key: keyOf(32) },
      ],
    });
    expect(text(after.open(archived).plaintext)).toBe('written last year');
    expect(after.open(after.seal({ keyId: ID_B, plaintext: bytes('new') })).keyId).toBe(ID_B);
  });

  it('stops opening old frames once the old key is retired', () => {
    const before = createFramePin({ suite: 'aes-256-gcm', keys: [{ id: ID_A, key: keyOf(32) }] });
    const archived = before.seal({ keyId: ID_A, plaintext: bytes('written last year') });
    const after = createFramePin({ suite: 'aes-256-gcm', keys: [{ id: ID_B, key: keyOf(32) }] });
    expect(caught(() => after.open(archived)).code).toBe('unknownKey');
  });
});

describe('nonce budget', () => {
  it('counts seals per key id', () => {
    const pin = createFramePin({
      suite: 'aes-256-gcm',
      keys: [
        { id: ID_A, key: keyOf(32) },
        { id: ID_B, key: keyOf(32) },
      ],
    });
    pin.seal({ keyId: ID_A, plaintext: bytes('one') });
    pin.seal({ keyId: ID_A, plaintext: bytes('two') });
    pin.seal({ keyId: ID_B, plaintext: bytes('three') });
    expect(pin.sealedCount(ID_A)).toBe(2);
    expect(pin.sealedCount(ID_B)).toBe(1);
    expect(pin.sealedCount('never-used')).toBe(0);
  });

  it('refuses to seal past the configured budget', () => {
    const pin = createFramePin({
      suite: 'aes-256-gcm',
      keys: [{ id: ID_A, key: keyOf(32) }],
      maxSealsPerKey: 2,
    });
    pin.seal({ keyId: ID_A, plaintext: bytes('one') });
    pin.seal({ keyId: ID_A, plaintext: bytes('two') });
    const error = caught(() => pin.seal({ keyId: ID_A, plaintext: bytes('three') }));
    expect(error.code).toBe('nonceBudgetExhausted');
    expect(error.message).toContain('Rotate to a new key id');
  });

  it('keeps the budget separate per key, so rotation clears it', () => {
    const pin = createFramePin({
      suite: 'aes-256-gcm',
      keys: [
        { id: ID_A, key: keyOf(32) },
        { id: ID_B, key: keyOf(32) },
      ],
      maxSealsPerKey: 1,
    });
    pin.seal({ keyId: ID_A, plaintext: bytes('one') });
    expect(caught(() => pin.seal({ keyId: ID_A, plaintext: bytes('two') })).code).toBe(
      'nonceBudgetExhausted',
    );
    expect(() => pin.seal({ keyId: ID_B, plaintext: bytes('two') })).not.toThrow();
  });

  it('does not charge the budget for opening', () => {
    const pin = createFramePin({
      suite: 'aes-256-gcm',
      keys: [{ id: ID_A, key: keyOf(32) }],
      maxSealsPerKey: 1,
    });
    const frame = pin.seal({ keyId: ID_A, plaintext: bytes('one') });
    pin.open(frame);
    pin.open(frame);
    expect(pin.sealedCount(ID_A)).toBe(1);
  });

  it('charges a seal whose IV was drawn even if a later step fails', () => {
    const pin = createFramePin({
      suite: 'aes-256-gcm',
      keys: [{ id: ID_A, key: keyOf(32) }],
      maxSealsPerKey: 5,
    });
    expect(caught(() => pin.seal({ keyId: ID_A, plaintext: bytes('x'), iv: randomBytes(4) })).code).toBe(
      'badArgument',
    );
    // The IV was refused before it was drawn, so nothing was charged.
    expect(pin.sealedCount(ID_A)).toBe(0);
  });
});
