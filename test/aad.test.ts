import { describe, expect, it } from 'vitest';

import { ID_A, bytes, caught, pinFor, text } from './helpers.js';

describe('associated data round trips', () => {
  it('opens with no aad on either side', () => {
    const pin = pinFor();
    const frame = pin.seal({ keyId: ID_A, plaintext: bytes('ledger row') });
    expect(text(pin.open(frame).plaintext)).toBe('ledger row');
  });

  it('treats an omitted aad and an empty byte string as the same thing', () => {
    const pin = pinFor();
    const frame = pin.seal({ keyId: ID_A, plaintext: bytes('x'), aad: new Uint8Array(0) });
    expect(text(pin.open(frame).plaintext)).toBe('x');
    expect(text(pin.open(frame, { aad: new Uint8Array(0) }).plaintext)).toBe('x');
  });

  it('round trips raw byte associated data', () => {
    const pin = pinFor();
    const aad = Buffer.from([0x00, 0xff, 0x10]);
    const frame = pin.seal({ keyId: ID_A, plaintext: bytes('x'), aad });
    expect(text(pin.open(frame, { aad }).plaintext)).toBe('x');
  });

  it('round trips a context map', () => {
    const pin = pinFor();
    const aad = { table: 'ledger', row: '4821' };
    const frame = pin.seal({ keyId: ID_A, plaintext: bytes('balance'), aad });
    expect(text(pin.open(frame, { aad }).plaintext)).toBe('balance');
  });

  it('does not care what order a context map was written in', () => {
    const pin = pinFor();
    const frame = pin.seal({
      keyId: ID_A,
      plaintext: bytes('balance'),
      aad: { table: 'ledger', row: '4821' },
    });
    expect(text(pin.open(frame, { aad: { row: '4821', table: 'ledger' } }).plaintext)).toBe('balance');
  });

  it('accepts empty keys and empty values, which the length prefixes make unambiguous', () => {
    const pin = pinFor();
    const aad = { '': '', a: '' };
    const frame = pin.seal({ keyId: ID_A, plaintext: bytes('x'), aad });
    expect(text(pin.open(frame, { aad }).plaintext)).toBe('x');
  });

  it('binds astral plane keys consistently, so UTF-8 order is what both sides use', () => {
    const pin = pinFor();
    // U+1F600 sorts above U+FF21 in UTF-8 bytes and below it as UTF-16
    // surrogate pairs, so a default Array.sort would order these two
    // differently from Buffer.compare.
    const aad = { '\u{1F600}': 'emoji', 'Ａ': 'wide-a' };
    const frame = pin.seal({ keyId: ID_A, plaintext: bytes('x'), aad });
    expect(text(pin.open(frame, { aad: { 'Ａ': 'wide-a', '\u{1F600}': 'emoji' } }).plaintext)).toBe('x');
  });
});

describe('associated data is genuinely bound', () => {
  it('refuses to open when the opener supplies no aad', () => {
    const pin = pinFor();
    const frame = pin.seal({ keyId: ID_A, plaintext: bytes('x'), aad: { row: '1' } });
    expect(caught(() => pin.open(frame)).code).toBe('authFailed');
  });

  it('refuses to open when one context value differs', () => {
    const pin = pinFor();
    const frame = pin.seal({ keyId: ID_A, plaintext: bytes('x'), aad: { row: '1' } });
    expect(caught(() => pin.open(frame, { aad: { row: '2' } })).code).toBe('authFailed');
  });

  it('refuses to open when the opener adds an extra context field', () => {
    const pin = pinFor();
    const frame = pin.seal({ keyId: ID_A, plaintext: bytes('x'), aad: { row: '1' } });
    expect(caught(() => pin.open(frame, { aad: { row: '1', extra: '' } })).code).toBe('authFailed');
  });
});

describe('context encoding cannot be confused', () => {
  it('keeps a value containing a separator from forging a field', () => {
    // The naive `k=v&k=v` encoding renders these two maps identically, so
    // a user controlled value could manufacture role=admin. Length
    // prefixing every key and value means they cannot collide.
    const pin = pinFor();
    const injected = { user: 'a&role=admin' };
    const genuine = { user: 'a', role: 'admin' };
    const frame = pin.seal({ keyId: ID_A, plaintext: bytes('x'), aad: injected });
    expect(caught(() => pin.open(frame, { aad: genuine })).code).toBe('authFailed');
  });

  it('keeps a value containing a length prefix pattern from forging a field', () => {
    const pin = pinFor();
    const frame = pin.seal({ keyId: ID_A, plaintext: bytes('x'), aad: { ab: 'c' } });
    expect(caught(() => pin.open(frame, { aad: { a: 'bc' } })).code).toBe('authFailed');
  });

  it('does not let raw bytes stand in for the context encoding of the same data', () => {
    const pin = pinFor();
    const context = { a: 'b' };
    const frame = pin.seal({ keyId: ID_A, plaintext: bytes('x'), aad: context });
    // Byte for byte reconstruction of the context body, minus the kind byte.
    const body = Buffer.concat([
      Buffer.from([0, 0, 0, 1]),
      Buffer.from([0, 0, 0, 1]),
      Buffer.from('a'),
      Buffer.from([0, 0, 0, 1]),
      Buffer.from('b'),
    ]);
    expect(caught(() => pin.open(frame, { aad: body })).code).toBe('authFailed');
  });
});

describe('associated data argument checking', () => {
  it('refuses a context value that is not a string', () => {
    const pin = pinFor();
    const error = caught(() =>
      pin.seal({ keyId: ID_A, plaintext: bytes('x'), aad: { row: 4821 as never } }),
    );
    expect(error.code).toBe('badArgument');
    expect(error.message).toContain('rather than string');
  });

  it('refuses an array, which would authenticate positions instead of names', () => {
    const pin = pinFor();
    const error = caught(() =>
      pin.seal({ keyId: ID_A, plaintext: bytes('x'), aad: ['a', 'b'] as never }),
    );
    expect(error.code).toBe('badArgument');
    expect(error.message).toContain('an array');
  });

  it('refuses a number where associated data was expected', () => {
    const pin = pinFor();
    expect(caught(() => pin.seal({ keyId: ID_A, plaintext: bytes('x'), aad: 7 as never })).code).toBe(
      'badArgument',
    );
  });

  it('reports the offending field name so the caller can find it', () => {
    const pin = pinFor();
    const error = caught(() =>
      pin.seal({ keyId: ID_A, plaintext: bytes('x'), aad: { tenant: null as never } }),
    );
    expect(error.message).toContain('"tenant"');
  });
});
