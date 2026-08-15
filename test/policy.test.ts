import { describe, expect, it } from 'vitest';

import { createFramePin, listSuites } from '../src/index.js';
import { ID_A, ID_B, caught, keyOf } from './helpers.js';

describe('suite selection', () => {
  it('enumerates the suites it will pin to', () => {
    expect(listSuites()).toEqual(['aes-128-gcm', 'aes-256-gcm', 'chacha20-poly1305']);
  });

  it('refuses a suite that is not in the catalogue', () => {
    const error = caught(() =>
      createFramePin({ suite: 'aes-256-cbc' as never, keys: [{ id: ID_A, key: keyOf(32) }] }),
    );
    expect(error.code).toBe('badPolicy');
    expect(error.message).toContain('aes-256-gcm');
  });

  it('records the pinned suite id on the policy', () => {
    const pin = createFramePin({ suite: 'chacha20-poly1305', keys: [{ id: ID_A, key: keyOf(32) }] });
    expect(pin.policy.suite).toBe('chacha20-poly1305');
    expect(pin.policy.suiteId).toBe(3);
  });
});

describe('keyring validation', () => {
  it('refuses an empty keyring rather than inventing a key', () => {
    const error = caught(() => createFramePin({ suite: 'aes-256-gcm', keys: [] }));
    expect(error.code).toBe('badPolicy');
    expect(error.message).toContain('no useful default key');
  });

  it('refuses a duplicated key id', () => {
    const error = caught(() =>
      createFramePin({
        suite: 'aes-256-gcm',
        keys: [
          { id: ID_A, key: keyOf(32) },
          { id: ID_A, key: keyOf(32) },
        ],
      }),
    );
    expect(error.code).toBe('badPolicy');
    expect(error.message).toContain('appears twice');
  });

  it('refuses a key id containing non ASCII text', () => {
    const error = caught(() =>
      createFramePin({ suite: 'aes-256-gcm', keys: [{ id: 'keý-2026', key: keyOf(32) }] }),
    );
    expect(error.code).toBe('badPolicy');
    expect(error.message).toContain('printable ASCII');
  });

  it('refuses key ids of differing widths, because the frame has no length field', () => {
    const error = caught(() =>
      createFramePin({
        suite: 'aes-256-gcm',
        keys: [
          { id: ID_A, key: keyOf(32) },
          { id: 'longer-id', key: keyOf(32) },
        ],
      }),
    );
    expect(error.code).toBe('badPolicy');
    expect(error.message).toContain('no length field');
  });

  it('refuses a key id that disagrees with an explicit keyIdLength', () => {
    const error = caught(() =>
      createFramePin({
        suite: 'aes-256-gcm',
        keys: [{ id: ID_A, key: keyOf(32) }],
        keyIdLength: 12,
      }),
    );
    expect(error.code).toBe('badPolicy');
    expect(error.message).toContain('pinned to 12 byte ids');
  });

  it('refuses a key of the wrong length for the suite', () => {
    const error = caught(() =>
      createFramePin({ suite: 'aes-256-gcm', keys: [{ id: ID_A, key: keyOf(16) }] }),
    );
    expect(error.code).toBe('badPolicy');
    expect(error.message).toContain('exactly 32');
  });

  it('refuses an all zero key, which is an uninitialised buffer and not a secret', () => {
    const error = caught(() =>
      createFramePin({ suite: 'aes-256-gcm', keys: [{ id: ID_A, key: Buffer.alloc(32) }] }),
    );
    expect(error.code).toBe('badPolicy');
    expect(error.message).toContain('entirely zero bytes');
  });

  it('refuses key material given as a string, because the encoding would be a guess', () => {
    const error = caught(() =>
      createFramePin({
        suite: 'aes-256-gcm',
        keys: [{ id: ID_A, key: keyOf(32).toString('hex') as never }],
      }),
    );
    expect(error.code).toBe('badPolicy');
    expect(error.message).toContain('Uint8Array');
  });

  it('accepts a keyring of several same width ids', () => {
    const pin = createFramePin({
      suite: 'aes-256-gcm',
      keys: [
        { id: ID_A, key: keyOf(32) },
        { id: ID_B, key: keyOf(32) },
      ],
    });
    expect(pin.policy.keyIds).toEqual([ID_A, ID_B]);
    expect(pin.policy.keyIdLength).toBe(8);
  });
});

describe('tag length pinning', () => {
  it('refuses a 4 byte GCM tag outright, though Node would accept one', () => {
    const error = caught(() =>
      createFramePin({
        suite: 'aes-256-gcm',
        keys: [{ id: ID_A, key: keyOf(32) }],
        tagLength: 4,
        allowTruncatedTag: true,
      }),
    );
    expect(error.code).toBe('badPolicy');
    expect(error.message).toContain('four billion');
  });

  it('refuses an 8 byte GCM tag outright', () => {
    const error = caught(() =>
      createFramePin({
        suite: 'aes-256-gcm',
        keys: [{ id: ID_A, key: keyOf(32) }],
        tagLength: 8,
        allowTruncatedTag: true,
      }),
    );
    expect(error.code).toBe('badPolicy');
  });

  it('refuses a 12 byte tag unless the truncation was declared deliberate', () => {
    const error = caught(() =>
      createFramePin({
        suite: 'aes-256-gcm',
        keys: [{ id: ID_A, key: keyOf(32) }],
        tagLength: 12,
      }),
    );
    expect(error.code).toBe('badPolicy');
    expect(error.message).toContain('allowTruncatedTag');
  });

  it('accepts a 12 byte tag when the truncation is declared', () => {
    const pin = createFramePin({
      suite: 'aes-256-gcm',
      keys: [{ id: ID_A, key: keyOf(32) }],
      tagLength: 12,
      allowTruncatedTag: true,
    });
    expect(pin.policy.tagLength).toBe(12);
  });

  it('refuses any truncated tag for chacha20-poly1305, even a declared one', () => {
    const error = caught(() =>
      createFramePin({
        suite: 'chacha20-poly1305',
        keys: [{ id: ID_A, key: keyOf(32) }],
        tagLength: 12,
        allowTruncatedTag: true,
      }),
    );
    expect(error.code).toBe('badPolicy');
    expect(error.message).toContain('Permitted lengths are 16');
  });

  it('defaults to the full tag length', () => {
    expect(createFramePin({ suite: 'aes-128-gcm', keys: [{ id: ID_A, key: keyOf(16) }] }).policy.tagLength).toBe(16);
  });
});

describe('IV length pinning', () => {
  it('refuses a 1 byte IV, which Node would accept without complaint', () => {
    const error = caught(() =>
      createFramePin({
        suite: 'aes-256-gcm',
        keys: [{ id: ID_A, key: keyOf(32) }],
        ivLength: 1,
      }),
    );
    expect(error.code).toBe('badPolicy');
    expect(error.message).toContain('256 distinct values');
  });

  it('refuses an 8 byte IV for GCM', () => {
    const error = caught(() =>
      createFramePin({
        suite: 'aes-256-gcm',
        keys: [{ id: ID_A, key: keyOf(32) }],
        ivLength: 8,
      }),
    );
    expect(error.code).toBe('badPolicy');
  });

  it('accepts a 16 byte IV for GCM', () => {
    const pin = createFramePin({
      suite: 'aes-256-gcm',
      keys: [{ id: ID_A, key: keyOf(32) }],
      ivLength: 16,
    });
    expect(pin.policy.ivLength).toBe(16);
    expect(pin.layout.ivLength).toBe(16);
  });

  it('refuses any IV length but 12 for chacha20-poly1305', () => {
    const error = caught(() =>
      createFramePin({
        suite: 'chacha20-poly1305',
        keys: [{ id: ID_A, key: keyOf(32) }],
        ivLength: 16,
      }),
    );
    expect(error.code).toBe('badPolicy');
    expect(error.message).toContain('Permitted lengths are 12');
  });
});

describe('other pinned parameters', () => {
  it('refuses a format version outside one byte', () => {
    const error = caught(() =>
      createFramePin({
        suite: 'aes-256-gcm',
        keys: [{ id: ID_A, key: keyOf(32) }],
        formatVersion: 256,
      }),
    );
    expect(error.code).toBe('badPolicy');
    expect(error.message).toContain('between 0 and 255');
  });

  it('refuses a fractional format version', () => {
    expect(
      caught(() =>
        createFramePin({
          suite: 'aes-256-gcm',
          keys: [{ id: ID_A, key: keyOf(32) }],
          formatVersion: 1.5,
        }),
      ).code,
    ).toBe('badPolicy');
  });

  it('refuses a zero nonce budget', () => {
    const error = caught(() =>
      createFramePin({
        suite: 'aes-256-gcm',
        keys: [{ id: ID_A, key: keyOf(32) }],
        maxSealsPerKey: 0,
      }),
    );
    expect(error.code).toBe('badPolicy');
    expect(error.message).toContain('positive integer');
  });

  it('freezes the pinned policy so nothing can widen it after startup', () => {
    const pin = createFramePin({ suite: 'aes-256-gcm', keys: [{ id: ID_A, key: keyOf(32) }] });
    expect(Object.isFrozen(pin.policy)).toBe(true);
    expect(() => {
      (pin.policy as { tagLength: number }).tagLength = 4;
    }).toThrow();
  });

  it('defaults the nonce budget to 2^32', () => {
    const pin = createFramePin({ suite: 'aes-256-gcm', keys: [{ id: ID_A, key: keyOf(32) }] });
    expect(pin.policy.maxSealsPerKey).toBe(2 ** 32);
  });
});
