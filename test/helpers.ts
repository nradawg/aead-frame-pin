import { randomBytes } from 'node:crypto';

import { createFramePin, type FramePin, type FramePinConfig } from '../src/index.js';

/**
 * Key material is generated at runtime rather than checked in. A file of
 * fixed key bytes is a file of secrets as far as every scanner is
 * concerned, and the tests do not need the bytes to be stable.
 */
export function keyOf(length: number): Buffer {
  return randomBytes(length);
}

/** Eight byte ids, so every keyring in the tests has a uniform width. */
export const ID_A = 'key-2026';
export const ID_B = 'key-2027';

export function pinFor(overrides: Partial<FramePinConfig> = {}): FramePin {
  const base: FramePinConfig = {
    suite: 'aes-256-gcm',
    keys: [{ id: ID_A, key: keyOf(32) }],
  };
  return createFramePin({ ...base, ...overrides } as FramePinConfig);
}

export function bytes(text: string): Buffer {
  return Buffer.from(text, 'utf8');
}

export function text(value: Uint8Array): string {
  return Buffer.from(value).toString('utf8');
}

/** Returns a copy of `frame` with byte `offset` flipped. */
export function flipByte(frame: Uint8Array, offset: number): Buffer {
  const copy = Buffer.from(frame);
  const current = copy.readUInt8(offset);
  copy.writeUInt8(current ^ 0xff, offset);
  return copy;
}

/** Returns a copy of `frame` with `patch` written at `offset`. */
export function patchBytes(frame: Uint8Array, offset: number, patch: Uint8Array): Buffer {
  const copy = Buffer.from(frame);
  Buffer.from(patch).copy(copy, offset);
  return copy;
}

export interface Thrown {
  code: string;
  message: string;
}

/** Runs `fn` and returns the AeadFrameError it threw, or fails loudly. */
export function caught(fn: () => unknown): Thrown {
  try {
    fn();
  } catch (error) {
    const thrown = error as { code?: unknown; message?: unknown; name?: unknown };
    if (thrown.name !== 'AeadFrameError') {
      throw new Error(`expected an AeadFrameError but got ${String(thrown.name)}: ${String(thrown.message)}`);
    }
    return { code: String(thrown.code), message: String(thrown.message) };
  }
  throw new Error('expected a throw, but the call returned normally');
}
