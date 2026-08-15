# aead-frame-pin

An AEAD envelope format whose reader never asks the message how long anything is.

```ts
import { createFramePin } from 'aead-frame-pin';

const pin = createFramePin({
  suite: 'aes-256-gcm',
  keys: [{ id: 'key-2026', key: keyBytes }],   // 32 raw bytes, ids all one width
});

const frame = pin.seal({
  keyId: 'key-2026',
  plaintext: new TextEncoder().encode('account balance'),
  aad: { table: 'ledger', row: '4821' },
});

const { plaintext, keyId } = pin.open(frame, { aad: { table: 'ledger', row: '4821' } });
```

The frame is

```
magic(4) | version(1) | suite(1) | keyId(K) | iv(N) | ciphertext | tag(T)
```

and K, N and T are properties of the policy the consumer was configured with, not fields inside the buffer. Zero runtime dependencies, Node builtins only.

## The obvious version reads its sizes out of the message

Put a tag length byte in the header, take the tag as the trailing bytes it indicates, and Node will go along with it. A GCM decipher created without an `authTagLength` option accepts 4, 8, 12, 13, 14, 15 and 16 byte tags from `setAuthTag`, and emits nothing louder than a deprecation warning:

```
DeprecationWarning: Using AES-GCM authentication tags of less than 128 bits
without specifying the authTagLength option when initializing decryption is deprecated.
```

A frame rewritten to declare a 4 byte tag therefore drops the cost of a forgery from one attempt in 2^128 to one in four billion. `final()` returns plaintext. Nothing logs an error. And because a GCM tag truncation is a prefix of the full tag, the rewrite is not even a forgery: chop twelve bytes off a valid frame, set the length byte to 4, and it verifies. `test/pinning.test.ts` does exactly that against a decoder written the obvious way, and the assertion is that it succeeds.

The IV field is the same bug pointing the other way. `createCipheriv('aes-256-gcm', key, Buffer.alloc(1))` returns a working cipher with a one byte nonce. A producer configured that way emits frames that round trip perfectly while the nonce space is 256 values, and a repeated GCM nonce under one key does not merely repeat keystream: it exposes the GHASH authentication subkey, after which tags can be forged for arbitrary messages.

Header binding is the third gap. The obvious layout puts the key id and the format version in a header, uses them to select the key, and never passes them to `setAAD`. The fields that steer key selection are then covered by no authentication at all. Where a rotation has aliased two ids onto the same key material, which is what every rotation looks like halfway through, a frame relabelled from one id to the other opens and is reported under the id the attacker wrote. Everything downstream that routes, meters or authorises on key id is now doing so on an attacker's choice.

All three produce a decoder that passes every round trip test, because a round trip test only ever feeds the decoder frames its own encoder produced.

## What this does instead

**No length fields anywhere.** Not for the IV, not for the tag, not for the key id, not for the ciphertext. Every boundary is arithmetic on policy constants and the buffer length, so there is no field to rewrite. `open` takes the trailing `policy.tagLength` bytes as the tag whatever the sender intended, which means a truncated frame reads ciphertext as tag material and fails, rather than reading a smaller tag and passing.

Removing the key id length field is what forces key ids to be a fixed width. The config refuses a keyring whose ids are not all the same byte length, and says so:

```
The key id "longer-id" is 9 bytes but this keyring is pinned to 8 byte ids. Ids must all
be the same width because the frame carries no length field to say where the id ends [...]
```

**`authTagLength` is passed on both sides, always.** Both cipher factories are wrapped in one place so no call site can forget the option. With it set, `setAuthTag` enforces the pinned length, which is the difference between a 2^128 forgery cost and a 2^32 one. The tag length itself comes from a small allowlist per suite: GCM tags below 96 bits are refused outright rather than gated behind a flag, and 96 to 120 bit tags need `allowTruncatedTag: true` alongside the number, because truncating a tag is a security decision and not a formatting one.

**IV lengths come from the same kind of allowlist.** GCM accepts 12 to 16, defaulting to 12, since a 96 bit IV is used directly as the initial counter block and anything else is folded through GHASH first. ChaCha20-Poly1305 accepts 12 and nothing else, because RFC 8439 fixes it. A per call `iv` is available for counter based nonce schemes and for deterministic tests, and its length is checked against the policy before it reaches Node.

**The whole header is associated data.** `setAAD` receives the magic, version, suite id and key id bytes exactly as they appeared, so rewriting one byte of any of them makes the frame fail to open. The version and suite bytes still travel in the frame, but they are compared against the policy and discarded: they exist so that "your producer is on version 2 and this consumer is pinned to version 1" is a diagnosable condition instead of an indistinguishable authentication failure. Neither ever selects behaviour.

**The pinned sizes are associated data too, even though they are not in the frame.** This one is easy to miss. Because a 12 byte GCM tag is literally the first 12 bytes of the 16 byte one, a frame sealed with a full tag and then truncated by four bytes would verify against a decoder pinned to 12, so two deployments that pin different tag lengths against the same key would partially interoperate and the shorter one would silently accept the longer one's traffic at half the forgery cost. Binding the pinned IV and tag lengths into the AAD means those two policies produce different tags over the same plaintext and neither can read the other at all.

**Caller context is length prefixed.** `aad` takes raw bytes or a `Record<string, string>`. The map is encoded as a sorted, length prefixed sequence rather than joined with separators, because `k=v&k=v` renders `{ user: 'a&role=admin' }` and `{ user: 'a', role: 'admin' }` identically, and a value the user controls can then manufacture a field the user does not. Sorting is by UTF-8 byte order via `Buffer.compare`, not the default `Array.sort`, which compares UTF-16 code units and disagrees for astral plane characters: a sender and receiver that disagree about the order produce different associated data and every frame fails to open.

**One message for every authentication failure.** Wrong key, altered ciphertext, rewritten header and mismatched associated data all raise `authFailed` with byte for byte identical text. A decoder that names the cause answers questions an attacker cannot otherwise ask, and a forgery search is a sequence of exactly those questions. The OpenSSL error is dropped rather than chained, for the same reason. Structural refusals (`notAFrame`, `frameTooShort`, `versionMismatch`, `suiteMismatch`, `unknownKey`) are decided before any key material is touched and do report in full, because they describe bytes the sender already chose.

**Configuration errors surface at startup.** The suite exists in this Node build, the key lengths match the suite, the key ids are uniform printable ASCII, and the key material is not an uninitialised `Buffer.alloc` of zeroes. That last check has caught a real class of mistake: an environment variable that resolved to nothing becomes 32 zero bytes and encrypts everything under a key an attacker can guess in one try.

## Known limitations

**The nonce budget is a guard rail, not a guarantee.** `maxSealsPerKey` (default 2^32, the point at which random 96 bit nonce collision stops being negligible) is counted in memory, per process. A restart resets it and ten replicas each get the full budget. For a hard bound, drive a counter based nonce yourself and pass it as `iv`.

**Explicit IVs are not checked for reuse.** Passing `iv` moves nonce uniqueness entirely onto the caller. This module checks the length and nothing else, because remembering every nonce ever used is unbounded state.

**Nothing here prevents replay.** A frame that opened once opens again, forever, as long as the key is in the keyring. Bind a sequence number, a message id or a timestamp through `aad` if replay matters.

**Associated data does not travel in the frame.** Both sides must agree on it out of band, and when they do not agree the only symptom is `authFailed`, which by design does not say that the aad was the problem. The error text names it as the usual cause, which is the most that can be said without becoming an oracle.

**No streaming, no chunking.** `seal` and `open` take and return whole buffers, so the plaintext, the ciphertext and the frame are all in memory at once. There is no incremental interface and no support for a payload larger than a Node Buffer.

**Key material is held in ordinary Buffers and is never zeroed.** Node offers no way to guarantee erasure, keep a Buffer out of a core dump, or keep it from being copied by the garbage collector. If that matters, keep the keys in an HSM or a KMS and do not hand them to this module.

**A frame cannot be read without the policy that wrote it.** That is the point, but it has a cost: an archive of frames needs its suite, IV length, tag length, key id width and format version recorded somewhere alongside, or it is unreadable. The magic, version and suite bytes narrow it down and `inspect()` will report them, but the sizes are genuinely not in the file.

**`inspect()` returns unauthenticated data.** Everything it reports was chosen by whoever handed you the buffer. It is for logs and for telling a version skew apart from an attack. Route on the `keyId` that `open` returns, never on the one `inspect` reports.

**Structural refusals are distinguishable by timing.** They return before any decryption happens. They only reveal the magic, version, suite id and key id, all of which the sender wrote, so this is a deliberate trade rather than an oversight.

## Test

```bash
npm install
npm test   # 121 tests: tag downgrade, nonce collapse, header relabelling, splicing, aad canonicalisation
```

The adversarial tests build the obvious decoder alongside the pinned one and assert that the obvious one is fooled: the 4 byte tag downgrade succeeds against it, the 1 byte nonce round trips through it, and the key id relabelling opens and is misattributed. The same inputs against `open` are `authFailed`.

## License

MIT
