// Randomness source for scalar generation.
//
// Production code uses the platform CSPRNG through @noble/curves. Tests (and
// the native parity harness) may install a deterministic source so that two
// implementations can be compared byte for byte.
//
// The install function is deliberately not exported from the package root:
// it is reachable only through the `./testing` subpath, which callers must
// never ship. A swapped source makes proofs reproducible; it does not weaken
// them for a verifier, but it does destroy unlinkability for the prover.

import { secp256k1 } from '@noble/curves/secp256k1.js';

/** Returns 32 uniformly random bytes. */
export type RandomBytesSource = () => Uint8Array;

let source: RandomBytesSource | null = null;

/**
 * Install (or clear, with `null`) a deterministic randomness source.
 * Test-only: see the warning at the top of this file.
 */
export function setRandomBytesSource(fn: RandomBytesSource | null): void {
  source = fn;
}

/** Draw 32 random bytes from the active source. */
export function randomBytes(): Uint8Array {
  const bytes = source === null ? secp256k1.utils.randomSecretKey() : source();
  if (!(bytes instanceof Uint8Array) || bytes.length !== 32) {
    throw new Error('Randomness source must return 32 bytes');
  }
  return bytes;
}
