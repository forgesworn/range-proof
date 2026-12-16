// Test-only entry point. Never import this from production code.
//
// Exposed so that the native implementation can be compared byte for byte
// against this one, and so tests can build reproducible proofs.

export { setRandomBytesSource, type RandomBytesSource } from './rng.js';
