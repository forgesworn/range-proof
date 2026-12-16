// Deterministic randomness hook: the parity harness depends on proofs being
// reproducible byte for byte from a fixed stream.
import { describe, it, expect, afterEach } from 'vitest';
import { createRangeProof, verifyRangeProof } from '../src/index.js';
import { setRandomBytesSource } from '../src/testing.js';

/** Counter-based stream: draw n has a distinct, reproducible value. */
function counterSource() {
  let n = 0;
  return () => {
    const bytes = new Uint8Array(32);
    n++;
    new DataView(bytes.buffer).setUint32(0, n, false);
    new DataView(bytes.buffer).setUint32(28, 0xdeadbeef, false);
    return bytes;
  };
}

afterEach(() => setRandomBytesSource(null));

describe('deterministic randomness', () => {
  it('produces identical proofs from the same stream', () => {
    setRandomBytesSource(counterSource());
    const a = createRangeProof(42, 0, 255, 'ctx');

    setRandomBytesSource(counterSource());
    const b = createRangeProof(42, 0, 255, 'ctx');

    expect(JSON.stringify(a)).toBe(JSON.stringify(b));
    expect(verifyRangeProof(a, 0, 255, 'ctx')).toBe(true);
  });

  it('consumes the stream in a fixed order', () => {
    let draws = 0;
    const base = counterSource();
    setRandomBytesSource(() => {
      draws++;
      return base();
    });
    createRangeProof(1, 0, 1, 'ctx');
    // one blinding factor, then per bit: r_i, k, fakeE, fakeS, for both halves
    const bits = 1;
    expect(draws).toBe(1 + bits * 4 * 2 + 2);
  });

  it('returns to platform randomness when cleared', () => {
    const a = createRangeProof(42, 0, 255);
    const b = createRangeProof(42, 0, 255);
    expect(a.commitment).not.toBe(b.commitment);
  });

  it('rejects a source that does not return 32 bytes', () => {
    setRandomBytesSource(() => new Uint8Array(31));
    expect(() => createRangeProof(1, 0, 1)).toThrow('Randomness source must return 32 bytes');
  });
});
