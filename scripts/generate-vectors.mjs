// Generates the golden vectors the native implementation must reproduce
// byte for byte. Run after `npm run build`.
//
// The proof stream is defined here and must be reimplemented identically on
// any native side:
//   draw(i) = SHA-256(utf8('rp-vector-v1') || utf8(seed) || u32be(i))

import { createHash } from 'node:crypto';
import { writeFileSync, mkdirSync } from 'node:fs';
import { createRangeProof, verifyRangeProof, createAgeRangeProof, verifyAgeRangeProof, commit } from '../dist/index.js';
import { setRandomBytesSource } from '../dist/testing.js';

const STREAM_TAG = 'rp-vector-v1';

function u32be(n) {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(n >>> 0, 0);
  return b;
}

export function makeStream(seed) {
  let i = 0;
  return () => createHash('sha256').update(STREAM_TAG).update(seed).update(u32be(i++)).digest();
}

function proveWith(seed, value, min, max, context) {
  setRandomBytesSource(makeStream(seed));
  try {
    return createRangeProof(value, min, max, context);
  } finally {
    setRandomBytesSource(null);
  }
}

const CASES = [
  { name: 'bits-1-min', value: 0, min: 0, max: 1, context: undefined },
  { name: 'bits-1-max', value: 1, min: 0, max: 1, context: undefined },
  { name: 'bits-4-bound', value: 15, min: 0, max: 15, context: 'ctx-a' },
  { name: 'bits-8-age', value: 25, min: 18, max: 150, context: 'a'.repeat(64) },
  { name: 'bits-8-mid', value: 100, min: 64, max: 191, context: undefined },
  { name: 'bits-16', value: 12345, min: 0, max: 65535, context: 'subject' },
  { name: 'bits-32-zero', value: 0, min: 0, max: 4294967295, context: 'zero' },
  { name: 'bits-32-mid', value: 2147483648, min: 0, max: 4294967295, context: undefined },
  { name: 'bits-32-max', value: 4294967295, min: 0, max: 4294967295, context: 'max' },
  { name: 'bits-32-offset', value: 3000000000, min: 2000000000, max: 4294967295, context: 'offset' },
  { name: 'ctx-1024', value: 7, min: 0, max: 255, context: 'x'.repeat(1024) },
];

const COMMITMENTS = [
  { value: 0, blinding: '0000000000000000000000000000000000000000000000000000000000000001' },
  { value: 42, blinding: '0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0' },
  { value: 4294967295, blinding: '7ffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140' },
];

const out = {
  version: 1,
  stream: `sha256(utf8('${STREAM_TAG}') || utf8(seed) || u32be(i))`,
  cases: [],
  commitments: [],
  tampered: [],
};

for (const c of CASES) {
  const seed = `seed-${c.name}`;
  const proof = proveWith(seed, c.value, c.min, c.max, c.context);
  const ok = verifyRangeProof(proof, c.min, c.max, c.context);
  if (!ok) throw new Error(`vector ${c.name} does not verify`);
  out.cases.push({ ...c, seed, bits: proof.bits, proof });
}

for (const c of COMMITMENTS) {
  const r = commit(c.value, BigInt('0x' + c.blinding));
  out.commitments.push({ ...c, commitment: r.commitment });
}

// Tampered proofs: each must verify false.
const base = proveWith('seed-tamper', 42, 0, 255, 'tamper');

function flip(hex, i = 10) {
  const c = hex.split('');
  const ch = c[i];
  c[i] = ch === 'a' ? 'b' : 'a';
  return c.join('');
}

const mutations = {
  'commitment-flipped': (p) => ({ ...p, commitment: flip(p.commitment) }),
  'lower-commitment-swapped': (p) => ({ ...p, lowerCommitment: p.upperCommitment }),
  'sum-binding-e-flipped': (p) => ({ ...p, sumBindingE: flip(p.sumBindingE, 4) }),
  'commit-binding-s-flipped': (p) => ({ ...p, commitBindingS: flip(p.commitBindingS, 60) }),
  'bit-proof-scalar-flipped': (p) => {
    const lower = p.lowerProof.map((b, i) => (i === 3 ? { ...b, s1: flip(b.s1, 20) } : b));
    return { ...p, lowerProof: lower };
  },
  'bits-lowered': (p) => ({ ...p, bits: p.bits - 1 }),
  'context-swapped': (p) => ({ ...p, context: 'other' }),
};

for (const [name, mutate] of Object.entries(mutations)) {
  const t = mutate(base);
  out.tampered.push({ name, proof: t, expect: verifyRangeProof(t, 0, 255, 'tamper') });
}

// Age helper must agree with the general API over the same stream.
{
  setRandomBytesSource(makeStream('seed-age'));
  const a = createAgeRangeProof(25, '18+', 'abc');
  setRandomBytesSource(null);
  const b = proveWith('seed-age', 25, 18, 150, 'abc');
  if (JSON.stringify(a) !== JSON.stringify(b)) throw new Error('age helper diverges');
  if (!verifyAgeRangeProof(a, '18+', 'abc')) throw new Error('age helper does not verify');
}

mkdirSync(new URL('../vectors', import.meta.url), { recursive: true });
writeFileSync(new URL('../vectors/range-proof-v1.json', import.meta.url), JSON.stringify(out, null, 1) + '\n');
console.log(`wrote ${out.cases.length} cases, ${out.commitments.length} commitments, ${out.tampered.length} tampered`);
for (const t of out.tampered) console.log(`  ${t.name.padEnd(26)} expect=${t.expect}`);

// --- Rust source form, so the native crate needs no JSON parser ---

const rs = (s) => (s === undefined || s === null ? 'None' : `Some(${JSON.stringify(s)})`);
const bits = (arr) =>
  arr.map((b) => `        BitProof { c: ${JSON.stringify(b.commitment)}, e0: ${JSON.stringify(b.e0)}, s0: ${JSON.stringify(b.s0)}, e1: ${JSON.stringify(b.e1)}, s1: ${JSON.stringify(b.s1)} },`).join('\n');

const proofLit = (p) => `Proof {
        commitment: ${JSON.stringify(p.commitment)},
        min: ${p.min}, max: ${p.max}, bits: ${p.bits},
        lower: &[
${bits(p.lowerProof)}
        ],
        upper: &[
${bits(p.upperProof)}
        ],
        lower_commitment: ${JSON.stringify(p.lowerCommitment)},
        upper_commitment: ${JSON.stringify(p.upperCommitment)},
        sum_binding_e: ${JSON.stringify(p.sumBindingE)},
        sum_binding_s: ${JSON.stringify(p.sumBindingS)},
        commit_binding_e: ${JSON.stringify(p.commitBindingE)},
        commit_binding_s: ${JSON.stringify(p.commitBindingS)},
        context: ${rs(p.context)},
    }`;

const rsLines = [
  '// Generated by scripts/generate-vectors.mjs in @forgesworn/range-proof.',
  '// Do not edit. Regenerate with: node scripts/generate-vectors.mjs',
  '#![allow(clippy::all)]',
  '#![allow(dead_code)]',
  '',
  `pub const STREAM_TAG: &str = ${JSON.stringify(STREAM_TAG)};`,
  '',
  'pub struct BitProof { pub c: &\'static str, pub e0: &\'static str, pub s0: &\'static str, pub e1: &\'static str, pub s1: &\'static str }',
  'pub struct Proof {',
  '    pub commitment: &\'static str,',
  '    pub min: u64, pub max: u64, pub bits: u32,',
  '    pub lower: &\'static [BitProof],',
  '    pub upper: &\'static [BitProof],',
  '    pub lower_commitment: &\'static str,',
  '    pub upper_commitment: &\'static str,',
  '    pub sum_binding_e: &\'static str,',
  '    pub sum_binding_s: &\'static str,',
  '    pub commit_binding_e: &\'static str,',
  '    pub commit_binding_s: &\'static str,',
  '    pub context: Option<&\'static str>,',
  '}',
  'pub struct Case { pub name: &\'static str, pub value: u64, pub min: u64, pub max: u64, pub context: Option<&\'static str>, pub seed: &\'static str, pub proof: Proof }',
  'pub struct Commitment { pub value: u64, pub blinding: &\'static str, pub commitment: &\'static str }',
  'pub struct Tampered { pub name: &\'static str, pub proof: Proof }',
  '',
  'pub const CASES: &[Case] = &[',
  ...out.cases.map(
    (c) => `    Case {
        name: ${JSON.stringify(c.name)}, value: ${c.value}, min: ${c.min}, max: ${c.max},
        context: ${rs(c.context)}, seed: ${JSON.stringify(c.seed)},
        proof: ${proofLit(c.proof)},
    },`
  ),
  '];',
  '',
  'pub const COMMITMENTS: &[Commitment] = &[',
  ...out.commitments.map(
    (c) => `    Commitment { value: ${c.value}, blinding: ${JSON.stringify(c.blinding)}, commitment: ${JSON.stringify(c.commitment)} },`
  ),
  '];',
  '',
  'pub const TAMPERED: &[Tampered] = &[',
  ...out.tampered.map((t) => `    Tampered { name: ${JSON.stringify(t.name)}, proof: ${proofLit(t.proof)} },`),
  '];',
  '',
];
writeFileSync(new URL('../vectors/range-proof-v1.rs', import.meta.url), rsLines.join('\n'));
console.log('wrote vectors/range-proof-v1.rs');
