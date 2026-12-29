#!/usr/bin/env node
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { canonicalJson } from '../lib/canonical.mjs';

const outIdx = process.argv.indexOf('--out');
const root = outIdx !== -1 && process.argv[outIdx + 1] ? path.resolve(process.argv[outIdx + 1]) : path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const examples = path.join(root, 'examples');
const goldenDir = path.join(examples, 'golden-bundle');
const tamperedDir = path.join(examples, 'tampered-bundle');
const keyDir = path.join(root, 'keys');
const publicKeyFile = path.join(keyDir, 'public.ed25519.pem');
const expectedHeadFile = path.join(examples, 'expected-head.txt');
const artifactNames = ['audit-log.jsonl', 'traces.jsonl', 'approvals.jsonl', 'subblocks-state.jsonl'];
const genesis = '0'.repeat(64);
const sha256 = value => crypto.createHash('sha256').update(value).digest('hex');
const lines = records => records.map(record => `${canonicalJson(record)}\n`).join('');
const writeBundle = (target, manifest, artifacts, signature) => {
  fs.mkdirSync(target);
  fs.writeFileSync(path.join(target, 'manifest.json'), `${canonicalJson(manifest)}\n`, { flag: 'wx' });
  for (const [name, text] of Object.entries(artifacts)) fs.writeFileSync(path.join(target, name), text, { encoding: 'utf8', flag: 'wx' });
  fs.writeFileSync(path.join(target, 'signature.ed25519'), `${signature}\n`, { encoding: 'utf8', flag: 'wx' });
};

for (const target of [goldenDir, tamperedDir, publicKeyFile, expectedHeadFile]) {
  if (fs.existsSync(target)) throw new Error(`Refusing to overwrite existing output: ${path.basename(target)}`);
}
fs.mkdirSync(examples, { recursive: true });
fs.mkdirSync(keyDir, { recursive: true });

const entries = [
  { type: 'agent.task.received', data: { runId: 'demo-run-01', summary: 'Review a sample configuration' } },
  { type: 'agent.plan.created', data: { runId: 'demo-run-01', steps: 3 } },
  { type: 'tool.call.started', data: { runId: 'demo-run-01', tool: 'read_file' } },
  { type: 'tool.call.completed', data: { runId: 'demo-run-01', tool: 'read_file', result: 'accepted' } },
  { type: 'approval.requested', data: { runId: 'demo-run-01', id: 'approval-demo-01' } },
  { type: 'approval.approved', data: { runId: 'demo-run-01', id: 'approval-demo-01' } },
  { type: 'agent.task.completed', data: { runId: 'demo-run-01', outcome: 'verified' } },
  { type: 'agent.report.created', data: { runId: 'demo-run-01', format: 'summary' } }
];
let previous = genesis;
const audit = entries.map((item, index) => {
  const entry = { seq: index + 1, ts: new Date(Date.UTC(2026, 0, 1, 10, index)).toISOString(), type: item.type, prevHash: previous, data: item.data };
  const { hash: _ignored, ...withoutHash } = entry;
  entry.hash = sha256(`${entry.prevHash}\n${canonicalJson(withoutHash)}`);
  previous = entry.hash;
  return entry;
});
const traces = [
  { timestamp: '2026-01-01T10:02:30.000Z', runId: 'demo-run-01', tool: 'read_file', status: 'completed', durationMs: 14 },
  { timestamp: '2026-01-01T10:03:00.000Z', runId: 'demo-run-01', tool: 'approval_gate', status: 'approved', durationMs: 2 },
  { timestamp: '2026-01-01T10:06:00.000Z', runId: 'demo-run-01', tool: 'report', status: 'completed', durationMs: 8 }
];
const approvals = [{ id: 'approval-demo-01', status: 'approved', requestedAt: 1767261780000, decidedAt: 1767261780000 }];
const checkpoints = [
  { id: 'demo-step-01', parentBlockId: 'demo-run-01', at: 1767261720000, state: 'running', status: 'active', instructionSha256: sha256('Review a sample configuration') },
  { id: 'demo-step-01', parentBlockId: 'demo-run-01', at: 1767261960000, state: 'completed', status: 'ok', instructionSha256: sha256('Review a sample configuration') }
];
const artifacts = {
  'audit-log.jsonl': lines(audit),
  'traces.jsonl': lines(traces),
  'approvals.jsonl': lines(approvals),
  'subblocks-state.jsonl': lines(checkpoints)
};
const manifest = {
  format: 'kokpit-incident-bundle/1',
  createdAt: '2026-01-01T10:10:00.000Z',
  filter: { from: null, to: null, block: null },
  blockIds: null,
  source: { auditChainOk: true, auditTotal: audit.length, auditHead: previous },
  audit: { count: audit.length, firstSeq: 1, lastSeq: audit.length, anchorPrevHash: genesis, expectedHead: previous,
    segments: [{ firstSeq: 1, lastSeq: audit.length, anchorPrevHash: genesis }] },
  artifacts: Object.fromEntries(artifactNames.map(name => [name, {
    sha256: sha256(artifacts[name]), bytes: Buffer.byteLength(artifacts[name], 'utf8'),
    count: artifacts[name].trim() ? artifacts[name].trimEnd().split('\n').length : 0
  }]))
};
manifest.bundleSha256 = sha256(canonicalJson(manifest));
const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
const publicPem = publicKey.export({ type: 'spki', format: 'pem' });
const signature = crypto.sign(null, Buffer.from(`${canonicalJson(manifest)}\n`, 'utf8'), privateKey).toString('base64');
const tamperedArtifacts = { ...artifacts };
const original = artifacts['audit-log.jsonl'];
const needle = '"result":"accepted"';
if (!original.includes(needle)) throw new Error('Expected synthetic audit text was not found');
tamperedArtifacts['audit-log.jsonl'] = original.replace(needle, '"result":"Accepted"');
const changed = [...original].filter((character, index) => character !== [...tamperedArtifacts['audit-log.jsonl']][index]).length;
if (changed !== 1) throw new Error('Tampering must change exactly one character');

fs.writeFileSync(publicKeyFile, publicPem, { encoding: 'utf8', flag: 'wx' });
fs.writeFileSync(expectedHeadFile, `${previous}\n`, { encoding: 'utf8', flag: 'wx' });
writeBundle(goldenDir, manifest, artifacts, signature);
writeBundle(tamperedDir, manifest, tamperedArtifacts, signature);
console.log(`Generated golden bundle; expected head: ${previous}`);
console.log(`Demo public key SHA-256: ${sha256(publicPem)}`);
