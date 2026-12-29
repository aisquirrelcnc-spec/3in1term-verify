import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { test } from 'node:test';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadBundle, verifyBundle } from '../bin/verify-bundle.mjs';
import { canonicalJson } from '../lib/canonical.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const cli = path.join(root, 'bin', 'verify-bundle.mjs');
const generator = path.join(root, 'scripts', 'make-golden-bundle.mjs');
const goldenDir = path.join(root, 'examples', 'golden-bundle');
const tamperedDir = path.join(root, 'examples', 'tampered-bundle');
const head = fs.readFileSync(path.join(root, 'examples', 'expected-head.txt'), 'utf8').trim();
const pubkey = path.join(root, 'keys', 'public.ed25519.pem');
const pubkeyObj = crypto.createPublicKey(fs.readFileSync(pubkey, 'utf8'));
const goldenBundleSha = JSON.parse(fs.readFileSync(path.join(goldenDir, 'manifest.json'), 'utf8')).bundleSha256;
const sha256 = value => crypto.createHash('sha256').update(value).digest('hex');
const run = (...args) => spawnSync(process.execPath, [cli, ...args], { cwd: root, encoding: 'utf8' });

test('--help and -h print usage and exit 0', () => {
  for (const flag of ['--help', '-h']) {
    const result = run(flag);
    assert.equal(result.status, 0);
    assert.match(result.stdout, /Usage:/);
    assert.equal(result.stderr, '');
  }
});

function withTempDir(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), '3in1term-verify-'));
  try {
    return fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

function cloneGolden() {
  const loaded = loadBundle(goldenDir);
  return {
    format: loaded.format,
    manifest: structuredClone(loaded.manifest),
    artifacts: { ...loaded.artifacts },
    signature: loaded.signature,
    extraFiles: [],
  };
}

function rebuildManifest(bundle, { signKey } = {}) {
  const auditRows = bundle.artifacts['audit-log.jsonl']
    .trim()
    .split('\n')
    .filter(Boolean)
    .map(line => JSON.parse(line));
  let prev = bundle.manifest.audit.anchorPrevHash;
  const rebuiltAudit = auditRows.map(entry => {
    const { hash: _ignored, ...rest } = entry;
    rest.prevHash = prev;
    const hash = sha256(`${prev}\n${canonicalJson(rest)}`);
    prev = hash;
    return { ...rest, hash };
  });
  bundle.artifacts['audit-log.jsonl'] = rebuiltAudit.map(row => `${canonicalJson(row)}\n`).join('');
  bundle.manifest.audit.count = rebuiltAudit.length;
  bundle.manifest.audit.firstSeq = rebuiltAudit[0]?.seq ?? null;
  bundle.manifest.audit.lastSeq = rebuiltAudit.at(-1)?.seq ?? null;
  bundle.manifest.audit.expectedHead = rebuiltAudit.at(-1)?.hash ?? null;
  bundle.manifest.audit.segments = [{
    firstSeq: bundle.manifest.audit.firstSeq,
    lastSeq: bundle.manifest.audit.lastSeq,
    anchorPrevHash: bundle.manifest.audit.anchorPrevHash,
  }];
  for (const [name, text] of Object.entries(bundle.artifacts)) {
    if (bundle.manifest.artifacts[name]) {
      bundle.manifest.artifacts[name] = {
        sha256: sha256(text),
        bytes: Buffer.byteLength(text, 'utf8'),
        count: text.trim() ? text.trimEnd().split('\n').length : 0,
      };
    }
  }
  const { bundleSha256: _old, ...body } = bundle.manifest;
  bundle.manifest.bundleSha256 = sha256(canonicalJson(body));
  if (signKey) {
    bundle.signature = crypto.sign(null, Buffer.from(`${canonicalJson(bundle.manifest)}\n`, 'utf8'), signKey).toString('base64');
  } else {
    delete bundle.signature;
  }
  return bundle;
}

test('golden bundle verifies with expected head and Ed25519 public key', () => {
  const result = run(goldenDir, '--strict', '--expected-head', head, '--pubkey', pubkey);
  assert.equal(result.status, 0, result.stderr || result.stdout);
  assert.match(result.stdout, /CHAIN OK/);
});

test('tampered bundle fails integrity verification', () => {
  const result = run(tamperedDir, '--expected-head', head, '--pubkey', pubkey);
  assert.equal(result.status, 1, result.stderr || result.stdout);
  assert.match(result.stderr, /MISMATCH/);
});

test('strict mode without an external head anchor returns warning exit code 3', () => {
  const result = run(goldenDir, '--pubkey', pubkey, '--strict');
  assert.equal(result.status, 3, result.stderr || result.stdout);
  assert.match(result.stdout, /NO_HEAD_ANCHOR/);
});

test('strict mode accepts --expect-bundle with --pubkey as external anchor', () => {
  const result = run(goldenDir, '--strict', '--expect-bundle', goldenBundleSha, '--pubkey', pubkey);
  assert.equal(result.status, 0, result.stderr || result.stdout);
  assert.match(result.stdout, /CHAIN OK/);
});

test('--expect-bundle mismatch fails with BUNDLE_EXPECTED_MISMATCH', () => {
  const wrongBundle = 'f'.repeat(64);
  const result = run(goldenDir, '--expect-bundle', wrongBundle, '--pubkey', pubkey);
  assert.equal(result.status, 1, result.stderr || result.stdout);
  assert.match(result.stderr, /BUNDLE_EXPECTED_MISMATCH/);
});

test('directory bundle and JSON bundle file verify identically even with pretty-printed manifest.json', () => {
  withTempDir(dir => {
    const loaded = loadBundle(goldenDir);
    const jsonFile = path.join(dir, 'bundle.json');
    fs.writeFileSync(jsonFile, JSON.stringify({
      format: loaded.format,
      manifest: loaded.manifest,
      artifacts: loaded.artifacts,
      signature: loaded.signature.trim(),
    }, null, 2), 'utf8');

    const prettyDir = path.join(dir, 'pretty-dir');
    fs.cpSync(goldenDir, prettyDir, { recursive: true });
    fs.writeFileSync(path.join(prettyDir, 'manifest.json'), JSON.stringify(loaded.manifest, null, 2) + '\n', 'utf8');

    const jsonRes = run(jsonFile, '--strict', '--expected-head', head, '--pubkey', pubkey, '--json');
    const dirRes = run(prettyDir, '--strict', '--expected-head', head, '--pubkey', pubkey, '--json');
    assert.equal(jsonRes.status, 0, jsonRes.stderr || jsonRes.stdout);
    assert.equal(dirRes.status, 0, dirRes.stderr || dirRes.stdout);
    assert.deepEqual(JSON.parse(jsonRes.stdout), JSON.parse(dirRes.stdout));
  });
});

test('--json flag outputs structured verification result with strict and exitCode', () => {
  const result = run(goldenDir, '--strict', '--expected-head', head, '--pubkey', pubkey, '--json');
  assert.equal(result.status, 0, result.stderr || result.stdout);
  const payload = JSON.parse(result.stdout);
  assert.equal(payload.ok, true);
  assert.equal(payload.strict, true);
  assert.equal(payload.exitCode, 0);
  assert.equal(payload.summary.signature, 'valid');
  assert.deepEqual(payload.warnings, []);
  assert.deepEqual(payload.failures, []);
});

test('signature verified with wrong Ed25519 key fails with SIGNATURE_INVALID', () => {
  withTempDir(dir => {
    const other = crypto.generateKeyPairSync('ed25519');
    const otherPub = path.join(dir, 'other.pem');
    fs.writeFileSync(otherPub, other.publicKey.export({ type: 'spki', format: 'pem' }), 'utf8');
    const result = run(goldenDir, '--expected-head', head, '--pubkey', otherPub);
    assert.equal(result.status, 1, result.stderr || result.stdout);
    assert.match(result.stderr, /SIGNATURE_INVALID/);
  });
});

test('unsigned bundle with --pubkey fails with SIGNATURE_MISSING', () => {
  withTempDir(dir => {
    const unsignedDir = path.join(dir, 'unsigned');
    fs.cpSync(goldenDir, unsignedDir, { recursive: true });
    fs.unlinkSync(path.join(unsignedDir, 'signature.ed25519'));
    const result = run(unsignedDir, '--expected-head', head, '--pubkey', pubkey);
    assert.equal(result.status, 1, result.stderr || result.stdout);
    assert.match(result.stderr, /SIGNATURE_MISSING/);
  });
});

test('unsigned bundle without --pubkey warns SIGNATURE_ABSENT and NO_BUNDLE_ANCHOR in --strict mode', () => {
  withTempDir(dir => {
    const unsignedDir = path.join(dir, 'unsigned');
    fs.cpSync(goldenDir, unsignedDir, { recursive: true });
    fs.unlinkSync(path.join(unsignedDir, 'signature.ed25519'));
    const result = run(unsignedDir, '--expected-head', head, '--strict', '--json');
    assert.equal(result.status, 3, result.stderr || result.stdout);
    const payload = JSON.parse(result.stdout);
    const codes = payload.warnings.map(w => w.code);
    assert.ok(codes.includes('SIGNATURE_ABSENT'), `expected SIGNATURE_ABSENT in ${codes}`);
    assert.ok(codes.includes('NO_BUNDLE_ANCHOR'), `expected NO_BUNDLE_ANCHOR in ${codes}`);
  });
});

test('signed bundle without --pubkey warns SIGNATURE_UNVERIFIED and NO_BUNDLE_ANCHOR in --strict mode', () => {
  const result = run(goldenDir, '--expected-head', head, '--strict', '--json');
  assert.equal(result.status, 3, result.stderr || result.stdout);
  const payload = JSON.parse(result.stdout);
  const codes = payload.warnings.map(w => w.code);
  assert.ok(codes.includes('SIGNATURE_UNVERIFIED'), `expected SIGNATURE_UNVERIFIED in ${codes}`);
  assert.ok(codes.includes('NO_BUNDLE_ANCHOR'), `expected NO_BUNDLE_ANCHOR in ${codes}`);
});

test('non-Ed25519 public key (RSA) returns usage error exit code 2', () => {
  withTempDir(dir => {
    const rsa = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    const rsaPub = path.join(dir, 'rsa.pem');
    fs.writeFileSync(rsaPub, rsa.publicKey.export({ type: 'spki', format: 'pem' }), 'utf8');
    const result = run(goldenDir, '--pubkey', rsaPub);
    assert.equal(result.status, 2, result.stderr || result.stdout);
    assert.match(result.stderr, /Ed25519/);
  });
});

test('CLI usage errors return exit code 2', () => {
  assert.equal(run().status, 2);
  assert.equal(run(goldenDir, '--expected-head', 'not-a-hex-hash').status, 2);
  assert.equal(run(goldenDir, '--expect-bundle', '1234').status, 2);
  assert.equal(run(goldenDir, '--unknown-flag').status, 2);
  assert.equal(run(path.join(root, 'examples', 'does-not-exist')).status, 2);
});

test('extra files in directory bundle and extra keys in JSON bundle emit EXTRA_FILE warning', () => {
  withTempDir(dir => {
    const extraDir = path.join(dir, 'with-extra');
    fs.cpSync(goldenDir, extraDir, { recursive: true });
    fs.writeFileSync(path.join(extraDir, 'unexpected.txt'), 'stray\n', 'utf8');
    const dirRes = run(extraDir, '--strict', '--expected-head', head, '--pubkey', pubkey, '--json');
    assert.equal(dirRes.status, 3, dirRes.stderr || dirRes.stdout);
    assert.ok(JSON.parse(dirRes.stdout).warnings.some(w => w.code === 'EXTRA_FILE'));

    const loaded = loadBundle(goldenDir);
    const jsonFile = path.join(dir, 'with-extra.json');
    fs.writeFileSync(jsonFile, JSON.stringify({
      format: loaded.format,
      manifest: loaded.manifest,
      artifacts: loaded.artifacts,
      signature: loaded.signature.trim(),
      sneakyField: true,
    }), 'utf8');
    const jsonRes = run(jsonFile, '--strict', '--expected-head', head, '--pubkey', pubkey, '--json');
    assert.equal(jsonRes.status, 3, jsonRes.stderr || jsonRes.stdout);
    assert.ok(JSON.parse(jsonRes.stdout).warnings.some(w => w.code === 'EXTRA_FILE'));
  });
});

test('manifest and artifact integrity failure codes are reported accurately', () => {
  const badBundleSha = cloneGolden();
  badBundleSha.manifest.bundleSha256 = '0'.repeat(64);
  assert.ok(verifyBundle(badBundleSha, { expectHead: head, publicKey: pubkeyObj }).failures.some(f => f.code === 'BUNDLE_SHA256'));

  const badArtifactSha = cloneGolden();
  badArtifactSha.manifest.artifacts['traces.jsonl'].sha256 = 'a'.repeat(64);
  assert.ok(verifyBundle(badArtifactSha, { expectHead: head }).failures.some(f => f.code === 'ARTIFACT_SHA256'));

  const badArtifactBytes = cloneGolden();
  badArtifactBytes.manifest.artifacts['traces.jsonl'].bytes += 1;
  assert.ok(verifyBundle(badArtifactBytes, { expectHead: head }).failures.some(f => f.code === 'ARTIFACT_BYTES'));

  const badArtifactCount = cloneGolden();
  badArtifactCount.manifest.artifacts['traces.jsonl'].count += 1;
  assert.ok(verifyBundle(badArtifactCount, { expectHead: head }).failures.some(f => f.code === 'ARTIFACT_COUNT'));

  const missingArtifact = cloneGolden();
  delete missingArtifact.artifacts['traces.jsonl'];
  assert.ok(verifyBundle(missingArtifact, { expectHead: head }).failures.some(f => f.code === 'MISSING_ARTIFACT'));

  const unsupportedArtifact = cloneGolden();
  unsupportedArtifact.manifest.artifacts['foo.jsonl'] = { sha256: '0'.repeat(64), bytes: 0, count: 0 };
  assert.ok(verifyBundle(unsupportedArtifact, { expectHead: head }).failures.some(f => f.code === 'UNSUPPORTED_ARTIFACT'));

  const extraArtifact = cloneGolden();
  extraArtifact.artifacts['bar.jsonl'] = '{}\n';
  assert.ok(verifyBundle(extraArtifact, { expectHead: head }).failures.some(f => f.code === 'EXTRA_ARTIFACT'));
});

test('genesis anchor with firstSeq !== 1 fails with GENESIS_SEQ_MISMATCH', () => {
  const bundle = cloneGolden();
  const rows = bundle.artifacts['audit-log.jsonl'].trim().split('\n').map(l => JSON.parse(l));
  rows.forEach((row, idx) => { row.seq = idx + 2; });
  bundle.artifacts['audit-log.jsonl'] = rows.map(r => `${canonicalJson(r)}\n`).join('');
  rebuildManifest(bundle);
  const res = verifyBundle(bundle, { expectHead: bundle.manifest.audit.expectedHead });
  assert.equal(res.ok, false);
  assert.ok(res.failures.some(f => f.code === 'GENESIS_SEQ_MISMATCH'));
});

test('filter window checks reject out-of-range timestamps and malformed filter dates', () => {
  const outOfWindow = cloneGolden();
  outOfWindow.manifest.filter = { from: '2026-01-01T10:05:00.000Z', to: null, block: null };
  rebuildManifest(outOfWindow);
  assert.ok(verifyBundle(outOfWindow, { expectHead: outOfWindow.manifest.audit.expectedHead }).failures.some(f => f.code === 'FILTER_WINDOW'));

  const badDate = cloneGolden();
  badDate.manifest.filter = { from: 'not-a-timestamp', to: null, block: null };
  rebuildManifest(badDate);
  assert.ok(verifyBundle(badDate, { expectHead: badDate.manifest.audit.expectedHead }).failures.some(f => f.code === 'FILTER_WINDOW'));
});

test('filter.block is enforced when set in manifest', () => {
  const wrongBlock = cloneGolden();
  wrongBlock.manifest.filter = { from: null, to: null, block: 'unrelated-block-99' };
  rebuildManifest(wrongBlock);
  assert.ok(verifyBundle(wrongBlock, { expectHead: wrongBlock.manifest.audit.expectedHead }).failures.some(f => f.code === 'FILTER_BLOCK'));
});

test('cross-artifact checks detect approval, subblock, and trace inconsistencies', () => {
  const badApprovalStatus = cloneGolden();
  const approvals = badApprovalStatus.artifacts['approvals.jsonl'].trim().split('\n').map(l => JSON.parse(l));
  approvals[0].status = 'rejected';
  badApprovalStatus.artifacts['approvals.jsonl'] = approvals.map(r => `${canonicalJson(r)}\n`).join('');
  rebuildManifest(badApprovalStatus);
  assert.ok(verifyBundle(badApprovalStatus, { expectHead: badApprovalStatus.manifest.audit.expectedHead }).failures.some(f => f.code === 'CROSS_APPROVAL_STATUS'));

  const badApprovalConsumed = cloneGolden();
  const approvals2 = badApprovalConsumed.artifacts['approvals.jsonl'].trim().split('\n').map(l => JSON.parse(l));
  approvals2[0].consumedAt = 1767261790000;
  badApprovalConsumed.artifacts['approvals.jsonl'] = approvals2.map(r => `${canonicalJson(r)}\n`).join('');
  rebuildManifest(badApprovalConsumed);
  assert.ok(verifyBundle(badApprovalConsumed, { expectHead: badApprovalConsumed.manifest.audit.expectedHead }).failures.some(f => f.code === 'CROSS_APPROVAL_CONSUMED'));

  const badSubblockState = cloneGolden();
  const auditRows = badSubblockState.artifacts['audit-log.jsonl'].trim().split('\n').map(l => JSON.parse(l));
  auditRows.push({
    seq: auditRows.length + 1,
    ts: '2026-01-01T10:09:00.000Z',
    type: 'autonomy.auto_resume_done',
    prevHash: auditRows.at(-1).hash,
    data: { runId: 'demo-run-01', id: 'demo-step-01' },
    hash: '',
  });
  badSubblockState.artifacts['audit-log.jsonl'] = auditRows.map(r => `${canonicalJson(r)}\n`).join('');
  rebuildManifest(badSubblockState);
  assert.ok(verifyBundle(badSubblockState, { expectHead: badSubblockState.manifest.audit.expectedHead }).failures.some(f => f.code === 'CROSS_SUBBLOCK_STATE'));

  const traceIssues = cloneGolden();
  const traces = traceIssues.artifacts['traces.jsonl'].trim().split('\n').map(l => JSON.parse(l));
  traces.push({ timestamp: '2026-01-01T10:06:10.000Z', runId: 'demo-run-01', subblockId: 'missing-step', tool: 'x', status: 'ok', durationMs: 1 });
  traces.push({ timestamp: '2026-01-01T10:06:20.000Z', runId: 'demo-run-01', subblockId: 'demo-step-01', tool: 'y', status: 'failed', durationMs: 1 });
  traceIssues.artifacts['traces.jsonl'] = traces.map(r => `${canonicalJson(r)}\n`).join('');
  rebuildManifest(traceIssues);
  const traceRes = verifyBundle(traceIssues, { expectHead: traceIssues.manifest.audit.expectedHead });
  const warnCodes = traceRes.warnings.map(w => w.code);
  assert.ok(warnCodes.includes('TRACE_SUBBLOCK_UNLINKED'));
  assert.ok(warnCodes.includes('TRACE_STATUS_DIFFERS'));
});

test('scripts/make-golden-bundle.mjs --out generates verifiable golden and tampered bundles', () => {
  withTempDir(dir => {
    const genRes = spawnSync(process.execPath, [generator, '--out', dir], { cwd: root, encoding: 'utf8' });
    assert.equal(genRes.status, 0, genRes.stderr || genRes.stdout);
    const genHead = fs.readFileSync(path.join(dir, 'examples', 'expected-head.txt'), 'utf8').trim();
    const genPub = path.join(dir, 'keys', 'public.ed25519.pem');
    const okRes = run(path.join(dir, 'examples', 'golden-bundle'), '--strict', '--pubkey', genPub, '--expected-head', genHead);
    assert.equal(okRes.status, 0, okRes.stderr || okRes.stdout);
    assert.match(okRes.stdout, /CHAIN OK/);
    const failRes = run(path.join(dir, 'examples', 'tampered-bundle'), '--strict', '--pubkey', genPub, '--expected-head', genHead);
    assert.equal(failRes.status, 1, failRes.stderr || failRes.stdout);
    assert.match(failRes.stderr, /MISMATCH/);
  });
});
