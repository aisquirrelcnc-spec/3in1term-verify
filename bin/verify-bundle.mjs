#!/usr/bin/env node
// Standalone verifier for kokpit-incident-bundle/1. Uses only Node.js built-ins.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { canonicalJson } from '../lib/canonical.mjs';

const FORMAT = 'kokpit-incident-bundle/1';
const ARTIFACTS = ['audit-log.jsonl', 'traces.jsonl', 'approvals.jsonl', 'subblocks-state.jsonl'];
const SIGNATURE_FILE = 'signature.ed25519';
const MANIFEST_FILE = 'manifest.json';
const FILE_BUNDLE_KEYS = ['format', 'manifest', 'artifacts', 'signature'];
const GENESIS_HASH = '0'.repeat(64);
const DECISION_EVENTS = ['approval.approved', 'approval.rejected', 'approval.takeover'];
const SUBBLOCK_STATES = ['running', 'waiting_user', 'completed', 'interrupted', 'resumed', 'discarded'];
const AUDIT_BLOCK_FIELDS = ['blockId', 'subblockId', 'parentBlockId', 'id', 'newBlockId', 'runId'];
const sha256 = value => crypto.createHash('sha256').update(value).digest('hex');
const isObject = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const short = hash => typeof hash === 'string' ? `${hash.slice(0, 16)}...` : String(hash);

export function loadBundle(target) {
  let stat;
  try { stat = fs.statSync(target); } catch (error) { throw new Error(`${target}: ${error.message}`); }
  const readJson = file => {
    try { return JSON.parse(fs.readFileSync(file, 'utf8')); } catch (error) { throw new Error(`${file}: ${error.message}`); }
  };
  if (stat.isFile()) {
    const bundle = readJson(target);
    if (isObject(bundle)) {
      const extra = Object.keys(bundle).filter(key => !FILE_BUNDLE_KEYS.includes(key));
      if (extra.length) Object.defineProperty(bundle, 'extraFiles', { value: extra, enumerable: false, configurable: true });
    }
    return bundle;
  }
  const manifestFile = path.join(target, MANIFEST_FILE);
  const manifest = readJson(manifestFile);
  const artifacts = {};
  for (const name of ARTIFACTS) {
    const file = path.join(target, name);
    if (fs.existsSync(file)) artifacts[name] = fs.readFileSync(file, 'utf8');
  }
  const declared = isObject(manifest?.artifacts) ? Object.keys(manifest.artifacts) : [];
  const extraFiles = fs.readdirSync(target)
    .filter(name => name !== MANIFEST_FILE && name !== SIGNATURE_FILE && !declared.includes(name) && !ARTIFACTS.includes(name)).sort();
  const signatureFile = path.join(target, SIGNATURE_FILE);
  const signature = fs.existsSync(signatureFile) ? fs.readFileSync(signatureFile, 'utf8') : undefined;
  return { format: manifest?.format, manifest, artifacts, signature, extraFiles };
}

function parseArtifact(name, text, failures) {
  const records = [];
  const rows = text.split('\n');
  for (let index = 0; index < rows.length; index++) {
    if (!rows[index].trim()) continue;
    try {
      const parsed = JSON.parse(rows[index]);
      if (!isObject(parsed)) throw new Error('not an object');
      records.push({ record: parsed, line: index + 1 });
    } catch (error) {
      failures.push({ code: 'ARTIFACT_PARSE', message: `${name} line ${index + 1}: ${error.message}` });
      return null;
    }
  }
  return records;
}

function checkSignature(bundle, manifest, publicKey, summary, fail, warn) {
  if (bundle.signature === undefined || bundle.signature === null) {
    summary.signature = 'absent';
    if (publicKey) fail('SIGNATURE_MISSING', `--pubkey was given but the bundle carries no ${SIGNATURE_FILE}`);
    else warn('SIGNATURE_ABSENT', `bundle carries no ${SIGNATURE_FILE}; signer identity is not attested`);
    return;
  }
  if (!publicKey) {
    summary.signature = 'unchecked';
    warn('SIGNATURE_UNVERIFIED', `bundle is signed (${SIGNATURE_FILE}) but no --pubkey was given; the signature was not checked`);
    return;
  }
  const text = typeof bundle.signature === 'string' ? bundle.signature.trim() : '';
  const raw = /^[A-Za-z0-9+/]+={0,2}$/.test(text) ? Buffer.from(text, 'base64') : null;
  const message = Buffer.from(`${canonicalJson(manifest)}\n`, 'utf8');
  let valid = false;
  try { valid = raw !== null && raw.length === 64 && crypto.verify(null, message, publicKey, raw); } catch { valid = false; }
  summary.signature = valid ? 'valid' : 'invalid';
  if (!valid) fail('SIGNATURE_INVALID', `${SIGNATURE_FILE} does not verify against --pubkey over the canonical manifest`);
}

export function verifyBundle(bundle, { expectHead, expectBundle, publicKey } = {}) {
  const failures = [];
  const warnings = [];
  const fail = (code, message) => failures.push({ code, message });
  const warn = (code, message) => warnings.push({ code, message });
  const summary = { auditEntries: 0, traces: 0, approvals: 0, subblockRecords: 0, auditHead: null, bundleSha256: null, segments: 0, signature: 'absent', warnings: 0 };
  const done = () => { summary.warnings = warnings.length; return { ok: failures.length === 0, failures, warnings, summary }; };
  if (!isObject(bundle) || !isObject(bundle.manifest) || !isObject(bundle.artifacts)) {
    fail('STRUCTURE', 'bundle must be an object with "manifest" and "artifacts" objects'); return done();
  }
  const { manifest, artifacts } = bundle;
  summary.bundleSha256 = typeof manifest.bundleSha256 === 'string' ? manifest.bundleSha256 : null;
  for (const [name, text] of Object.entries(artifacts)) {
    if (typeof text !== 'string') { fail('STRUCTURE', `artifact ${name} must be a string`); return done(); }
  }
  checkSignature(bundle, manifest, publicKey, summary, fail, warn);
  for (const name of Array.isArray(bundle.extraFiles) ? bundle.extraFiles : [])
    warn('EXTRA_FILE', `${name} is in the bundle but not listed in manifest.json (only manifest.json, ${SIGNATURE_FILE} and declared artifacts are expected)`);
  if (!expectHead && !expectBundle)
    warn('NO_HEAD_ANCHOR', 'no --expected-head (or --expect-bundle) given: truncation or rollback of the audit chain is not detectable without an external anchor');
  if (!expectBundle && !publicKey)
    warn('NO_BUNDLE_ANCHOR', 'no --expect-bundle (or --pubkey) given: manifest metadata and non-audit artifacts are not pinned against re-forgery');
  if (bundle.format !== FORMAT || manifest.format !== FORMAT) fail('FORMAT', `expected format ${FORMAT}, got bundle=${bundle.format} manifest=${manifest.format}`);
  const { bundleSha256, ...manifestBody } = manifest;
  const actualBundle = sha256(canonicalJson(manifestBody));
  if (actualBundle !== bundleSha256) fail('BUNDLE_SHA256', `manifest.bundleSha256 expected ${bundleSha256}, recomputed ${actualBundle}`);
  if (expectBundle && expectBundle !== bundleSha256) fail('BUNDLE_EXPECTED_MISMATCH', `--expect-bundle ${expectBundle} differs from manifest.bundleSha256 ${bundleSha256}`);
  const declared = isObject(manifest.artifacts) ? manifest.artifacts : {};
  for (const name of Object.keys(declared)) {
    if (!ARTIFACTS.includes(name)) fail('UNSUPPORTED_ARTIFACT', `${name} is listed in the manifest but is not an allowed artifact name`);
    else if (!(name in artifacts)) fail('MISSING_ARTIFACT', `${name} is listed in the manifest but not present`);
  }
  for (const name of Object.keys(artifacts)) {
    if (!ARTIFACTS.includes(name)) fail('EXTRA_ARTIFACT', `${name} is not an allowed artifact name`);
    else if (!(name in declared)) fail('EXTRA_ARTIFACT', `${name} is present but not listed in the manifest`);
  }
  const parsed = {};
  for (const name of ARTIFACTS) {
    const text = artifacts[name], info = declared[name];
    if (typeof text !== 'string' || !isObject(info)) continue;
    if (sha256(text) !== info.sha256) fail('ARTIFACT_SHA256', `${name} expected ${info.sha256}, actual ${sha256(text)}`);
    if (Buffer.byteLength(text, 'utf8') !== info.bytes) fail('ARTIFACT_BYTES', `${name} expected ${info.bytes} bytes, actual ${Buffer.byteLength(text, 'utf8')}`);
    parsed[name] = parseArtifact(name, text, failures);
    if (parsed[name] && parsed[name].length !== info.count) fail('ARTIFACT_COUNT', `${name} expected ${info.count} records, actual ${parsed[name].length}`);
  }
  const rows = name => parsed[name] ?? [];
  const audit = rows('audit-log.jsonl').map(row => row.record);
  const traces = rows('traces.jsonl'), approvals = rows('approvals.jsonl'), subblocks = rows('subblocks-state.jsonl');
  summary.auditEntries = audit.length; summary.traces = traces.length; summary.approvals = approvals.length; summary.subblockRecords = subblocks.length;
  const meta = isObject(manifest.audit) ? manifest.audit : {};
  const segments = Array.isArray(meta.segments) ? meta.segments : [];
  summary.segments = segments.length;
  if (parsed['audit-log.jsonl']) {
    let previous = null;
    for (const { record: entry, line } of rows('audit-log.jsonl')) {
      const where = `audit-log.jsonl line ${line} (seq ${entry.seq})`;
      if (typeof entry.hash !== 'string' || typeof entry.prevHash !== 'string') { fail('HASH_MISMATCH', `${where}: missing hash/prevHash`); previous = entry; continue; }
      const { hash: _ignored, ...rest } = entry;
      const recomputed = sha256(`${entry.prevHash}\n${canonicalJson(rest)}`);
      if (recomputed !== entry.hash) fail('HASH_MISMATCH', `${where}: stored hash ${entry.hash}, recomputed ${recomputed}`);
      if (!Number.isInteger(entry.seq) || (previous && !(entry.seq > previous.seq))) fail('SEQ_ORDER', `${where}: seq must be a strictly increasing integer (previous ${previous?.seq})`);
      else if (previous && entry.seq === previous.seq + 1) {
        if (entry.prevHash !== previous.hash) fail('PREV_HASH_MISMATCH', `${where}: prevHash ${entry.prevHash}, previous entry hash ${previous.hash}`);
      } else if (previous && !segments.some(s => s?.firstSeq === entry.seq && s?.anchorPrevHash === entry.prevHash))
        fail('SEQ_GAP', `${where}: seq jumps from ${previous.seq} and the manifest declares no segment starting here with this prevHash`);
      previous = entry;
    }
    const first = audit[0], last = audit.at(-1);
    if (first && first.prevHash !== meta.anchorPrevHash) fail('ANCHOR_MISMATCH', `first audit entry prevHash ${first.prevHash}, manifest anchorPrevHash ${meta.anchorPrevHash}`);
    if (first && meta.anchorPrevHash === GENESIS_HASH && first.seq !== 1)
      fail('GENESIS_SEQ_MISMATCH', `manifest.audit.anchorPrevHash is genesis but first audit entry has seq ${first.seq} (expected 1)`);
    for (const seg of segments) {
      if (seg?.anchorPrevHash === GENESIS_HASH && seg?.firstSeq !== 1)
        fail('GENESIS_SEQ_MISMATCH', `manifest.audit.segments declares genesis anchor with firstSeq ${seg.firstSeq} (expected 1)`);
    }
    for (const [field, actual] of [['count', audit.length], ['firstSeq', first?.seq ?? null], ['lastSeq', last?.seq ?? null]])
      if (meta[field] !== actual) fail('AUDIT_META', `manifest.audit.${field} expected ${meta[field]}, actual ${actual}`);
    const head = last?.hash ?? null;
    summary.auditHead = head;
    if (meta.expectedHead !== head) fail('HEAD_MISMATCH', `manifest.audit.expectedHead ${meta.expectedHead}, last audit entry hash ${head}`);
    if (expectHead && expectHead !== head) fail('HEAD_MISMATCH', `--expected-head ${expectHead}, last audit entry hash ${head}`);
    if (typeof meta.anchorPrevHash === 'string' && meta.anchorPrevHash !== GENESIS_HASH)
      warn('ANCHOR_NOT_GENESIS', `slice starts mid-chain (anchor ${short(meta.anchorPrevHash)}); earlier entries are not part of this bundle`);
  }
  const filter = isObject(manifest.filter) ? manifest.filter : {};
  const hasFrom = filter.from !== null && filter.from !== undefined;
  const hasTo = filter.to !== null && filter.to !== undefined;
  const fromMs = hasFrom ? Date.parse(filter.from) : null;
  const toMs = hasTo ? Date.parse(filter.to) : null;
  if (hasFrom && !Number.isFinite(fromMs)) fail('FILTER_WINDOW', `manifest.filter.from is not a valid timestamp: ${filter.from}`);
  if (hasTo && !Number.isFinite(toMs)) fail('FILTER_WINDOW', `manifest.filter.to is not a valid timestamp: ${filter.to}`);
  if ((hasFrom && Number.isFinite(fromMs)) || (hasTo && Number.isFinite(toMs))) {
    const outside = ms => !Number.isFinite(ms) || (fromMs !== null && Number.isFinite(fromMs) && ms < fromMs) || (toMs !== null && Number.isFinite(toMs) && ms > toMs);
    const check = (name, list, time) => { for (const { record, line } of list) if (outside(time(record))) fail('FILTER_WINDOW', `${name} line ${line}: time ${time(record)} is outside [${filter.from ?? '-'}, ${filter.to ?? '-'}]`); };
    check('audit-log.jsonl', rows('audit-log.jsonl'), r => Date.parse(r.ts));
    check('traces.jsonl', traces, r => Date.parse(r.timestamp));
    check('subblocks-state.jsonl', subblocks, r => Number(r.at));
    check('approvals.jsonl', approvals, r => Number(r.decidedAt));
  }
  if (typeof filter.block === 'string' && filter.block.length > 0) {
    if (Array.isArray(manifest.blockIds)) {
      if (!manifest.blockIds.includes(filter.block))
        fail('FILTER_BLOCK', `manifest.filter.block "${filter.block}" is not listed in manifest.blockIds`);
    } else {
      const blockSet = new Set([filter.block]);
      const checkBlock = (name, list, belongs) => {
        for (const { record, line } of list)
          if (!belongs(record)) fail('FILTER_BLOCK', `${name} line ${line}: record does not belong to filtered block "${filter.block}"`);
      };
      checkBlock('audit-log.jsonl', rows('audit-log.jsonl'), r => AUDIT_BLOCK_FIELDS.some(field => blockSet.has(r.data?.[field])));
      checkBlock('traces.jsonl', traces, r => blockSet.has(r.blockId) || blockSet.has(r.subblockId));
      checkBlock('subblocks-state.jsonl', subblocks, r => blockSet.has(r.id) || blockSet.has(r.parentBlockId));
      checkBlock('approvals.jsonl', approvals, r => blockSet.has(r.blockId));
    }
  }
  if (Array.isArray(manifest.blockIds)) {
    const set = new Set(manifest.blockIds);
    const check = (name, list, belongs) => { for (const { record, line } of list) if (!belongs(record)) fail('CROSS_BLOCK_SET', `${name} line ${line}: record does not belong to blocks [${manifest.blockIds.join(', ')}]`); };
    check('audit-log.jsonl', rows('audit-log.jsonl'), r => AUDIT_BLOCK_FIELDS.some(field => set.has(r.data?.[field])));
    check('traces.jsonl', traces, r => set.has(r.blockId) || set.has(r.subblockId));
    check('subblocks-state.jsonl', subblocks, r => set.has(r.id) || set.has(r.parentBlockId));
    check('approvals.jsonl', approvals, r => set.has(r.blockId));
  }
  for (const { record: approval, line } of approvals) {
    const events = audit.filter(entry => entry.data?.id === approval.id && typeof entry.type === 'string' && entry.type.startsWith('approval.'));
    const where = `approvals.jsonl line ${line} (approval ${approval.id})`;
    if (!events.length) { warn('APPROVAL_UNLINKED', `${where}: no audit entry in this slice references it`); continue; }
    const decisions = events.filter(entry => DECISION_EVENTS.includes(entry.type)), consumed = events.filter(entry => entry.type === 'approval.consumed');
    const lastDecision = decisions.at(-1);
    if (lastDecision && lastDecision.type.slice('approval.'.length) !== approval.status) fail('CROSS_APPROVAL_STATUS', `${where}: status "${approval.status}" but the audit trail (seq ${lastDecision.seq}) says "${lastDecision.type}"`);
    if (approval.consumedAt && decisions.length && !consumed.length) fail('CROSS_APPROVAL_CONSUMED', `${where}: marked consumed but the audit trail has no approval.consumed`);
    if (consumed.length && !approval.consumedAt) fail('CROSS_APPROVAL_CONSUMED', `${where}: audit trail has approval.consumed (seq ${consumed[0].seq}) but the decision is not marked consumed`);
    if (consumed.length && approval.status !== 'approved') fail('CROSS_APPROVAL_CONSUMED', `${where}: consumed although its status is "${approval.status}"`);
  }
  const lastState = new Map();
  for (const { record } of subblocks) if (typeof record.id === 'string') lastState.set(record.id, record);
  for (const entry of audit) {
    if (entry.type !== 'autonomy.auto_resume_done' || typeof entry.data?.id !== 'string') continue;
    const record = lastState.get(entry.data.id);
    if (!record) warn('SUBBLOCK_UNLINKED', `audit seq ${entry.seq}: auto_resume_done for ${entry.data.id} has no checkpoint in this bundle`);
    else if (record.state !== 'resumed') fail('CROSS_SUBBLOCK_STATE', `audit seq ${entry.seq}: ${entry.data.id} was auto-resumed but its last checkpoint state is "${record.state}"`);
  }
  for (const { record, line } of subblocks) if (!SUBBLOCK_STATES.includes(record.state))
    warn('SUBBLOCK_STATE_UNKNOWN', `subblocks-state.jsonl line ${line}: unknown state "${record.state}"`);
  for (const { record: trace, line } of traces) {
    if (typeof trace.subblockId !== 'string' || !trace.subblockId) continue;
    const record = lastState.get(trace.subblockId);
    if (!record) { if (subblocks.length) warn('TRACE_SUBBLOCK_UNLINKED', `traces.jsonl line ${line}: sub-block ${trace.subblockId} has no checkpoint`); }
    else if (record.state === 'completed' && trace.status && record.status && trace.status !== record.status)
      warn('TRACE_STATUS_DIFFERS', `traces.jsonl line ${line}: trace status ${trace.status}, checkpoint status ${record.status} (${trace.subblockId})`);
  }
  return done();
}

const USAGE = 'Usage: node verify-bundle.mjs <bundle.json|bundle-dir> [--expected-head <sha256>] [--expect-bundle <sha256>] [--pubkey <ed25519-public.pem>] [--strict] [--json]';
const HELP = `${USAGE}

Options:
  --expected-head <sha256>  Pin the audit chain head (detects truncation/rollback)
  --expect-bundle <sha256>  Pin manifest.bundleSha256 (detects manifest re-forgery)
  --pubkey <pem>            Ed25519 public key to verify signature.ed25519
  --strict                  Treat warnings as failure (exit 3)
  --json                    Print the result as JSON
  -h, --help                Show this help and exit 0

Exit codes: 0 ok, 1 verification failed, 2 usage or load error, 3 warnings under --strict`;
const VALUE_FLAGS = { '--expected-head': 'expectHead', '--expect-head': 'expectHead', '--expect-bundle': 'expectBundle', '--pubkey': 'pubkey' };
function parseArgs(argv) {
  const options = {}; let target = null;
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') return { help: true };
    else if (arg === '--json') options.json = true;
    else if (arg === '--strict') options.strict = true;
    else if (arg in VALUE_FLAGS) {
      const value = argv[++i];
      if (value === undefined || value.startsWith('--')) return { usageError: `Missing value for ${arg}` };
      options[VALUE_FLAGS[arg]] = value;
    } else if (arg.startsWith('--') || target) return { usageError: `Unexpected argument: ${arg}` };
    else target = arg;
  }
  if (!target) return { usageError: 'Missing bundle path' };
  for (const key of ['expectHead', 'expectBundle']) {
    if (options[key] !== undefined && !/^[0-9a-f]{64}$/i.test(options[key]))
      return { usageError: `${key === 'expectHead' ? '--expected-head' : '--expect-bundle'} must be a 64-character hex SHA-256` };
    if (options[key] !== undefined) options[key] = options[key].toLowerCase();
  }
  return { options, target };
}

export function main(argv = process.argv.slice(2), { log = console.log, error = console.error } = {}) {
  const parsed = parseArgs(argv);
  if (parsed.help) { log(HELP); return 0; }
  if (parsed.usageError) { error(parsed.usageError); error(USAGE); return 2; }
  const { options, target } = parsed;
  let publicKey;
  if (options.pubkey) {
    try {
      publicKey = crypto.createPublicKey(fs.readFileSync(options.pubkey, 'utf8'));
      if (publicKey.asymmetricKeyType !== 'ed25519') throw new Error(`expected an Ed25519 key, got ${publicKey.asymmetricKeyType}`);
    } catch (cause) { error(`Cannot read --pubkey: ${cause.message}`); return 2; }
  }
  let bundle;
  try { bundle = loadBundle(target); } catch (cause) { error(`Cannot load bundle: ${cause.message}`); return 2; }
  const result = verifyBundle(bundle, { expectHead: options.expectHead, expectBundle: options.expectBundle, publicKey });
  const exitCode = !result.ok ? 1 : (options.strict && result.warnings.length ? 3 : 0);
  if (options.json) { log(JSON.stringify({ ...result, strict: Boolean(options.strict), exitCode }, null, 2)); return exitCode; }
  if (!result.ok) {
    for (const failure of result.failures) error(`MISMATCH [${failure.code}] ${failure.message}`);
    error(`VERIFICATION FAILED: ${result.failures.length} mismatch(es)`); return 1;
  }
  const { summary } = result, anchor = bundle.manifest?.audit?.anchorPrevHash;
  log('CHAIN OK');
  log(`audit entries: ${summary.auditEntries} (head ${summary.auditHead ? short(summary.auditHead) : 'none'})`);
  log(`traces: ${summary.traces}`); log(`approvals: ${summary.approvals}`); log(`subblock records: ${summary.subblockRecords}`);
  log(`bundleSha256: ${summary.bundleSha256}`);
  log(`slice: ${!anchor || anchor === GENESIS_HASH ? 'anchor genesis' : `mid-chain anchor ${short(anchor)}`}`);
  log(`signature: ${summary.signature}`);
  for (const warning of result.warnings) log(`warning [${warning.code}] ${warning.message}`);
  if (exitCode === 3) error(`STRICT: ${result.warnings.length} warning(s) treated as failure (exit 3)`);
  return exitCode;
}
if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) process.exitCode = main();
