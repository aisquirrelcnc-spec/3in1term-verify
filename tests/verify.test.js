import assert from 'node:assert/strict';
import { test } from 'node:test';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const cli = path.join(root, 'bin', 'verify-bundle.mjs');
const head = fs.readFileSync(path.join(root, 'examples', 'expected-head.txt'), 'utf8').trim();
const pubkey = path.join(root, 'keys', 'public.ed25519.pem');
const run = (...args) => spawnSync(process.execPath, [cli, ...args], { cwd: root, encoding: 'utf8' });

test('golden bundle verifies with expected head and Ed25519 public key', () => {
  const result = run(path.join(root, 'examples', 'golden-bundle'), '--expected-head', head, '--pubkey', pubkey);
  assert.equal(result.status, 0, result.stderr || result.stdout);
});

test('tampered bundle fails integrity verification', () => {
  const result = run(path.join(root, 'examples', 'tampered-bundle'), '--expected-head', head, '--pubkey', pubkey);
  assert.equal(result.status, 1, result.stderr || result.stdout);
});

test('strict mode without an external head anchor returns warning exit code 3', () => {
  const result = run(path.join(root, 'examples', 'golden-bundle'), '--pubkey', pubkey, '--strict');
  assert.equal(result.status, 3, result.stderr || result.stdout);
});
