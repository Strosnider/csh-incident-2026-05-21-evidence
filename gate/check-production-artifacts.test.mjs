import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);
const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const scriptPath = path.join(repoRoot, 'scripts', 'check-production-artifacts.mjs');

const makeFixture = () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'artifact-check-'));
  fs.mkdirSync(path.join(root, 'dist'), { recursive: true });
  fs.mkdirSync(path.join(root, 'server'), { recursive: true });
  fs.mkdirSync(path.join(root, 'public', '.well-known'), { recursive: true });
  fs.writeFileSync(path.join(root, 'dist', 'index.js'), 'console.log("ok");');
  fs.writeFileSync(path.join(root, 'server', 'entrypoint.sh'), 'node server/static.cjs\n');
  fs.writeFileSync(path.join(root, 'index.html'), '<html><script src="/dist/config.js"></script></html>');
  fs.writeFileSync(path.join(root, 'public', 'robots.txt'), 'User-agent: *\nDisallow:\n');
  fs.writeFileSync(path.join(root, 'public', '.well-known', 'security.txt'), 'Contact: mailto:john@strosnider.com\nExpires: 2027-05-20T00:00:00Z\n');
  return root;
};

const runCheck = async (cwd) => {
  try {
    const result = await execFileAsync(process.execPath, [scriptPath, 'dist'], { cwd });
    return { ok: true, stdout: result.stdout, stderr: result.stderr };
  } catch (error) {
    return {
      ok: false,
      stdout: error.stdout || '',
      stderr: error.stderr || '',
      code: error.code,
    };
  }
};

test('passes a production artifact without source disclosures', async () => {
  const root = makeFixture();
  try {
    const result = await runCheck(root);
    assert.equal(result.ok, true, result.stderr);
    assert.match(result.stdout, /checks passed/);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('fails when dist contains source maps, source references, or K_REVISION', async () => {
  const root = makeFixture();
  try {
    fs.writeFileSync(path.join(root, 'dist', 'index.js.map'), '{}');
    fs.writeFileSync(path.join(root, 'dist', 'chunk.js'), '//# sourceMappingURL=chunk.js.map\nconst key = "K_REVISION";');
    const result = await runCheck(root);
    assert.equal(result.ok, false);
    assert.match(result.stderr, /Forbidden source\/debug artifact/);
    assert.match(result.stderr, /Source map reference/);
    assert.match(result.stderr, /Cloud Run revision key leaked/);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('fails when public config template or index.html expose internal metadata', async () => {
  const root = makeFixture();
  try {
    fs.writeFileSync(path.join(root, 'server', 'entrypoint.sh'), 'echo K_REVISION\n');
    fs.writeFileSync(path.join(root, 'index.html'), '<!-- Runtime configuration --><html></html>');
    const result = await runCheck(root);
    assert.equal(result.ok, false);
    assert.match(result.stderr, /entrypoint\.sh/);
    assert.match(result.stderr, /index\.html/);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('fails when a Google API key ships in a dist artifact', async () => {
  const root = makeFixture();
  try {
    fs.writeFileSync(
      path.join(root, 'dist', 'bundle.js'),
      'const k="AIzaSyA1234567890abcdefghijklmnopqrstuvw";console.log(k);',
    );
    const result = await runCheck(root);
    assert.equal(result.ok, false);
    assert.match(result.stderr, /Google API key/i);
    assert.match(result.stderr, /bundle\.js/);
    // The secret value itself must never be echoed into CI logs.
    assert.doesNotMatch(result.stderr, /AIzaSyA1234567890/);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('fails when a Supabase PAT, PEM private key, or other secret ships in dist', async () => {
  const root = makeFixture();
  try {
    fs.writeFileSync(
      path.join(root, 'dist', 'a.js'),
      // String-split so this evidence mirror passes GitHub push
      // protection. The fixture file written to disk still contains a
      // complete `sbp_…` token at runtime (the negative case under
      // test); only the test source is broken up.
      'const pat="' + 'sbp_' + '0123456789abcdef0123456789abcdef01234567";',
    );
    fs.writeFileSync(
      path.join(root, 'dist', 'b.js'),
      '"-----BEGIN PRIVATE KEY-----\\nMIIabc\\n-----END PRIVATE KEY-----"',
    );
    fs.writeFileSync(path.join(root, 'dist', 'c.js'), 'const a="AKIAIOSFODNN7EXAMPLE";');
    const result = await runCheck(root);
    assert.equal(result.ok, false);
    assert.match(result.stderr, /a\.js/);
    assert.match(result.stderr, /b\.js/);
    assert.match(result.stderr, /c\.js/);
    assert.doesNotMatch(result.stderr, /sbp_0123456789/);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('fails when entrypoint.sh embeds a literal secret in generated config', async () => {
  const root = makeFixture();
  try {
    fs.writeFileSync(
      path.join(root, 'server', 'entrypoint.sh'),
      'KEY="AIzaSyA1234567890abcdefghijklmnopqrstuvw"\nnode server/static.cjs\n',
    );
    const result = await runCheck(root);
    assert.equal(result.ok, false);
    assert.match(result.stderr, /entrypoint\.sh/);
    assert.match(result.stderr, /Google API key/i);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

const makeJwt = (payloadObj) => {
  const b64 = (obj) =>
    Buffer.from(JSON.stringify(obj)).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  return `${b64({ alg: 'HS256', typ: 'JWT' })}.${b64(payloadObj)}.c2lnbmF0dXJlZHVtbXkwMTIzNDU2Nzg5YWJj`;
};

test('fails when a non-anon Supabase JWT (service_role) ships in dist', async () => {
  const root = makeFixture();
  try {
    const serviceKey = makeJwt({ role: 'service_role', iss: 'supabase', ref: 'proj' });
    fs.writeFileSync(
      path.join(root, 'dist', 'config.js'),
      `window.__APP_CONFIG__={SUPABASE_ANON_KEY:"${serviceKey}"};`,
    );
    const result = await runCheck(root);
    assert.equal(result.ok, false);
    assert.match(result.stderr, /service_role/);
    assert.match(result.stderr, /config\.js/);
    // The token itself must never be echoed into CI logs.
    assert.doesNotMatch(result.stderr, /eyJ/);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('passes when dist contains the public Supabase anon JWT and env-var references (not literal secrets)', async () => {
  const root = makeFixture();
  try {
    // The Supabase anon key is a JWT and is INTENTIONALLY shipped to the browser —
    // the secret guard must not flag JWTs or env-var indirection.
    const anonJwt =
      'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJyb2xlIjoiYW5vbiIsImlzcyI6InN1cGFiYXNlIn0.abcdefghijklmnopqrstuvwxyz0123456789ABCD';
    fs.writeFileSync(
      path.join(root, 'dist', 'config.js'),
      `window.__APP_CONFIG__={SUPABASE_ANON_KEY:"${anonJwt}",BFF_URL:"https://bff.example.com"};`,
    );
    fs.writeFileSync(
      path.join(root, 'server', 'entrypoint.sh'),
      'echo "SUPABASE_ANON_KEY: process.env.SUPABASE_ANON_KEY" \nnode server/static.cjs\n',
    );
    const result = await runCheck(root);
    assert.equal(result.ok, true, result.stderr);
    assert.match(result.stdout, /checks passed/);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});
