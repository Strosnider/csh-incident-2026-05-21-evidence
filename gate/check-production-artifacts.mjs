#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';

const repoRoot = process.cwd();
const distDir = path.resolve(repoRoot, process.argv[2] || 'dist');

const forbiddenDistExtensions = new Set([
  '.map',
  '.ts',
  '.tsx',
  '.jsx',
  '.d.ts',
  '.d.ts.map',
]);

const failures = [];

// Secret shapes that must never ship to the browser or be baked into the
// generated runtime config. Each prefix is distinctive enough to avoid
// false-positives in minified bundles. NOTE: JWTs (eyJ…) are intentionally
// excluded — the Supabase anon key is a JWT and is legitimately public.
// See issue #605 and the 2026-05-21 leaked-key incident.
const secretPatterns = [
  { label: 'Google API key', regex: /AIza[0-9A-Za-z_-]{35}/ },
  { label: 'Google OAuth client secret', regex: /GOCSPX-[A-Za-z0-9_-]{20,}/ },
  { label: 'Supabase access token (sbp_)', regex: /\bsbp_[a-z0-9]{40}\b/ },
  { label: 'Supabase secret key (sb_secret_)', regex: /\bsb_secret_[A-Za-z0-9]{20,}/ },
  { label: 'AWS access key id', regex: /\bAKIA[0-9A-Z]{16}\b/ },
  { label: 'GitHub token', regex: /\bgh[pousr]_[A-Za-z0-9]{36,}\b/ },
  { label: 'PEM private key', regex: /-----BEGIN (?:[A-Z0-9]+ )?PRIVATE KEY-----/ },
];

// JWTs are excluded from `secretPatterns` because the Supabase *anon* key is a
// public RLS-gated JWT that legitimately ships to the browser. But a Supabase
// `service_role` key (or any other role) is also a JWT and is the most
// sensitive credential — it bypasses RLS. So decode every JWT-shaped token and
// fail on any role other than 'anon', without ever printing the token.
const jwtRegex = /\beyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/g;

const jwtRole = (token) => {
  const payload = token.split('.')[1];
  if (!payload) return null;
  try {
    const normalized = payload.replace(/-/g, '+').replace(/_/g, '/');
    const padded = normalized.padEnd(Math.ceil(normalized.length / 4) * 4, '=');
    return JSON.parse(Buffer.from(padded, 'base64').toString('utf8'))?.role ?? null;
  } catch {
    return null;
  }
};

// Scans text for any forbidden secret shape and records a redacted failure
// (the matched secret value is never written to the failures log / CI output).
const scanForSecrets = (text, relPath) => {
  for (const { label, regex } of secretPatterns) {
    if (regex.test(text)) {
      failures.push(`Secret leaked into shipped artifact (${label}): ${relPath}`);
    }
  }
  const flaggedRoles = new Set();
  for (const match of text.matchAll(jwtRegex)) {
    const role = jwtRole(match[0]);
    if (role && role !== 'anon' && !flaggedRoles.has(role)) {
      flaggedRoles.add(role);
      // Sanitize the role before logging: a crafted JWT could carry a long or
      // control-character claim. Cap length and strip non-word characters.
      const safeRole = String(role).replace(/[^\w-]/g, '').slice(0, 64) || 'unknown';
      failures.push(`Non-anon JWT credential (role: ${safeRole}) leaked into shipped artifact: ${relPath}`);
    }
  }
};

const walk = (dir) => {
  if (!fs.existsSync(dir)) return [];
  const entries = fs.readdirSync(dir, { withFileTypes: true });
  return entries.flatMap((entry) => {
    const absolute = path.join(dir, entry.name);
    if (entry.isDirectory()) return walk(absolute);
    return entry.isFile() ? [absolute] : [];
  });
};

if (!fs.existsSync(distDir)) {
  failures.push(`Missing production artifact directory: ${path.relative(repoRoot, distDir)}`);
} else {
  for (const filePath of walk(distDir)) {
    const relPath = path.relative(repoRoot, filePath);
    const lowerPath = filePath.toLowerCase();
    const ext = lowerPath.endsWith('.d.ts.map') ? '.d.ts.map' : path.extname(lowerPath);
    if (forbiddenDistExtensions.has(ext)) {
      failures.push(`Forbidden source/debug artifact in dist: ${relPath}`);
    }

    const text = fs.readFileSync(filePath, 'utf8');
    if (text.includes('sourceMappingURL')) {
      failures.push(`Source map reference in dist artifact: ${relPath}`);
    }
    if (text.includes('K_REVISION')) {
      failures.push(`Cloud Run revision key leaked into dist artifact: ${relPath}`);
    }
    scanForSecrets(text, relPath);
  }
}

const entrypoint = path.join(repoRoot, 'server', 'entrypoint.sh');
if (fs.existsSync(entrypoint)) {
  const text = fs.readFileSync(entrypoint, 'utf8');
  if (text.includes('K_REVISION')) {
    failures.push('server/entrypoint.sh must not write K_REVISION into public config.js');
  }
  scanForSecrets(text, path.relative(repoRoot, entrypoint));
}

const indexHtml = path.join(repoRoot, 'index.html');
if (fs.existsSync(indexHtml)) {
  const html = fs.readFileSync(indexHtml, 'utf8');
  const internalCommentPatterns = [
    '<!-- Google API Libraries',
    '<!-- Runtime configuration',
    'SEC-005:',
  ];
  for (const pattern of internalCommentPatterns) {
    if (html.includes(pattern)) {
      failures.push(`index.html still contains production-facing internal comment text: ${pattern}`);
    }
  }
}

for (const required of [
  path.join(repoRoot, 'public', 'robots.txt'),
  path.join(repoRoot, 'public', '.well-known', 'security.txt'),
]) {
  if (!fs.existsSync(required)) {
    failures.push(`Missing required public metadata file: ${path.relative(repoRoot, required)}`);
  }
}

if (failures.length > 0) {
  console.error(failures.join('\n'));
  process.exit(1);
}

console.log('Production artifact hardening checks passed.');
