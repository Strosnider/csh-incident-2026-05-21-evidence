# Evidence: 2026-05-21 leaked-key incident remediation

This repository is a small, focused mirror of the remediation work
done after the 2026-05-21 leaked-Google-API-key incident on the GCP
project `better-curriculum-tracker`. It exists so reviewers (Google
Cloud Trust & Safety, auditors, etc.) can verify the fix without
needing access to the full private application repository.

The application repository itself is private (`Strosnider/Cursor_Tracker`).
Every artifact here is a verbatim copy of a file or commit in that
repository; commit SHAs are referenced so the contents can be
independently confirmed if access to the private repo is granted.

## What happened (one-paragraph summary)

An unrestricted Google API key (`AIza…`, key id
`8cb7ab88-5b1f-476b-930e-919e0af42719`, created 2025-07-20) was
embedded in the single-page application's public runtime config
(`/dist/config.js`) for ~10 months. It was originally added to power a
Google Sheets integration that was explored briefly in mid-2025 and
then never shipped to users. The code became vestigial but the
credential continued to be embedded in the public bundle. A third
party located it and used it to drive Generative Language API
requests at scale overnight 2026-05-20 → 2026-05-21, incurring ~$2,000
in unauthorized charges. Google's abuse systems detected the anomaly
and suspended the project the same day.

Full detail in [`INCIDENT.md`](./INCIDENT.md).

## Verifying the remediation

### 1. The leaked credential is gone from the codebase

PR [#606](https://github.com/Strosnider/Cursor_Tracker/pull/606) (commit
`bc3b55ba`, merged 2026-05-21) removed the entire Google Sheets code
path that needed any Google credential:

- Deleted the integration hook (`components/useGoogleSheets.ts`) and
  its props, threading, and tests.
- Stopped writing `GOOGLE_API_KEY` / `GOOGLE_CLIENT_ID` into the SPA's
  runtime config (`server/entrypoint.sh`).
- Removed the `apis.google.com/js/api.js` script tag from `index.html`.
- Tightened Content-Security-Policy to drop the now-unneeded
  `apis.google.com` and `accounts.google.com` origins from
  `script-src` / `frame-src`.
- Removed the same variables from deploy scripts and docs.

Full diff: [`diffs/PR-606-remove-google-sheets.patch`](./diffs/PR-606-remove-google-sheets.patch).

After this change, the only credential shipped to the browser is the
Supabase **anon** key — a public-by-design RLS-gated JWT, equivalent
to Firebase's public web API key. Row-level security on the database
enforces access, not key secrecy.

### 2. A new credential leak cannot recur

PR [#607](https://github.com/Strosnider/Cursor_Tracker/pull/607) (commit
`65df1569`, merged 2026-05-22) added a guard to the production build
pipeline. The guard scans every file in the shipped `dist/` artifact
and the generated runtime config; it **fails the build closed** if it
finds any of the following patterns:

| Pattern                                | Regex                              |
| -------------------------------------- | ---------------------------------- |
| Google API key                         | `AIza[0-9A-Za-z_-]{35}`            |
| Google OAuth client secret             | `GOCSPX-[A-Za-z0-9_-]{20,}`        |
| Supabase personal access token         | `\bsbp_[a-z0-9]{40}\b`             |
| Supabase secret key                    | `\bsb_secret_[A-Za-z0-9]{20,}`     |
| AWS access key id                      | `\bAKIA[0-9A-Z]{16}\b`             |
| GitHub token                           | `\bgh[pousr]_[A-Za-z0-9]{36,}\b`   |
| PEM private key                        | `-----BEGIN ... PRIVATE KEY-----`  |

JWTs are also inspected: the Supabase **anon** key is a JWT that
legitimately ships to the browser, so blanket-rejecting all JWTs would
be wrong. Instead, every JWT-shaped string is base64-decoded and its
`role` claim is read; anything other than `anon` (e.g. a `service_role`
key, which bypasses RLS) fails the build. The token value is never
echoed to logs.

Script: [`gate/check-production-artifacts.mjs`](./gate/check-production-artifacts.mjs)
Tests:  [`gate/check-production-artifacts.test.mjs`](./gate/check-production-artifacts.test.mjs)
Full diff: PR [#607](https://github.com/Strosnider/Cursor_Tracker/pull/607) in the application repository.

> Note on the test file: one negative-case fixture in
> `gate/check-production-artifacts.test.mjs` is written as the
> expression `'sbp_' + '0123…'` rather than the literal
> `'sbp_0123…'` that appears in the application repository. The file
> the test writes to disk at runtime still contains the complete
> token (that's the case being detected); only the test source was
> string-split so GitHub's repository-wide push-protection scanner
> would not flag this evidence mirror as containing a real Supabase
> personal access token.

### 3. The gate is wired into both local builds and CI

The guard runs as the **last step** of the production build script in
`package.json`:

```json
"build": "npm run typecheck && rm -rf dist/ && esbuild … --minify && npm run check:production-artifacts"
```

So a local `npm run build` cannot complete with a leaked secret. The
guard also runs as a required test job in the GitHub Actions CI
pipeline (`.github/workflows/ci.yml`, the `npm run
check:production-artifacts:test` step) before any deploy job is
eligible to run.

### 4. The convention is documented for future contributors

A new top-level rule was added to the project's standing instructions
(`CLAUDE.md`), so any future contributor — human or AI — sees the rule
before touching client code. See
[`SECURITY-RULE-claude-md.md`](./SECURITY-RULE-claude-md.md).

## Repository contents

```
README.md                                  ← this file
INCIDENT.md                                ← full incident write-up
SECURITY-RULE-claude-md.md                 ← excerpt of the convention rule
gate/
  check-production-artifacts.mjs           ← the CI guard, verbatim
  check-production-artifacts.test.mjs      ← its unit tests
diffs/
  PR-606-remove-google-sheets.patch        ← removal of Google credentials
                                             (full PR #607 diff omitted —
                                             see GitHub link in section 2)
```

## Contact

John Strosnider · <john@strosnider.com>
