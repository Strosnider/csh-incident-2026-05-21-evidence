# Security rule in `CLAUDE.md`

The following rule is now part of the project's standing instructions
for any contributor (human or AI) working on the codebase. It is
enforced both as documentation and at build time by the CI gate.

> **Browser/client code must never embed API credentials.** All
> external API calls go through the BFF using server-held,
> application-restricted, quota-capped credentials — never a key
> shipped in the SPA bundle or `/dist/config.js`. The only
> client-exposed credential is the Supabase **anon** key (a
> public-by-design RLS-gated JWT). This is enforced by
> `scripts/check-production-artifacts.mjs`, which fails the production
> build (`npm run build` → `check:production-artifacts`) if a
> Google/AWS/GitHub key, Supabase PAT/secret, OAuth client secret, or
> PEM private key appears in shipped `dist/` or
> `server/entrypoint.sh`.
>
> *Reason: the 2026-05-21 incident, where an unrestricted Google API
> key shipped client-side for ~10 months was abused for ~$2,000 of
> Gemini usage.*

Source: [`CLAUDE.md`](https://github.com/Strosnider/Cursor_Tracker/blob/main/CLAUDE.md) (commit `65df1569`).
