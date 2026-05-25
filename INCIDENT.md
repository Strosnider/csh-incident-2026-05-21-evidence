# Incident: leaked Google API key → unauthorized Gemini billing (~$2,000)

- **Date detected:** 2026-05-21 (charges incurred overnight 2026-05-20 → 2026-05-21)
- **Severity:** High (financial; project suspended)
- **Status:** Contained (root-cause key deleted); billing dispute + project reinstatement pending with Google
- **Owner:** john@strosnider.com

## Summary

An unrestricted Google API key that had been embedded in the SPA's public
client config (`/dist/config.js`) for ~10 months was abused by a third party
to run the Generative Language (Gemini) API at scale, incurring **~$2,000** in
unauthorized charges. Google's abuse systems detected the anomaly and
**suspended** the GCP project `better-curriculum-tracker` (`CONSUMER_SUSPENDED`).

This was **API-key abuse, not a Google account login compromise** — all
evidence points to the leaked key, and no account-level credentials were
involved.

## Root cause

- API key **`8cb7ab88-5b1f-476b-930e-919e0af42719`** ("Generative Language API
  Key", prefix `AIzaSyBPg5…`), created **2025-07-20**, had **no application or
  API restrictions** and was served in the SPA runtime config
  (`/dist/config.js`) — world-readable to any site visitor — for ~10 months.
- It was consumed client-side by `components/useGoogleSheets.ts` (via
  `ClientsContext.googleApiKey`), but because it carried no restrictions, the
  same key could call any enabled Google API on the project — including the
  billable Generative Language API.
- The exposure was identified independently in a pre-launch white-box pen test
  (issue #598, private repo) one day before the abuse; the pen test made a
  single negligible (~$0.0001) `generateContent` call to confirm the
  exploitability and did **not** cause the bill or further expose the key.

## Timeline (UTC)

- **2025-07-20** — unrestricted key `8cb7ab88…` created; subsequently shipped in `/dist/config.js`.
- **2026-05-20 (eve) – 05-21** — third party abuses the key against `generativelanguage.googleapis.com`; ~$2,000 accrues.
- **2026-05-21** — Google suspends project `better-curriculum-tracker` (`CONSUMER_SUSPENDED`); site config 404s; deploy service account invalidated.
- **2026-05-21T20:51:10Z** — leaked key `8cb7ab88…` **deleted**; verified it no longer authenticates (Gemini request → HTTP 400).
- **2026-05-22T01:12Z** — remaining Gemini keys remediated: `Gemini API Key` (`485559b0…`, unknown consumer) **deleted**; `Captivate QA Check` (`c91ac778…`) **restricted** to API=Generative Language + HTTP referrer `https://qa.strosnider.com/*`.

## Impact

- ~$2,000 unauthorized Generative Language API charges on billing account
  `015722-4ED98D-497EF7`.
- GCP project `better-curriculum-tracker` suspended → app (ect.strosnider.com),
  BFF, and dependent services offline until reinstated.

## Remediation completed

- Deleted leaked key `8cb7ab88…` (root cause) — confirmed dead.
- Deleted `Gemini API Key` `485559b0…` (consumer unknown; deleted as a
  precaution; soft-deleted, ~30-day recoverable).
- Restricted `Captivate QA Check` `c91ac778…` (referrer `https://qa.strosnider.com/*`
  + API target Generative Language).

## Outstanding / follow-ups

- [ ] **Billing dispute + reinstatement:** open a Google Cloud billing support
      case (text drafted) requesting a credit for the unauthorized usage and
      lifting the suspension; cite the deleted leaked key as root cause.
- [ ] Confirm exact amount/SKU/window in Billing → Reports (group by SKU).
- [x] **Fix the client-side exposure:** the leaked key only powered an
      abandoned Google Sheets integration, now **removed entirely** (#604) — no
      Google credential ships to the browser anymore. A CI guard against any
      future client-shipped key is tracked in #605. (Superseded #598.)
- [ ] Set a **billing budget + alert** (and ideally a quota cap) on the project.
- [ ] Consider moving the `Captivate QA Check` key into its own project
      (`csh-captivate-qa-reviewer`) so the on-hold Captivate app doesn't depend
      on a credential living in `better-curriculum-tracker`.
- [ ] Review the Google account's security (2FA, sessions, OAuth grants) as
      belt-and-braces, though the evidence indicates key abuse, not an account
      login breach.

## Lessons

- **Never ship an unrestricted API key to the browser.** A client key must be
  application-restricted (referrer/IP), API-restricted to exactly what it
  needs, and quota-capped — or, better, kept server-side behind the BFF.
- **A leaked credential is exploitable for as long as it's exposed** (here, ~10
  months) — exposure window, not discovery timing, is what matters.
- **Billing budgets/caps** turn "uncapped abuse" into "bounded abuse."
