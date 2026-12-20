# VerifyPulse — Core Architecture & Operational Constitution

This document records the live architecture and immutable engineering standards of VerifyPulse RADAR.

## 1. B2B RADAR UI & Motion Standard (Scrolltide Glassmorphism)

- **Primary Interface:** [`index.html`](index.html) (mirrored from [`radar-lab-staging.html`](radar-lab-staging.html)).
- **Visual System:** Light `#fafafa` canvas, VisionOS-inspired Monochrome Liquid Glass panels (`backdrop-filter: blur(28px) saturate(160%)`), high-contrast `#020617` typography, smooth cursor glow aura, Lenis inertial scrolling, interactive Three.js 3D radar shield, and enterprise Vercel/Stripe-style header controls without loud clutter.
- **Master-Detail Split-Screen Workbench:** Left/top Threat Selector with `Confirmed Proof` vs `Needs Review` tabs + 7 forensic dossiers + Right-side 3D WebGL Shield & Smoking Gun Console.

## 2. VerifyPulse v3.0 Verification Pipeline (`api/brand_protection_api.js`)

1. **Multi-Channel Discovery:**
   - Curated local feed (`pipeline/daily-data/india_scams.jsonl`).
   - Parallel Google DoH recon across **58 India BFSI domain/homoglyph patterns**.
   - Bounded on-demand public `crt.sh` Certificate Transparency query (`smartCtQuery`).
   - Explicit `scan_health` reporting (`VERIFIED_COMPLETE` vs `PARTIAL_WARNING`) so upstream timeouts never appear as clean.
2. **5-Gate Zero-False-Positive Firewall (`enrichThreatsWithLiveProof`):**
   - **Owned Asset Filter:** Excludes canonical brand domains and tenant-approved whitelist domains (`OFFICIAL_INFRA`).
   - **Gate 1 — Redirect Audit:** Follows manual `3xx` headers; redirects to external regulated businesses (e.g., `naviloan.com -> earnest.com`) remain `REVIEW`, never auto-confirmed.
   - **Gate 2 — Parked Broker Quarantine:** Detects parked DNS providers (`afternic.com`, `atom.com`, `eftydns.com`, `dan.com`, `sedoparking`, etc.) and for-sale pages into `REVIEW`.
   - **Null-MX & Hard-Fail SPF Rejection:** RFC 7505 `0 .` MX and `-all` hard-fail SPF do not count as active mail spoofing; active unauthorized `MX + SPF` (e.g., `mx.zoho.in` + `~all` on `404` web hosts) raises `CONFIRMED` at `90%`.
   - **Live Brand & Lure HTML Check:** Detects genuine brand impersonation combined with Indian KYC/loan/OTP/APK phishing forms while filtering out unrelated foreign student-loan portals.
3. **Differential Watchdog:** Tracks domain IP/NS/MX/bucket changes in Upstash KV (`vp:watchdog:<brand>`) or local JSON (`staging_radar_snapshots.json`) and emits `state_change_alert` deltas.

## 3. Security, Privacy & Takedown Boundaries

- **Auth & Tenant Isolation (`lib/security_controls.js`):** SHA-256 key verification (`x-api-key` / `Authorization: Bearer`), single-tenant `VERIFY-LOCK` enforcement, and per-scope rate limits.
- **SSRF & XSS Hardening:** Strict public hostname regex + Google DoH public IPv4 validation blocks loopback, RFC1918, link-local, and CGNAT targets across `takedown_generator.js`, `visual-inspect`, and `manual-evidence`. Manual evidence uploads strictly allow `PNG/JPEG/WebP <= 450 KB` (`SVG/HTML` rejected).
- **CAPTCHA Compliance:** Automated inspection (`visual-inspect` in both cloud Browserless and local Edge staging) halts immediately upon encountering `"Verify you are human"` / anti-bot gates (`NEEDS_MANUAL_CHECK`) with zero bypass attempts.
- **Manual Notice Drafts (`lib/takedown_generator.js`):** Produces RFC 2142 & IT Act Section 66D notice drafts with canonical SHA-256 digests; never claims automatic government/registrar enforcement.

## 4. Legacy Consumer & Compatibility Routes

- Legacy `/api/verify.js`, `/api/payguard.js`, and archived [`archive/index-b2c-legacy-20261219.html`](archive/index-b2c-legacy-20261219.html) remain backed up cleanly for API compatibility and deterministic regression suites without interfering with B2B production traffic on `https://www.verify-pulse.com/`.
