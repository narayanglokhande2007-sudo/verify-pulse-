# VerifyPulse RADAR

**External Brand Protection & Lookalike Threat Intelligence for Indian Banks, NBFCs, and FinTechs.**

[![VerifyPulse Quality Gate](https://github.com/narayanglokhande2007-sudo/verify-pulse-/actions/workflows/quality-gate.yml/badge.svg)](https://github.com/narayanglokhande2007-sudo/verify-pulse-/actions/workflows/quality-gate.yml)
[![Daily Indian Scam Fetcher](https://github.com/narayanglokhande2007-sudo/verify-pulse-/actions/workflows/daily_scam_fetch.yml/badge.svg)](https://github.com/narayanglokhande2007-sudo/verify-pulse-/actions/workflows/daily_scam_fetch.yml)

[Live Console](https://www.verify-pulse.com/) · [Pilot Onboarding](https://www.verify-pulse.com/pilot.html) · [API Documentation](https://www.verify-pulse.com/docs.html) · [Trust Center](https://www.verify-pulse.com/trust.html) · [Risk Management](https://www.verify-pulse.com/risk-management.html) · [Service Status](https://www.verify-pulse.com/status.html) · [Security Policy](SECURITY.md)

---

## Protecting Customer Trust and Institutional Brand Identity

Financial impersonation in India starts outside the bank's core network: fake loan portals, phishing KYC links, free-hosted lookalike pages, and rogue Android `.apk` droppers targeting retail borrowers and account holders.

**VerifyPulse RADAR** gives fraud, SOC, and risk teams a fast, evidence-backed workbench to discover unauthorized lookalike domains, separate real impersonators from unrelated third parties, inspect visual and DNS proof, and prepare legal takedown drafts under officer control.

---

## How VerifyPulse RADAR Works (4 Clear Steps)

### 1. Verified Officer Access (`VERIFY-LOCK`)
Every bank or NBFC perimeter is protected behind corporate identity verification before any brand scan runs:
- **Corporate Email Shield:** Rejects personal webmail domains and verifies live MX mail records on public DNS before onboarding an officer request.
- **Authority Key & Tenant Isolation:** Uses SHA-256 hashed Authority Keys (`x-api-key` / session auth) and single-tenant locking so institution whitelists, triage notes, and audit trails stay strictly isolated.
- **Instant Officer Queue Alerts:** Saves onboarding requests in Upstash KV (`verifypulse-kv`) and alerts the founder console directly via email (`Founder@verify-pulse.com` via Resend) with Telegram fallback.

### 2. 4-Channel On-Demand Threat Discovery
When an authorised officer scans a financial brand, RADAR queries four live public channels on demand:
1. **Curated Threat Intelligence Feed:** Matches brand tokens against the daily validated indicator dataset ([`pipeline/daily-data/india_scams.jsonl`](pipeline/daily-data/india_scams.jsonl)).
2. **Live Indian BFSI DNS Recon:** Resolves high-risk lookalike patterns (`-loan`, `-kyc`, `-app`, `-apk`, `-verify`, `-helpline`, `-customercare`, and homoglyph variants) live via Google DNS-over-HTTPS (`dns.google`) across **58 defined Indian financial patterns** (checking up to 32 unique domain variants per brand query).
3. **Free-Hosting / PaaS Fraud Recon:** Probes high-abuse free hosting subdomains across **Vercel (`vercel.app`), Netlify (`netlify.app`), Cloudflare Pages (`pages.dev`), Firebase (`web.app`), and GitHub Pages (`github.io`)**, filtering out unclaimed platform 404 pages while catching live impersonation portals.
4. **SSL Certificate Transparency Lookup:** Queries public `crt.sh` certificate logs and verifies resolving vs dormant hosts in parallel, surfacing transparent `scan_health` channel telemetry (`VERIFIED_COMPLETE` or `PARTIAL_WARNING`).

### 3. 5-Gate Proof Firewall (Separating Confirmed Threats from False Alarms)
Raw domain matches often catch unrelated overseas companies or parked domains for sale. VerifyPulse runs every live candidate through deterministic forensic gates before assigning a confidence score:
- **Exact Brand Token Boundary & Whitelist Matching:** Prevents false substring collisions (for example, unrelated crypto or overseas sites) and excludes officer-approved official infrastructure (`OFFICIAL_INFRA`).
- **Redirect Destination Audit:** Follows HTTP `3xx` redirects to check whether a domain cleanly forwards to the bank's official site, redirects to a legitimate third-party business (`REVIEW`), or pushes directly to an `.apk` payload (`CONFIRMED`).
- **Domain-Broker & Parking Quarantine:** Detects Afternic, Dan (`eftydns.com`), Sedo, HugeDomains, Bodis, and ParkingCrew listings and keeps unweaponized parked domains cleanly separated from active scams.
- **Live Page, Mail Routing & Mobile Cloaking Proof:** Confirms high-confidence threats (`>= 90%`) when hard evidence is present:
  - Active Indian KYC / OTP / PAN / Aadhaar / loan lure forms on live HTML;
  - Dual **Desktop + Android Mobile User-Agent** cloaking checks plus `HEAD /app.apk` and `/download` endpoint inspection to catch mobile-only `.apk` droppers;
  - Unauthorized active mail setups (`MX` + permissive `SPF` capable of sending phishing emails, while cleanly ignoring RFC 7505 Null-MX `0 .` and hard-fail `v=spf1 -all`).
- **State-Change Watchdog:** Tracks DNS `A`, `NS`, `MX`, and bucket shifts across scans (`state_change_alert`) so an officer sees immediately if a dormant or parked lookalike suddenly activates hosting or mail routing.

### 4. Side-by-Side Visual Proof & Takedown Notice Drafts
- **Cloud Visual Evidence & Safe Analyst Verification:** Authorised officers can capture side-by-side JPEG screenshots of the official brand portal and open suspect pages via cloud browser rendering, inspect final redirect URLs and page titles, and attach analyst-verified PNG/JPEG/WebP screenshots (`<= 450 KB` with SVG/XSS blocking) stored in Upstash KV.
- **Officer-Controlled Takedown Notice Drafts:** Maps nameservers to registrar and hosting abuse desks (`abuse@cloudflare.com`, `abuse@godaddy.com`, `abuse@hostinger.com`, `abuse@nixi.in`, and related providers) and compiles **IT Act 2000 Section 66D**, **IT Rules 2021 Rule 3(1)(d)**, and **RFC 2142** takedown drafts with WebCrypto SHA-256 evidence digests for legal review and manual dispatch.

---

## Enterprise Governance & Operational Highlights

- **Transparent Scan Telemetry:** Every scan reports exact channel-by-channel health (`local_feed`, `google_doh`, `paas_hosting`, `ssl_ct_logs`) so teams always see complete coverage status alongside findings.
- **Defense-in-Depth API Guardrails:** Server-side SSRF filtering blocks private, loopback, cloud metadata (`169.254.x.x`), decimal, hex, and IPv6-mapped addresses before outbound inspections run.
- **Compliance-Respectful Inspection:** Passive DNS/HTTP forensics and visual inspection automatically halt and mark `NEEDS_MANUAL_CHECK` whenever an anti-bot or human-verification wall is present.
- **B2B Glassmorphism Workbench:** Responsive across desktop (`1440px+`) and mobile (`390px+`) viewports with a 20-point Forensic Dossier modal, State-Change Watchdog badges, whitelist management, and CISO CSV/JSON evidence export.

---

## Architecture & Repository Layout

| Path | Role |
|---|---|
| [`index.html`](index.html), [`radar-lab-staging.html`](radar-lab-staging.html) | VerifyPulse B2B RADAR UI (`VERIFY-LOCK` gateway, split-screen threat workbench, 7 smart forensic panels, Visual Proof drawer, 20-point dossier). |
| [`api/`](api/) | Vercel serverless handlers (`brand_protection_api.js`, `zeroday.js`, `takedown.js`, `status.js`, `verify.js`). |
| [`lib/`](lib/) | Core forensic, security, URL matching, quota, and takedown notice engines (`takedown_generator.js`, `url_forensics.js`, `security_controls.js`, `quota_manager.js`). |
| [`pipeline/`](pipeline/) | Automated daily threat-intelligence collection, compact sharded reputation index builders, freshness gates, and integrity manifest verification (`self_healing.py`). |
| [`tests/`](tests/) | Automated security, SSRF, B2B access-control, takedown hardening, and 5-gate zero-false-positive test suites. |
| [`docs/`](docs/) | Pilot scope, operations, data retention, and API documentation. |
| [`scripts/`](scripts/) | Local Windows staging runtime (`dev_staging_server.ps1`) and verification utilities. |

For detailed engineering notes, see [CORE_ARCHITECTURE.md](CORE_ARCHITECTURE.md).

---

## Local Verification & Quality Checks

**Requirements:** Node.js 20+ (and Windows PowerShell 5.1 + Microsoft Edge for local Edge screenshot staging).

```bash
npm ci --ignore-scripts
npm audit --omit=dev --audit-level=high
npm test
```

Focused B2B security & accuracy suites:
- `npm run test:v3-firewall` — Covers 58 defined Indian BFSI patterns, PaaS 404/live filtering, redirect/parked/Null-MX accuracy, active `MX + SPF` flagging, Desktop/Mobile UA cloaking, `/app.apk` probing, Watchdog deltas, SSRF blocking, XSS SVG rejection, and CAPTCHA compliance (`18/18` checks).
- `npm run test:takedown` — Covers HTTP method validation, auth scope checks, loopback/metadata/hex/decimal SSRF rejection, and SHA-256 notice dossier creation (`13/13` checks).
- `npm run test:enterprise` — Covers Tier 1–3 quotas, syndicate protection, custom rules, and API handler routing.

To launch the local staging server:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\dev_staging_server.ps1 -Port 4173
```

---

## Institutional Pilot & Security Contact

- **Live B2B Console:** [https://www.verify-pulse.com/](https://www.verify-pulse.com/)
- **Pilot & CISO Enquiries:** `Founder@verify-pulse.com`
- **Vulnerability Disclosure:** Follow [SECURITY.md](SECURITY.md) and [`/.well-known/security.txt`](https://www.verify-pulse.com/.well-known/security.txt).
