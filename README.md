# VerifyPulse RADAR

> **BFSI Brand Protection, Lookalike Domain Triage, and Forensic Evidence Console for Indian FinTechs, NBFCs, and Banks.**

[Live Console](https://www.verify-pulse.com/) · [API Documentation](https://www.verify-pulse.com/docs.html) · [Trust Center](https://www.verify-pulse.com/trust.html) · [Risk Management](https://www.verify-pulse.com/risk-management.html) · [Service Status](https://www.verify-pulse.com/status.html) · [Security Policy](SECURITY.md)

VerifyPulse RADAR helps security teams identify unauthorized lookalike domains and flagged rogue APK indicators targeting Indian BFSI institutions. It focuses on protecting customer trust and institutional brand identity with transparent, evidence-backed triage rather than unverified scores.

---

## Implemented Capabilities (Verified in Code)

| Capability | Actual Code Implementation | Source |
|---|---|---|
| **On-Demand 4-Channel Recon** | Queries curated local feed (`pipeline/daily-data/india_scams.jsonl`), resolves India BFSI lookalike patterns live via Google DNS-over-HTTPS (`dns.google`), probes high-abuse free-hosting PaaS subdomains (`vercel.app`, `netlify.app`, `pages.dev`, `web.app`, `github.io`), and runs bounded on-demand SSL queries against public `crt.sh`. | [`api/brand_protection_api.js`](api/brand_protection_api.js) |
| **5-Gate Zero-False-Positive Firewall** | Separates verified threats (`CONFIRMED`) from ambiguous or unrelated domains (`REVIEW`) and owned assets (`OFFICIAL_INFRA`): audits `3xx` external redirects (`naviloan.com -> earnest.com`), quarantines parked domain brokers & unclaimed PaaS 404s, ignores RFC 7505 Null-MX (`0 .`) and hard-fail `v=spf1 -all`, flags active unauthorized `MX + SPF` setups, and runs dual Desktop + Android Mobile UA & hidden `/app.apk` / `/download` checks. | [`api/brand_protection_api.js`](api/brand_protection_api.js) |
| **State-Change Watchdog** | Stores per-domain DNS/IP/MX/bucket baselines (`vp:watchdog:<brand>` in Upstash KV/Redis or local snapshot JSON) and surfaces `state_change_alert` diffs when infrastructure changes between scans. | [`api/brand_protection_api.js`](api/brand_protection_api.js) |
| **Takedown Draft Generator** | Maps nameservers to hosting abuse contacts (`abuse@cloudflare.com`, `abuse@godaddy.com`, `abuse@hostinger.com`, `abuse@nixi.in`, etc.) and generates RFC 2142 & IT Act Sec 66D notice drafts with SHA-256 evidence digests for **manual filing** by the enterprise team. | [`lib/takedown_generator.js`](lib/takedown_generator.js) |
| **Hybrid Visual Verification** | Authenticated `POST /api/brand-protection/visual-inspect` inspects HTTP/redirect/title state and captures live JPEG screenshots via Browserless (`BROWSERLESS_API_TOKEN`) on non-CAPTCHA hosts, plus local Edge capture in staging. Respects `"Verify you are human"` / CAPTCHA gates without bypass and includes **Safe Human Review** (`POST /api/brand-protection/manual-evidence`) to attach analyst-verified screenshots (`<= 450 KB` PNG/JPEG/WebP, SVG/HTML blocked). | [`api/brand_protection_api.js`](api/brand_protection_api.js) |
| **Access Controls & Officer Queue** | SHA-256 VerifyPulse Authority Keys, single-tenant `VERIFY-LOCK` enforcement, SSRF private-IP rejection, rate limiting, and corporate-email MX verification with persistent Upstash KV queuing and Telegram/Resend alerts. | [`lib/security_controls.js`](lib/security_controls.js) |

---

## Explicit Operational Boundaries (What VerifyPulse Does Not Claim)

- **On-Demand, Not 24/7 Streaming:** Lookalike discovery and `crt.sh` Certificate Transparency queries execute on demand (or via scheduled endpoint triggers when configured), not via continuous global CT firehose streams or live Telegram scrapers.
- **Third-Party Upstream Dependency:** SSL CT discovery relies on public `crt.sh` availability; timeouts or HTTP errors surface explicitly as `PARTIAL_WARNING` instead of reporting zero findings as clean.
- **Drafts, Not Automated Regulatory Filing:** Notice drafts reference IT Act Section 66D and CERT-In reporting guidance cleanly for legal/SOC review; takedowns are **not** automatically submitted to CERT-In or registrars without an outbound mail integration or manual dispatch.
- **Bot & CAPTCHA Compliance:** Visual inspection stops immediately and sets `NEEDS_MANUAL_CHECK` whenever an anti-bot or human-verification challenge is encountered.

---

## Repository Structure

| Path | Contents |
|---|---|
| [`index.html`](index.html), [`radar-lab-staging.html`](radar-lab-staging.html) | VerifyPulse RADAR Glassmorphism UI (`VERIFY-LOCK` gateway, split-screen threat workbench, 20-point forensic matrix, Visual Proof & Safe Human Review drawer). |
| [`api/`](api/) | Vercel serverless handlers (`/api/brand-protection/*` via `api/brand_protection_api.js`, `/api/zeroday.js`, `/api/takedown.js`, `/api/status.js`, `/api/verify.js`). |
| [`lib/`](lib/) | Core forensic, security, quota, URL matching, and takedown notice modules (`takedown_generator.js`, `url_forensics.js`, `security_controls.js`, `quota_manager.js`). |
| [`scripts/`](scripts/) | Local Windows staging server (`dev_staging_server.ps1` with headless Edge visual proof capture) and operational helpers. |
| [`tests/`](tests/) | Regression, security, SSRF, B2B access-control, and v3.0 5-gate firewall verification suites. |
| [`pipeline/`](pipeline/) | Daily threat-intel scripts and compact hashed reputation index utilities. |
| [`docs/`](docs/) | Pilot scope, security operations, retention, and API documentation. |

---

## Local Development & Verification

**Requirements:** Node.js 20+ (and Windows PowerShell 5.1 + Microsoft Edge if running the local visual staging server).

```bash
npm ci --ignore-scripts
npm audit --omit=dev --audit-level=high
npm test
```

Key B2B RADAR test suites:
- `npm run test:v3-firewall` — VerifyPulse v3.0 pattern coverage (`58` patterns), redirect/parked/Null-MX exclusion, active mail weaponization, watchdog delta, SVG XSS block, SSRF block, and CAPTCHA guard (`15/15` checks).
- `npm run test:takedown` — Method enforcement, SSRF loopback/metadata/decimal/hex IP blocking, and valid takedown dossier generation (`13/13` checks).

To run local staging with Edge screenshot capture:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\dev_staging_server.ps1 -Port 4173
```

---

## Security & Responsible Disclosure

Please do **not** publish vulnerabilities in public issues. See [SECURITY.md](SECURITY.md) and [`/.well-known/security.txt`](https://www.verify-pulse.com/.well-known/security.txt).
