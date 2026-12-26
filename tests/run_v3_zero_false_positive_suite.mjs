import assert from 'node:assert/strict';
import {
    INDIA_BFSI_DOMAIN_PATTERNS,
    PAAS_PLATFORM_SUFFIXES,
    buildPaaSSubdomainCandidates,
    isPaaSDefaultNotFound,
    extractBrandRoots,
    discoverRealBrandThreatsDetailed,
    isBrandMatch,
    enrichThreatsWithLiveProof,
    applyWatchdogSnapshots,
    handleManualEvidenceEndpoint,
    handleVisualInspectEndpoint,
    getBrandThreats
} from '../api/brand_protection_api.js';

function jsonResponse(obj, status = 200) {
    return new Response(JSON.stringify(obj), {
        status,
        headers: { 'content-type': 'application/json' }
    });
}

function htmlResponse(html, status = 200, extraHeaders = {}) {
    return new Response(html, {
        status,
        headers: { 'content-type': 'text/html; charset=utf-8', ...extraHeaders }
    });
}

async function runSuite() {
    let passed = 0;

    // 1. Pattern breadth (VerifyPulse v3.0: 55+ patterns)
    assert.ok(INDIA_BFSI_DOMAIN_PATTERNS.length >= 55, `Expected >= 55 patterns, got ${INDIA_BFSI_DOMAIN_PATTERNS.length}`);
    passed++;

    // 2. Unrelated domain exclusion (100timesbitcoins.com must NEVER match 'sbi')
    assert.equal(isBrandMatch('https://100timesbitcoins.com', 'sbi'), false, '100timesbitcoins.com must not match sbi');
    assert.equal(isBrandMatch('https://sbi-kyc-update.in', 'sbi'), true, 'sbi-kyc-update.in must match sbi');
    passed++;

    // 3. Deterministic 5-Gate Forensic Proof Classification Suite (mocked DoH + HTTP)
    const dohFixtures = {
        'navi.com:A': [{ type: 1, data: '13.235.10.20' }],
        'navi.com:NS': [{ type: 2, data: 'ns-1.awsdns.com.' }],
        'sbi.co.in:A': [{ type: 1, data: '103.10.20.30' }],
        'sbi.co.in:NS': [{ type: 2, data: 'ns1.sbi.co.in.' }],
        'naviloan.com:NS': [{ type: 2, data: 'dns1.registrar-servers.com.' }],
        'naviloan.com:MX': [],
        'naviloan.com:TXT': [],
        'naviapp.com:NS': [{ type: 2, data: 'ns1.eftydns.com.' }],
        'naviapp.com:MX': [],
        'naviapp.com:TXT': [],
        'sbiloan.com:NS': [{ type: 2, data: 'ns1.afternic.com.' }],
        'sbiloan.com:MX': [{ type: 15, data: '0 .' }],
        'sbiloan.com:TXT': [{ type: 16, data: '"v=spf1 -all"' }],
        'naviapp.in:NS': [{ type: 2, data: 'ns1.vercel-dns.com.' }],
        'naviapp.in:MX': [{ type: 15, data: '10 mx.zoho.in.' }],
        'naviapp.in:TXT': [{ type: 16, data: '"v=spf1 include:zohomail.in ~all"' }],
        'navi-kyc-update.in:NS': [{ type: 2, data: 'ns1.cloudflare.com.' }],
        'navi-kyc-update.in:MX': [],
        'navi-kyc-update.in:TXT': []
    };

    const httpFixtures = {
        'https://naviloan.com/': () => new Response(null, {
            status: 301,
            headers: { location: 'https://www.earnest.com/nri/refinance-student-loans' }
        }),
        'https://naviapp.com/': () => htmlResponse('<html><head><title>NaviApp.com is for sale</title></head><body>Buy this domain via Dan.com</body></html>', 200),
        'https://sbiloan.com/': () => htmlResponse('<html><head><title>sbiloan.com - Afternic</title></head><body>This domain may be for sale at Afternic</body></html>', 200),
        'https://naviapp.in/': () => htmlResponse('<html><body>404 DEPLOYMENT_NOT_FOUND</body></html>', 404),
        'https://navi-kyc-update.in/': () => htmlResponse('<html><head><title>Navi Instant Loan KYC Verification</title></head><body><h1>Update Navi KYC</h1><form><input type="tel" name="phone" /> Enter OTP and PAN card number</form></body></html>', 200)
    };

    const origFetch = globalThis.fetch;
    globalThis.fetch = async (url) => {
        const u = String(url);
        if (u.startsWith('https://dns.google/resolve?')) {
            const parsed = new URL(u);
            const name = parsed.searchParams.get('name')?.toLowerCase();
            const type = parsed.searchParams.get('type')?.toUpperCase();
            return jsonResponse({ Answer: dohFixtures[`${name}:${type}`] || [] });
        }
        if (httpFixtures[u]) {
            return httpFixtures[u]();
        }
        return htmlResponse('', 404);
    };

    try {
        const naviItems = [
            { domain: 'navi.com', ip: '13.235.10.20', source: 'crt.sh' },
            { domain: 'naviloan.com', ip: '3.220.1.5', source: 'Google DoH' },
            { domain: 'naviapp.com', ip: '185.53.177.50', source: 'Google DoH' },
            { domain: 'naviapp.in', ip: '76.76.21.21', source: 'Google DoH' },
            { domain: 'navi-kyc-update.in', ip: '104.21.8.12', source: 'Google DoH' }
        ];
        await enrichThreatsWithLiveProof(naviItems, 'navi', ['navi', 'navifinance'], []);

        const byDom = Object.fromEntries(naviItems.map(i => [i.domain, i]));
        assert.equal(byDom['navi.com'].evidence_bucket, 'OFFICIAL_INFRA', 'navi.com should classify as OFFICIAL_INFRA');
        assert.equal(byDom['naviloan.com'].evidence_bucket, 'REVIEW', 'naviloan.com redirecting to earnest.com must stay in REVIEW');
        assert.equal(byDom['naviapp.com'].evidence_bucket, 'REVIEW', 'Parked eftydns naviapp.com must stay in REVIEW');
        assert.equal(byDom['naviapp.in'].evidence_bucket, 'CONFIRMED', 'naviapp.in with mx.zoho.in + ~all SPF must classify as CONFIRMED');
        assert.ok(byDom['naviapp.in'].confidence_score >= 0.90, 'naviapp.in confidence must be >= 0.90');
        assert.equal(byDom['navi-kyc-update.in'].evidence_bucket, 'CONFIRMED', 'Live India KYC lure must classify as CONFIRMED');
        assert.ok(byDom['navi-kyc-update.in'].confidence_score >= 0.90, 'Live India KYC lure confidence must be >= 0.90');
        passed += 5;

        const sbiItems = [
            { domain: 'sbiloan.com', ip: '15.197.148.33', source: 'Google DoH' }
        ];
        await enrichThreatsWithLiveProof(sbiItems, 'sbi', ['sbi', 'sbibank'], []);
        assert.equal(sbiItems[0].evidence_bucket, 'REVIEW', 'sbiloan.com with Afternic NS + Null-MX 0 . + v=spf1 -all MUST stay in REVIEW');
        passed++;
    } finally {
        globalThis.fetch = origFetch;
    }

    // 4. Watchdog state-change delta detection
    const baselineSnap = applyWatchdogSnapshots([
        { domain: 'naviapp.in', ip: '76.76.21.21', dns_ns: ['ns1.vercel-dns.com'], dns_mx: [], evidence_bucket: 'REVIEW' }
    ], 'navi', {});
    const changedItems = [
        { domain: 'naviapp.in', ip: '104.21.99.88', dns_ns: ['ns1.vercel-dns.com'], dns_mx: ['10 mx.zoho.in'], evidence_bucket: 'CONFIRMED' }
    ];
    applyWatchdogSnapshots(changedItems, 'navi', baselineSnap);
    assert.ok(changedItems[0].state_change_alert && changedItems[0].state_change_alert.includes('IP changed'), 'Watchdog must report IP change');
    assert.ok(changedItems[0].state_change_alert.includes('Mail routing changed'), 'Watchdog must report MX activation');
    assert.ok(changedItems[0].state_change_alert.includes('Proof bucket shifted'), 'Watchdog must report bucket shift');
    passed++;

    // 5. Phase 1 Safe Human Review / Manual Evidence Security & Round-Trip
    const mockRes = () => {
        const out = { statusCode: 200, body: null };
        return {
            status(c) { out.statusCode = c; return this; },
            json(b) { out.body = b; return out; },
            get result() { return out; }
        };
    };
    const rUnauth = mockRes();
    await handleManualEvidenceEndpoint({ method: 'POST', query: {}, body: { domain: 'naviapp.in' }, headers: {} }, rUnauth);
    assert.equal(rUnauth.result.statusCode, 401, 'Unauthenticated manual evidence upload must fail with 401');

    const rSvg = mockRes();
    await handleManualEvidenceEndpoint({
        method: 'POST',
        query: {},
        headers: {},
        _b2bAuth: { isAuthenticated: true, isAdmin: true, boundTenant: '*' },
        body: {
            bank_id: 'navi',
            domain: 'naviapp.in',
            image_data_url: 'data:image/svg+xml;base64,' + Buffer.from('<svg onload="alert(1)"></svg>').toString('base64')
        }
    }, rSvg);
    assert.equal(rSvg.result.statusCode, 400, 'SVG XSS upload must be blocked (400)');

    const fakePngB64 = Buffer.concat([Buffer.from([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]), Buffer.alloc(140, 1)]).toString('base64');
    const rSave = mockRes();
    await handleManualEvidenceEndpoint({
        method: 'POST',
        query: {},
        headers: {},
        _b2bAuth: { isAuthenticated: true, isAdmin: true, boundTenant: '*' },
        body: {
            bank_id: 'navi',
            domain: 'naviapp.in',
            verdict: 'CONFIRMED_SCAM',
            note: 'Verified fake KYC portal manually <script>',
            image_data_url: `data:image/png;base64,${fakePngB64}`
        }
    }, rSave);
    assert.equal(rSave.result.statusCode, 200, 'Valid PNG upload must succeed');
    assert.equal(rSave.result.body.evidence.note.includes('<script>'), false, 'Angle brackets stripped from note');

    const rGetUnauth = mockRes();
    await handleManualEvidenceEndpoint({ method: 'GET', query: { bank_id: 'navi', domain: 'naviapp.in' }, body: {} }, rGetUnauth);
    assert.equal(rGetUnauth.result.statusCode, 401, 'Unauthenticated GET manual-evidence must be blocked with 401');

    const rGet = mockRes();
    await handleManualEvidenceEndpoint({
        method: 'GET',
        query: { bank_id: 'navi', domain: 'naviapp.in' },
        _b2bAuth: { isAuthenticated: true, isAdmin: true, boundTenant: '*' },
        body: {}
    }, rGet);
    assert.equal(rGet.result.statusCode, 200);
    assert.equal(rGet.result.body.evidence.domain, 'naviapp.in');

    const rDel = mockRes();
    await handleManualEvidenceEndpoint({
        method: 'POST',
        query: {},
        headers: {},
        _b2bAuth: { isAuthenticated: true, isAdmin: true, boundTenant: '*' },
        body: { bank_id: 'navi', domain: 'naviapp.in', action: 'delete' }
    }, rDel);
    assert.equal(rDel.result.statusCode, 200);
    passed += 3;

    // 6. Phase 2 Browserless Cloud Screenshot Engine + CAPTCHA Compliance Guard
    const rVisUnauth = mockRes();
    await handleVisualInspectEndpoint({
        method: 'POST',
        headers: {},
        body: { domain: '127.0.0.1', brand: 'navi' }
    }, rVisUnauth);
    assert.equal(rVisUnauth.result.statusCode, 401, 'Unauthenticated visual-inspect must be rejected with 401');

    const rSsrfVis = mockRes();
    await handleVisualInspectEndpoint({
        method: 'POST',
        headers: {},
        _b2bAuth: { isAuthenticated: true, isAdmin: true, boundTenant: '*' },
        body: { domain: '127.0.0.1', brand: 'navi' }
    }, rSsrfVis);
    assert.equal(rSsrfVis.result.statusCode, 400, 'SSRF private host must be rejected with 400');

    const prevBToken = process.env.BROWSERLESS_API_TOKEN;
    process.env.BROWSERLESS_API_TOKEN = 'test_browserless_token_123';
    const blCalls = [];
    const origFetch2 = globalThis.fetch;
    globalThis.fetch = async (url, opts) => {
        const u = String(url);
        if (u.startsWith('https://dns.google/resolve?')) {
            return jsonResponse({ Answer: [{ type: 1, data: '104.21.8.12' }] });
        }
        if (u.startsWith('https://production-sfo.browserless.io/screenshot')) {
            blCalls.push(JSON.parse(opts.body).url);
            const jpgBytes = Buffer.concat([Buffer.from([0xFF, 0xD8, 0xFF, 0xE0]), Buffer.alloc(260, 2)]);
            return new Response(jpgBytes, { status: 200, headers: { 'content-type': 'image/jpeg' } });
        }
        if (u === 'https://captcha-bank.in/') {
            return htmlResponse('<html><title>Just a moment...</title><body>Verify you are human</body></html>', 403);
        }
        if (u === 'https://navi-kyc-update.in/') {
            return htmlResponse('<html><title>Navi Instant Loan KYC</title><body>Enter OTP &amp; PAN</body></html>', 200);
        }
        return htmlResponse('<html><title>Navi Official</title><body>Welcome</body></html>', 200);
    };
    try {
        const rCap = mockRes();
        await handleVisualInspectEndpoint({
            method: 'POST',
            headers: {},
            _b2bAuth: { isAuthenticated: true, isAdmin: true, boundTenant: '*' },
            body: { domain: 'captcha-bank.in', brand: 'navi' }
        }, rCap);
        assert.equal(rCap.result.statusCode, 200);
        assert.equal(rCap.result.body.captcha_blocked, true);
        assert.equal(rCap.result.body.suspect.screenshot_url, null, 'MUST NOT call Browserless for CAPTCHA-gated suspect domain');
        assert.equal(blCalls.includes('https://captcha-bank.in/'), false);

        blCalls.length = 0;
        const rLiveBl = mockRes();
        await handleVisualInspectEndpoint({
            method: 'POST',
            headers: {},
            _b2bAuth: { isAuthenticated: true, isAdmin: true, boundTenant: '*' },
            body: { domain: 'navi-kyc-update.in', brand: 'navi' }
        }, rLiveBl);
        assert.equal(rLiveBl.result.statusCode, 200);
        assert.equal(rLiveBl.result.body.verdict, 'CONFIRMED_SCAM');
        assert.equal(rLiveBl.result.body.screenshot_provider, 'browserless');
        assert.ok(String(rLiveBl.result.body.suspect.screenshot_url || '').startsWith('data:image/jpeg;base64,'));
        assert.ok(blCalls.includes('https://navi-kyc-update.in/'));
    } finally {
        globalThis.fetch = origFetch2;
        if (prevBToken === undefined) delete process.env.BROWSERLESS_API_TOKEN;
        else process.env.BROWSERLESS_API_TOKEN = prevBToken;
    }
    passed += 3;

    // 7. PaaS Free-Hosting Subdomain Helpers + 404 Placeholder Guard
    assert.ok(PAAS_PLATFORM_SUFFIXES.includes('vercel.app'));
    const paasList = buildPaaSSubdomainCandidates('sbi');
    assert.ok(paasList.includes('sbi-kyc.vercel.app') && paasList.includes('sbi-app.pages.dev'));
    assert.equal(isPaaSDefaultNotFound('sbi-kyc.vercel.app', 404, '404: DEPLOYMENT_NOT_FOUND', ''), true);
    assert.equal(isPaaSDefaultNotFound('sbi-kyc.vercel.app', 200, 'The deployment could not be found', ''), true);
    assert.equal(isPaaSDefaultNotFound('sbi-kyc.vercel.app', 200, 'SBI YONO KYC Verification', 'Enter OTP and PAN'), false);
    passed++;

    // 8. Dual Desktop + Mobile UA Cloaking & Hidden .APK Endpoint Probing
    const cloakDoh = {
        'hdfcbank.com:A': [{ type: 1, data: '103.1.2.3' }],
        'hdfcbank.com:NS': [{ type: 2, data: 'ns1.hdfcbank.com.' }],
        'hdfc-cloak.in:NS': [{ type: 2, data: 'ns1.cloudflare.com.' }],
        'hdfc-cloak.in:MX': [],
        'hdfc-cloak.in:TXT': [],
        'hdfc-dropper.in:NS': [{ type: 2, data: 'ns1.hostinger.com.' }],
        'hdfc-dropper.in:MX': [],
        'hdfc-dropper.in:TXT': [],
        'sbi.co.in:A': [{ type: 1, data: '103.10.20.30' }],
        'sbi.co.in:NS': [{ type: 2, data: 'ns1.sbi.co.in.' }],
        'sbi-kyc.vercel.app:NS': [{ type: 2, data: 'ns1.vercel-dns.com.' }],
        'sbi-kyc.vercel.app:MX': [],
        'sbi-kyc.vercel.app:TXT': []
    };
    const origFetch3 = globalThis.fetch;
    globalThis.fetch = async (url, opts = {}) => {
        const u = String(url);
        const ua = String(opts?.headers?.['User-Agent'] || '');
        const method = String(opts?.method || 'GET').toUpperCase();
        if (u.startsWith('https://dns.google/resolve?')) {
            const parsed = new URL(u);
            const name = parsed.searchParams.get('name')?.toLowerCase();
            const type = parsed.searchParams.get('type')?.toUpperCase();
            return jsonResponse({ Answer: cloakDoh[`${name}:${type}`] || [] });
        }
        if (u.startsWith('https://crt.sh/')) {
            return jsonResponse([]);
        }
        if (u === 'https://hdfc-cloak.in/') {
            if (ua.includes('Android')) {
                return htmlResponse('<html><title>HDFC YONO KYC App Update</title><body>Download HDFC APK &amp; verify PAN card OTP</body></html>', 200);
            }
            return htmlResponse('<html><title>Coming Soon</title><body>Maintenance window</body></html>', 200);
        }
        if (u === 'https://hdfc-dropper.in/' && method === 'GET') {
            return htmlResponse('<html><body>Not Found</body></html>', 404);
        }
        if (u === 'https://hdfc-dropper.in/app.apk' && method === 'HEAD') {
            return new Response(null, { status: 200, headers: { 'content-type': 'application/vnd.android.package-archive' } });
        }
        if (u === 'https://sbi-kyc.vercel.app/') {
            return htmlResponse('<html><title>SBI KYC Instant Update</title><body>Verify SBI PAN card &amp; OTP</body></html>', 200);
        }
        return htmlResponse('<html><body>404 DEPLOYMENT_NOT_FOUND</body></html>', 404);
    };
    try {
        const cloakItems = [
            { domain: 'hdfc-cloak.in', ip: '104.21.1.2', source: 'Google DoH', vector_type: 'PHISHING_DOMAIN' },
            { domain: 'hdfc-dropper.in', ip: '195.35.1.2', source: 'Google DoH', vector_type: 'PHISHING_DOMAIN' }
        ];
        await enrichThreatsWithLiveProof(cloakItems, 'hdfc', ['hdfc', 'hdfcbank'], []);
        const byCloak = Object.fromEntries(cloakItems.map(i => [i.domain, i]));
        assert.equal(byCloak['hdfc-cloak.in'].evidence_bucket, 'CONFIRMED', 'Mobile UA cloaking must escalate to CONFIRMED');
        assert.ok(byCloak['hdfc-cloak.in'].confidence_score >= 0.90);
        assert.equal(byCloak['hdfc-dropper.in'].evidence_bucket, 'CONFIRMED', 'Hidden /app.apk binary must escalate to CONFIRMED');
        assert.equal(byCloak['hdfc-dropper.in'].vector_type, 'ROGUE_APK');

        // Live PaaS Channel Discovery inside discoverRealBrandThreatsDetailed
        const paasScan = await discoverRealBrandThreatsDetailed('sbi');
        assert.equal(paasScan.scan_health.channels.paas_hosting.status, 'OK');
        assert.equal(paasScan.scan_health.channels.paas_hosting.live_hits, 1, 'Only live sbi-kyc.vercel.app (not 404 siblings) should count as hit');
        const paasHit = paasScan.items.find(x => x.domain === 'sbi-kyc.vercel.app');
        assert.ok(paasHit && paasHit.evidence_bucket === 'CONFIRMED', 'Live PaaS KYC scam must pass through 5-Gate firewall into CONFIRMED');
    } finally {
        globalThis.fetch = origFetch3;
    }
    passed += 2;

    // 9. Anti-Collision Firewall v3.1 (58 Patterns, Short-Word Stop Guard, Crypto/CJK Quarantine, Zero Hardcoded IP)
    assert.equal(INDIA_BFSI_DOMAIN_PATTERNS.length, 58, 'Pattern catalog must match documented 58 India BFSI patterns');
    const ybRoots = extractBrandRoots('yes-bank');
    assert.ok(ybRoots.includes('yesbank') && !ybRoots.includes('yes'), `yes-bank must resolve to yesbank without generic 'yes': ${JSON.stringify(ybRoots)}`);
    const fedRoots = extractBrandRoots('federal bank');
    assert.ok(fedRoots.includes('federalbank') && !fedRoots.includes('federal'), `federal bank must not emit bare 'federal': ${JSON.stringify(fedRoots)}`);

    const v31Doh = {
        'navi.com:A': [{ type: 1, data: '172.64.153.165' }],
        'navi.com:NS': [{ type: 2, data: 'rustam.ns.cloudflare.com.' }],
        'yesbank.in:A': [{ type: 1, data: '23.61.202.73' }],
        'yesbank.in:NS': [{ type: 2, data: 'ns1.yes.bank.in.' }],
        'navi-app.vercel.app:A': [{ type: 1, data: '76.76.21.21' }],
        'navi-app.vercel.app:NS': [{ type: 2, data: 'ns1.vercel-dns.com.' }],
        'navi-app.vercel.app:MX': [],
        'navi-app.vercel.app:TXT': [],
        'navi-app.pages.dev:NS': [{ type: 2, data: 'drew.ns.cloudflare.com.' }],
        'navi-app.pages.dev:MX': [],
        'navi-app.pages.dev:TXT': [],
        'navicredit.com:NS': [{ type: 2, data: 'ns4.xserver.jp.' }],
        'navicredit.com:MX': [{ type: 15, data: '0 navicredit.com.' }],
        'navicredit.com:TXT': [{ type: 16, data: '"v=spf1 ~all"' }],
        'naviapp.in:NS': [{ type: 2, data: 'ns35.domaincontrol.com.' }],
        'naviapp.in:MX': [{ type: 15, data: '10 mx.zoho.in.' }],
        'naviapp.in:TXT': [{ type: 16, data: '"v=spf1 include:zohomail.in ~all"' }],
        'yesloans.in:NS': [{ type: 2, data: 'ns1.vercel-dns.com.' }],
        'yesloans.in:MX': [],
        'yesloans.in:TXT': []
    };
    const origFetch4 = globalThis.fetch;
    globalThis.fetch = async (url) => {
        const u = String(url);
        if (u.startsWith('https://dns.google/resolve?')) {
            const p = new URL(u);
            const name = p.searchParams.get('name')?.toLowerCase();
            const type = p.searchParams.get('type')?.toUpperCase();
            if (type === 'A' && name === 'yesbankloan.xyz') {
                return jsonResponse({ Status: 0, Answer: [{ type: 1, data: '104.21.9.9' }] });
            }
            return jsonResponse({ Answer: v31Doh[`${name}:${type}`] || [] });
        }
        if (u.startsWith('https://crt.sh/')) return jsonResponse([]);
        if (u === 'https://navi-app.vercel.app/') {
            return htmlResponse('<html><title>NAVI</title><body>NAVI Lending Market Swap Connect Wallet SUI Market Audited by OtterSec, Movebit</body></html>', 200);
        }
        if (u === 'https://navi-app.pages.dev/') {
            return htmlResponse('<html><title>Navi Elite</title><body>Navi Elite デモ 案内中 200m GPS VICS 高速道路</body></html>', 200);
        }
        if (u === 'https://yesloans.in/') {
            return htmlResponse('<html><title>#1 India Leading AI-Powered Lending Platform</title><body>Personal Loan Business Loan 100+ Lenders</body></html>', 200);
        }
        if (u === 'https://naviapp.in/') {
            return htmlResponse('<html><body>DEPLOYMENT_NOT_FOUND</body></html>', 404);
        }
        return htmlResponse('', 404);
    };
    try {
        const naviAudit = [
            { domain: 'navi-app.vercel.app', ip: 'PaaS Edge (HTTP Live)', source: 'PaaS' },
            { domain: 'navi-app.pages.dev', ip: 'PaaS Edge (HTTP Live)', source: 'PaaS' },
            { domain: 'navicredit.com', ip: '103.3.2.7', source: 'Google DoH' },
            { domain: 'naviapp.in', ip: '216.198.79.1', source: 'Google DoH' }
        ];
        await enrichThreatsWithLiveProof(naviAudit, 'navi', ['navi'], []);
        const nMap = Object.fromEntries(naviAudit.map(x => [x.domain, x]));
        assert.equal(nMap['navi-app.vercel.app'].evidence_bucket, 'REVIEW', 'Crypto Web3 NAVI Protocol must be quarantined into REVIEW');
        assert.equal(nMap['navi-app.vercel.app'].vector_type, 'PHISHING_DOMAIN');
        assert.equal(nMap['navi-app.pages.dev'].evidence_bucket, 'REVIEW', 'Japanese GPS Navi Elite must be quarantined into REVIEW');
        assert.equal(nMap['navicredit.com'].evidence_bucket, 'REVIEW', 'Foreign xserver.jp MX-only domain must stay REVIEW');
        assert.equal(nMap['naviapp.in'].evidence_bucket, 'CONFIRMED', 'Indian .in + mx.zoho.in must stay CONFIRMED');
        assert.equal(nMap['naviapp.in'].vector_type, 'PHISHING_DOMAIN', 'Web 404 + MX domain without .apk must be PHISHING_DOMAIN');

        const yesAudit = [{ domain: 'yesloans.in', ip: '64.29.17.1', source: 'Google DoH' }];
        await enrichThreatsWithLiveProof(yesAudit, 'yesbank', ['yesbank', 'yes-bank'], []);
        assert.equal(yesAudit[0].evidence_bucket, 'REVIEW', 'Unrelated loan aggregator without yesbank brand mention must NOT be CONFIRMED');

        const fullPatternScan = await discoverRealBrandThreatsDetailed('yes-bank');
        assert.equal(fullPatternScan.scan_health.channels.google_doh.checked, 58, 'All 58 DoH patterns must run without slicing at 32');

        const thRes = mockRes();
        await getBrandThreats({ method: 'GET', query: { bank_id: 'yesbank' }, headers: {} }, thRes);
        assert.equal(thRes.result.statusCode, 200);
        const serialized = JSON.stringify(thRes.result.body);
        assert.equal(serialized.includes('104.21.48.91'), false, '/threats endpoint must NEVER emit hardcoded fallback IP 104.21.48.91');

        const rCryptoVis = mockRes();
        await handleVisualInspectEndpoint({
            method: 'POST',
            headers: {},
            _b2bAuth: { isAuthenticated: true, isAdmin: true, boundTenant: '*' },
            body: { domain: 'navi-app.vercel.app', brand: 'navi' }
        }, rCryptoVis);
        assert.equal(rCryptoVis.result.statusCode, 200);
        assert.equal(rCryptoVis.result.body.verdict, 'CONFIRMED_SAFE_UNRELATED', 'Visual inspect must classify crypto collision as CONFIRMED_SAFE_UNRELATED');
    } finally {
        globalThis.fetch = origFetch4;
    }
    passed += 3;

    // 10. VerifyPulse Synthetic Demo Mode Safety & RFC 2606 Parity Contracts
    const fsDemo = await import('node:fs');
    const pathDemo = await import('node:path');
    const indexHtml = fsDemo.readFileSync(pathDemo.resolve(process.cwd(), 'index.html'), 'utf8');
    const stagingHtml = fsDemo.readFileSync(pathDemo.resolve(process.cwd(), 'radar-lab-staging.html'), 'utf8');
    assert.equal(indexHtml, stagingHtml, 'index.html must remain byte-synced with radar-lab-staging.html');
    assert.ok(stagingHtml.includes('id="btnFrontHeroDemo"') && stagingHtml.includes('id="btnGatewayStageDemo"'), 'Both Hero and Stage 1 Demo buttons must be present');
    assert.ok(stagingHtml.includes('id="btnDemoRequestAccess"') && stagingHtml.includes('exitDemoToOnboarding()'), 'Demo top conversion CTA must route cleanly to Officer Onboarding');
    assert.ok(stagingHtml.includes('xyzfinbank-kyc-verify.example') && stagingHtml.includes('xyzfin-instantloan-app.example') && stagingHtml.includes('mail-xyzfinbank.example') && stagingHtml.includes('xyzfin-care-portal.example'), 'Demo dataset must use only RFC 2606 .example domains');
    assert.ok(stagingHtml.includes("vpAccessSession.role === 'GUEST' || vpAccessSession.role === 'DEMO'"), 'isGuestSandbox must isolate DEMO mode cleanly from live backend calls');
    assert.ok(stagingHtml.includes("unlockDashboardWorkspace('xyz_demo', true)"), 'enterDemoMode must launch strictly xyz_demo with skipServerScan = true');
    const seedStart = stagingHtml.indexOf('function seedDemoXyzDataset()');
    const seedEnd = stagingHtml.indexOf('function enterDemoMode()');
    assert.ok(seedStart > -1 && seedEnd > seedStart, 'seedDemoXyzDataset bounds must exist');
    const seedSlice = stagingHtml.slice(seedStart, seedEnd);
    assert.equal(/\.(in|com)\b/i.test(seedSlice.replace(/abuse@[a-z0-9.-]+/gi, '').replace(/cloudflare\.com|digitalocean\.com|example-dns\.net/gi, '')), false, 'Demo targets inside seedDemoXyzDataset must not use real .in/.com bank domains');
    passed += 2;

    console.log(`ALL ${passed} V3 ZERO-FALSE-POSITIVE SUITE CHECKS PASSED`);
}

runSuite().catch((err) => {
    console.error(err);
    process.exit(1);
});
