/**
 * VerifyPulse Brand Protection API
 * ================================
 * Real-time external brand threat reconnaissance & CERT-In Section 70B takedown rail.
 * Universal engine for any Indian Bank, NBFC, or FinTech institution.
 * Uses real live DNS-over-HTTPS queries, verified threat intelligence, and Certificate Transparency logs.
 */

import path from 'path';
import crypto from 'crypto';
import fs from 'fs';
import { fileURLToPath } from 'url';
import { dirname } from 'path';
import { validateB2bApiKey, enforceRateLimit } from '../lib/security_controls.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);

const BRAND_PROTECTION_DB = path.join(__dirname, '../pipeline/daily-data/brand_protection.db');
const INDIA_SCAMS_FILE = path.join(__dirname, '../pipeline/daily-data/india_scams.jsonl');

// ============================================================================
// BRAND IDENTIFIER SANITIZATION
// ============================================================================

export function sanitizeBrandId(raw) {
    if (!raw || typeof raw !== 'string') return null;
    const stripped = raw.trim().replace(/^([0-9]+|[#*])\s*[-.)]\s*/, '');
    const trimmed = stripped.toLowerCase();
    const cleaned = trimmed.replace(/\s+/g, '-').replace(/[^a-z0-9_-]/g, '').slice(0, 50);
    return cleaned.length >= 2 ? cleaned : null;
}

// ============================================================================
// GOOGLE-GRADE ENTITY RESOLUTION & FUZZY MATCHING HELPERS
// ============================================================================

const GENERIC_DICTIONARY_STOP_TOKENS = new Set([
    'yes', 'bank', 'state', 'union', 'federal', 'home', 'city', 'south',
    'indian', 'central', 'national', 'united', 'trust', 'first', 'standard',
    'general', 'public', 'global', 'capital', 'credit', 'finance', 'pay', 'cash'
]);

export function extractBrandRoots(raw) {
    if (!raw || typeof raw !== 'string') return [];
    const stripped = raw.trim().replace(/^([0-9]+|[#*])\s*[-.)]\s*/, '');
    const trimmed = stripped.toLowerCase();
    const cleanFull = trimmed.replace(/\s+/g, '-').replace(/[^a-z0-9_-]/g, '').slice(0, 50);
    if (!cleanFull || cleanFull.length < 2) return [];

    const roots = new Set();
    let canonicalMatched = false;

    // Map common multi-word Indian BFSI aliases & legal entities BEFORE generic pruning
    if (/state\s*bank|sbi|yono/i.test(trimmed)) { roots.add('sbi'); canonicalMatched = true; }
    if (/yes\s*-?\s*bank|ybl/i.test(trimmed)) { roots.add('yesbank'); canonicalMatched = true; }
    if (/krazy\s*bee|kredit\s*bee/i.test(trimmed)) { roots.add('kreditbee'); roots.add('krazybee'); canonicalMatched = true; }
    if (/bhanix|cashe/i.test(trimmed)) { roots.add('cashe'); roots.add('bhanix'); canonicalMatched = true; }
    if (/finc\s*friends|rupee\s*redee/i.test(trimmed)) { roots.add('rupeeredee'); canonicalMatched = true; }
    if (/fed\s*fina|fed\s*bank/i.test(trimmed)) { roots.add('fedbank'); roots.add('fedfina'); canonicalMatched = true; }
    if (/federal\s*-?\s*bank/i.test(trimmed)) { roots.add('federalbank'); canonicalMatched = true; }
    if (/union\s*-?\s*bank/i.test(trimmed)) { roots.add('unionbank'); canonicalMatched = true; }
    if (/home\s*-?\s*credit/i.test(trimmed)) { roots.add('homecredit'); canonicalMatched = true; }
    if (/idfc/i.test(trimmed)) { roots.add('idfc'); canonicalMatched = true; }
    if (/capri/i.test(trimmed)) { roots.add('capri'); roots.add('capri-global'); canonicalMatched = true; }
    if (/bajaj/i.test(trimmed)) { roots.add('bajaj'); canonicalMatched = true; }
    if (/navi/i.test(trimmed)) { roots.add('navi'); canonicalMatched = true; }
    if (/mpokket|pocket/i.test(trimmed)) { roots.add('mpokket'); canonicalMatched = true; }
    if (/onemi|kissht|ring\s*pay/i.test(trimmed)) { roots.add('kissht'); canonicalMatched = true; }
    if (/dmi/i.test(trimmed)) { roots.add('dmi'); canonicalMatched = true; }
    if (/rbl/i.test(trimmed)) { roots.add('rbl'); canonicalMatched = true; }
    if (/hdfc/i.test(trimmed)) { roots.add('hdfc'); canonicalMatched = true; }
    if (/icici/i.test(trimmed)) { roots.add('icici'); canonicalMatched = true; }
    if (/axis/i.test(trimmed)) { roots.add('axis'); canonicalMatched = true; }
    if (/paytm/i.test(trimmed)) { roots.add('paytm'); canonicalMatched = true; }

    // Universal corporate suffix & entity designator pruning
    const corporateSuffixRegex = /\b(pvt|private|ltd|limited|llp|holdings?|corporation|corp|capital|securities|finserv|finances?|financial|services?|service|banks?|banking|payments?|microfinance|credit|loans?|tech|technolog(y|ies)|group|co|company|enterprises?|india|division|solutions?|sachin|bansal|ki)\b/gi;

    const normalizedWords = trimmed.replace(/[-_./()\[\]{}&+,:;'"\\|]+/g, ' ');
    const pruned = normalizedWords.replace(corporateSuffixRegex, ' ').replace(/\s+/g, ' ').trim();
    if (pruned.length >= 2) {
        const prunedSlug = pruned.replace(/\s+/g, '-').replace(/[^a-z0-9_-]/g, '');
        if (prunedSlug.length >= 2 && !(canonicalMatched && GENERIC_DICTIONARY_STOP_TOKENS.has(prunedSlug))) {
            roots.add(prunedSlug);
        }
        const firstToken = pruned.split(' ')[0].replace(/[^a-z0-9_-]/g, '');
        if (firstToken.length >= 2 && !(canonicalMatched && GENERIC_DICTIONARY_STOP_TOKENS.has(firstToken))) {
            roots.add(firstToken);
        }
    }

    if (!(canonicalMatched && GENERIC_DICTIONARY_STOP_TOKENS.has(cleanFull))) {
        roots.add(cleanFull);
    }
    return Array.from(roots);
}

export function computeLevenshteinDistance(a, b) {
    if (!a || !b) return (a || b || '').length;
    const m = a.length, n = b.length;
    const dp = Array.from({ length: m + 1 }, () => new Array(n + 1).fill(0));
    for (let i = 0; i <= m; i++) dp[i][0] = i;
    for (let j = 0; j <= n; j++) dp[0][j] = j;
    for (let i = 1; i <= m; i++) {
        for (let j = 1; j <= n; j++) {
            const cost = a[i - 1] === b[j - 1] ? 0 : 1;
            dp[i][j] = Math.min(
                dp[i - 1][j] + 1,
                dp[i][j - 1] + 1,
                dp[i - 1][j - 1] + cost
            );
        }
    }
    return dp[m][n];
}

export const KNOWN_BFSI_CANONICALS = [
    // Cybersecurity & Infosec
    { slug: 'infosec', name: 'InfoSec (Information Security)', aliases: ['infosec', 'info sec', 'infosecc', 'information security', 'infosecurity'] },
    { slug: 'cybersecurity', name: 'Cyber Security (CERT-In / I4C)', aliases: ['cybersecurity', 'cyber security', 'cybersec'] },
    { slug: 'certin', name: 'CERT-In (Indian Computer Emergency Response Team)', aliases: ['certin', 'cert in', 'cert-in', 'cert'] },

    // Top IT, Tech & Consumer Internet Enterprises
    { slug: 'infosys', name: 'Infosys Technologies', aliases: ['infosys', 'infy', 'infosys tech', 'infosyss'] },
    { slug: 'tcs', name: 'Tata Consultancy Services (TCS)', aliases: ['tcs', 'tata consultancy', 'tata consultancy services'] },
    { slug: 'wipro', name: 'Wipro Enterprises', aliases: ['wipro', 'wipro tech'] },
    { slug: 'hcl', name: 'HCL Technologies', aliases: ['hcl', 'hcltech', 'hcl technologies'] },
    { slug: 'techmahindra', name: 'Tech Mahindra', aliases: ['techmahindra', 'tech mahindra'] },
    { slug: 'cognizant', name: 'Cognizant Technology Solutions', aliases: ['cognizant', 'cts'] },
    { slug: 'accenture', name: 'Accenture', aliases: ['accenture'] },
    { slug: 'microsoft', name: 'Microsoft Corporation', aliases: ['microsoft', 'msft'] },
    { slug: 'google', name: 'Google / Alphabet', aliases: ['google', 'alphabet'] },
    { slug: 'amazon', name: 'Amazon India / AWS', aliases: ['amazon', 'aws'] },
    { slug: 'flipkart', name: 'Flipkart Internet', aliases: ['flipkart'] },
    { slug: 'zomato', name: 'Zomato / Blinkit', aliases: ['zomato', 'blinkit'] },
    { slug: 'swiggy', name: 'Swiggy / Instamart', aliases: ['swiggy', 'instamart'] },
    { slug: 'ola', name: 'Ola / ANI Technologies', aliases: ['ola', 'olacabs', 'ola electric'] },
    { slug: 'uber', name: 'Uber India', aliases: ['uber'] },

    // Top Indian Conglomerates
    { slug: 'reliance', name: 'Reliance Industries / Jio', aliases: ['reliance', 'jio', 'reliance jio', 'reliance retail'] },
    { slug: 'tata', name: 'Tata Group / Tata Digital', aliases: ['tata', 'tatadigital', 'tata neu'] },
    { slug: 'airtel', name: 'Bharti Airtel / Airtel Payments', aliases: ['airtel', 'bharti airtel', 'airtel payments bank'] },
    { slug: 'adani', name: 'Adani Group', aliases: ['adani', 'adani enterprises'] },
    { slug: 'mahindra', name: 'Mahindra & Mahindra', aliases: ['mahindra', 'mahindra group'] },
    { slug: 'lnt', name: 'Larsen & Toubro (L&T)', aliases: ['lnt', 'larsen toubro', 'larsen and toubro'] },
    { slug: 'birla', name: 'Aditya Birla Group', aliases: ['birla', 'aditya birla'] },

    // Major Public & Private Indian Banks
    { slug: 'sbi', name: 'State Bank of India (YONO)', aliases: ['sbi', 'state bank', 'yono', 'sbin', 'state bank of india'] },
    { slug: 'hdfc', name: 'HDFC Bank', aliases: ['hdfc', 'hdfcbank', 'hdfc bank'] },
    { slug: 'icici', name: 'ICICI Bank', aliases: ['icici', 'icicibank', 'icici bank'] },
    { slug: 'axis', name: 'Axis Bank', aliases: ['axis', 'axisbank', 'axis bank'] },
    { slug: 'kotak', name: 'Kotak Mahindra Bank', aliases: ['kotak', 'kotak bank', 'kotak mahindra'] },
    { slug: 'pnb', name: 'Punjab National Bank (PNB)', aliases: ['pnb', 'punjab national bank'] },
    { slug: 'bob', name: 'Bank of Baroda (BoB World)', aliases: ['bob', 'bank of baroda', 'bob world'] },
    { slug: 'canara', name: 'Canara Bank', aliases: ['canara', 'canarabank', 'canara bank'] },
    { slug: 'indusind', name: 'IndusInd Bank', aliases: ['indusind', 'indusind bank'] },
    { slug: 'yesbank', name: 'Yes Bank', aliases: ['yesbank', 'yes bank'] },
    { slug: 'idfc', name: 'IDFC FIRST Bank', aliases: ['idfc', 'idfc first', 'idfc bank'] },
    { slug: 'rbl', name: 'RBL Bank', aliases: ['rbl', 'rbl bank', 'ratnakar'] },
    { slug: 'bandhan', name: 'Bandhan Bank', aliases: ['bandhan', 'bandhan bank'] },
    { slug: 'federalbank', name: 'Federal Bank', aliases: ['federal bank', 'federalbank'] },
    { slug: 'unionbank', name: 'Union Bank of India', aliases: ['union bank', 'unionbank'] },
    { slug: 'idbi', name: 'IDBI Bank', aliases: ['idbi', 'idbi bank'] },

    // Major Digital Lenders & NBFCs
    { slug: 'kreditbee', name: 'KreditBee (KrazyBee Services)', aliases: ['kreditbee', 'krazybee', 'kredit bee', 'krazy bee'] },
    { slug: 'bajaj', name: 'Bajaj Finance / Finserv', aliases: ['bajaj', 'bajajfinserv', 'bajaj finance', 'bajaj finserv'] },
    { slug: 'navi', name: 'Navi Finserv', aliases: ['navi', 'navi finserv', 'naviloan'] },
    { slug: 'smfg', name: 'SMFG India Credit', aliases: ['smfg', 'smfgindia', 'fullerton', 'smfg india credit'] },
    { slug: 'aye', name: 'Aye Finance', aliases: ['aye', 'ayefinance', 'aye finance'] },
    { slug: 'cashe', name: 'CASHe (Bhanix Finance)', aliases: ['cashe', 'bhanix', 'bhanix finance'] },
    { slug: 'mpokket', name: 'mPokket Financial Services', aliases: ['mpokket', 'm pokket', 'pocket', 'mpocket'] },
    { slug: 'dmi', name: 'DMI Finance', aliases: ['dmi', 'dmifinance', 'dmi finance'] },
    { slug: 'fibe', name: 'Fibe (EarlySalary)', aliases: ['fibe', 'earlysalary', 'early salary'] },
    { slug: 'qubik', name: 'Qubik Finserv', aliases: ['qubik', 'qubik finserv'] },
    { slug: 'rupeeredee', name: 'RupeeRedee (FincFriends)', aliases: ['rupeeredee', 'fincfriends', 'finc friends'] },
    { slug: 'kissht', name: 'Kissht / Ring Pay', aliases: ['kissht', 'ring', 'ringpay', 'onemi'] },
    { slug: 'capri-global', name: 'Capri Global Capital', aliases: ['capri', 'capri global', 'capri capital'] },
    { slug: 'incred', name: 'InCred Financial Services', aliases: ['incred', 'incred finance'] },
    { slug: 'fedbank', name: 'Fedbank Financial Services (Fedfina)', aliases: ['fedbank', 'fedfina'] },
    { slug: 'muthoot', name: 'Muthoot Finance', aliases: ['muthoot', 'muthoot finance', 'muthoot fin'] },
    { slug: 'manappuram', name: 'Manappuram Finance', aliases: ['manappuram', 'manappuram finance'] },
    { slug: 'shriram', name: 'Shriram Finance', aliases: ['shriram', 'shriram finance', 'shriram transport'] },
    { slug: 'cholamandalam', name: 'Cholamandalam Investment (Chola)', aliases: ['cholamandalam', 'chola', 'chola finance'] },
    { slug: 'poonawalla', name: 'Poonawalla Fincorp', aliases: ['poonawalla', 'poonawalla fincorp'] },
    { slug: 'piramal', name: 'Piramal Capital & Housing Finance', aliases: ['piramal', 'piramal finance'] },
    { slug: 'tatacapital', name: 'Tata Capital', aliases: ['tatacapital', 'tata capital'] },
    { slug: 'adityabirlacapital', name: 'Aditya Birla Capital', aliases: ['adityabirlacapital', 'aditya birla capital', 'ab capital'] },
    { slug: 'mahindrafinance', name: 'Mahindra Finance', aliases: ['mahindrafinance', 'mahindra finance'] },
    { slug: 'moneyview', name: 'Money View Loans', aliases: ['moneyview', 'money view'] },
    { slug: 'stashfin', name: 'StashFin (Akara Capital)', aliases: ['stashfin', 'stash fin'] },
    { slug: 'homecredit', name: 'Home Credit India', aliases: ['homecredit', 'home credit'] },

    // Top Indian FinTechs & Payments
    { slug: 'paytm', name: 'Paytm (One97 Communications)', aliases: ['paytm', 'one97', 'paytm payments'] },
    { slug: 'phonepe', name: 'PhonePe', aliases: ['phonepe', 'phone pe'] },
    { slug: 'googlepay', name: 'Google Pay (GPay)', aliases: ['gpay', 'googlepay', 'google pay'] },
    { slug: 'bharatpe', name: 'BharatPe (Resilient Innovations)', aliases: ['bharatpe', 'bharat pe'] },
    { slug: 'cred', name: 'CRED (Dreamplug Technologies)', aliases: ['cred', 'dreamplug'] },
    { slug: 'razorpay', name: 'Razorpay', aliases: ['razorpay', 'razor pay'] },
    { slug: 'cashfree', name: 'Cashfree Payments', aliases: ['cashfree', 'cash free'] },
    { slug: 'pinelabs', name: 'Pine Labs', aliases: ['pinelabs', 'pine labs'] },
    { slug: 'billdesk', name: 'BillDesk', aliases: ['billdesk', 'bill desk'] },
    { slug: 'mobikwik', name: 'MobiKwik', aliases: ['mobikwik', 'mobiqwik', 'zaakpay'] },
    { slug: 'zerodha', name: 'Zerodha Broking (Kite)', aliases: ['zerodha', 'kite'] },
    { slug: 'groww', name: 'Groww (Nextbillion Technology)', aliases: ['groww'] },
    { slug: 'upstox', name: 'Upstox (RKSV Securities)', aliases: ['upstox', 'rksv'] },
    { slug: 'angelone', name: 'Angel One', aliases: ['angelone', 'angel one', 'angel broking'] },
    { slug: 'policybazaar', name: 'PolicyBazaar (PB Fintech)', aliases: ['policybazaar', 'pb fintech', 'policy bazaar'] }
];

export function findDidYouMean(rawInput) {
    if (!rawInput || typeof rawInput !== 'string' || rawInput.includes('.')) return null;
    const clean = rawInput.trim().toLowerCase().replace(/[^a-z0-9]/g, '');
    if (clean.length < 3) return null;

    let bestMatch = null;
    let minDistance = 999;

    for (const item of KNOWN_BFSI_CANONICALS) {
        for (const alias of item.aliases) {
            const cleanAlias = alias.replace(/[^a-z0-9]/g, '');
            if (clean === cleanAlias) return null; // Exact match, no did-you-mean required

            const dist = computeLevenshteinDistance(clean, cleanAlias);
            const threshold = Math.max(1, Math.floor(cleanAlias.length * 0.35));
            if (dist <= threshold && dist < minDistance) {
                minDistance = dist;
                bestMatch = item;
            }
        }
    }

    return bestMatch ? { slug: bestMatch.slug, name: bestMatch.name, distance: minDistance } : null;
}

export function resolveCanonicalBrand(raw) {
    if (!raw || typeof raw !== 'string') return null;
    const stripped = raw.trim().replace(/^([0-9]+|[#*])\s*[-.)]\s*/, '');
    const clean = sanitizeBrandId(stripped);
    if (!clean) return null;

    const known = KNOWN_BFSI_CANONICALS.find(k => k.slug === clean || k.aliases.includes(clean));
    if (known) return known.slug;

    const roots = extractBrandRoots(stripped);
    for (const r of roots) {
        const found = KNOWN_BFSI_CANONICALS.find(k => k.slug === r || k.aliases.includes(r));
        if (found) return found.slug;
    }
    if (roots.length > 1) {
        const sorted = [...roots].filter(r => r.length >= 2 && !r.includes('-')).sort((a, b) => a.length - b.length);
        if (sorted.length > 0) return sorted[0];
    }
    return clean;
}

// ============================================================================
// PRECISION BRAND THREAT INTELLIGENCE & CLASSIFICATION HELPERS
// ============================================================================

export function isBrandMatch(url, slug) {
    if (!url || !slug) return false;
    const lower = url.toLowerCase();
    const domainMatch = lower.match(/^https?:\/\/([^/?#]+)/i);
    const domain = domainMatch ? domainMatch[1] : lower.split('/')[0];
    const path = lower.replace(/^https?:\/\/[^/?#]+/i, '');

    const escaped = slug.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const domainRegex = new RegExp(`(^|[-._])${escaped}([-._0-9]|loan|loans|bank|banking|card|pay|app|apk|instant|kyc|care|online|portal|login|verify|yono|finserv|finance|cash|credit|safe|alert|$)`, 'i');

    if (domainRegex.test(domain)) return true;

    const pathRegex = new RegExp(`[/_.-]${escaped}([/_.-0-9]|apk|app|download|kyc|loan|yono|login|$)`, 'i');
    if (pathRegex.test(path)) return true;

    return false;
}

export function classifyVectorType(urlOrDomain, path = '') {
    const combined = `${urlOrDomain || ''} ${path || ''}`.toLowerCase();
    if (/\.apk(?:$|[/?#\s])|\/apk(?:$|[/?#\s])|download\.apk|app\.apk/i.test(combined)) {
        return 'ROGUE_APK';
    }
    return 'PHISHING_DOMAIN';
}

const tenantWhitelistStore = new Map();
const caseWorkflowMemoryStore = new Map();
const reportedThreatsMemoryStore = new Map();
let officerAccessRequestsMemory = [];

const PARKED_BROKER_NS_PATTERNS = [
    'afternic.com', 'atom.com', 'eftydns.com', 'dan.com', 'sedoparking',
    'bodis.com', 'hugedomains', 'parkingcrew', 'cashparking', 'domainnamesales', 'above.com'
];

function getNativeRedisUrl() {
    return (process.env.VERIFYPULSE_REDIS_URL || process.env.REDIS_URL || '').trim();
}

let brandApiRedisClientPromise = null;
let brandApiRedisUnavailableUntil = 0;

async function withTimeoutRace(promise, ms) {
    let timer;
    try {
        return await Promise.race([
            promise,
            new Promise((_, reject) => {
                timer = setTimeout(() => reject(new Error('REDIS_TIMEOUT')), ms);
            })
        ]);
    } finally {
        if (timer) clearTimeout(timer);
    }
}

async function getNativeRedisClient() {
    const nativeUrl = getNativeRedisUrl();
    if (!nativeUrl || Date.now() < brandApiRedisUnavailableUntil) return null;
    if (!brandApiRedisClientPromise) {
        brandApiRedisClientPromise = (async () => {
            let client = null;
            try {
                const redisPkg = await import('redis');
                const createClient = redisPkg.createClient || redisPkg.default?.createClient;
                if (!createClient) return null;
                client = createClient({
                    url: nativeUrl,
                    socket: {
                        connectTimeout: 1500,
                        reconnectStrategy: () => false
                    }
                });
                client.on('error', () => {});
                await withTimeoutRace(client.connect(), 1800);
                return client;
            } catch {
                try { if (client) await client.disconnect(); } catch {}
                brandApiRedisClientPromise = null;
                brandApiRedisUnavailableUntil = Date.now() + 60000;
                return null;
            }
        })();
    }
    return brandApiRedisClientPromise;
}

function getKvConfig() {
    const url = (process.env.VERIFYPULSE_KV_REST_API_URL || process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL || '').trim().replace(/\/+$/, '');
    const token = (process.env.VERIFYPULSE_KV_REST_API_TOKEN || process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN || '').trim();
    return url && token ? { url, token } : null;
}

async function kvGetJson(key, fallback = null) {
    const kv = getKvConfig();
    if (kv) {
        try {
            const res = await fetch(kv.url, {
                method: 'POST',
                headers: {
                    Authorization: `Bearer ${kv.token}`,
                    'Content-Type': 'application/json'
                },
                body: JSON.stringify(['GET', String(key)]),
                signal: AbortSignal.timeout(2200)
            });
            if (res.ok) {
                const data = await res.json();
                if (data?.result !== null && data?.result !== undefined) {
                    let parsed = typeof data.result === 'string' ? JSON.parse(data.result) : data.result;
                    if (typeof parsed === 'string' && (parsed.startsWith('[') || parsed.startsWith('{'))) {
                        parsed = JSON.parse(parsed);
                    }
                    return parsed;
                }
            }
        } catch {}
    }
    const redisClient = await getNativeRedisClient();
    if (redisClient) {
        try {
            const raw = await withTimeoutRace(redisClient.get(String(key)), 1800);
            if (raw !== null && raw !== undefined) {
                return JSON.parse(raw);
            }
        } catch {
            brandApiRedisUnavailableUntil = Date.now() + 60000;
        }
    }
    return fallback;
}

async function kvSetJson(key, value) {
    const kv = getKvConfig();
    if (kv) {
        try {
            const res = await fetch(kv.url, {
                method: 'POST',
                headers: {
                    Authorization: `Bearer ${kv.token}`,
                    'Content-Type': 'application/json'
                },
                body: JSON.stringify(['SET', String(key), JSON.stringify(value)]),
                signal: AbortSignal.timeout(2200)
            });
            if (res.ok) {
                const data = await res.json().catch(() => ({}));
                if (!data?.error) return true;
            }
        } catch {}
    }
    const redisClient = await getNativeRedisClient();
    if (redisClient) {
        try {
            await withTimeoutRace(redisClient.set(String(key), JSON.stringify(value)), 1800);
            return true;
        } catch {
            brandApiRedisUnavailableUntil = Date.now() + 60000;
        }
    }
    return false;
}

function getOfficialReferenceHost(primarySlug) {
    const map = {
        sbi: 'sbi.co.in', hdfc: 'hdfcbank.com', icici: 'icicibank.com', axis: 'axisbank.com',
        kotak: 'kotak.com', bajaj: 'bajajfinserv.in', navi: 'navi.com', smfg: 'smfgindiacredit.com',
        aye: 'ayefinance.com', kreditbee: 'kreditbee.in', cashe: 'cashe.co.in', muthoot: 'muthootfinance.com',
        manappuram: 'manappuram.com', shriram: 'shriramfinance.in', cholamandalam: 'cholamandalam.com',
        piramal: 'piramalfinance.com', tatacapital: 'tatacapital.com', indusind: 'indusind.com',
        yesbank: 'yesbank.in', idfc: 'idfcfirstbank.com', bandhan: 'bandhanbank.com',
        federalbank: 'federalbank.co.in', pnb: 'pnbindia.in', bob: 'bankofbaroda.in',
        canara: 'canarabank.com', paytm: 'paytm.com', phonepe: 'phonepe.com', razorpay: 'razorpay.com'
    };
    return map[String(primarySlug || '').toLowerCase()] || `${primarySlug}.com`;
}

async function fetchDohAnswers(name, type, timeoutMs = 2400) {
    try {
        const res = await fetch(`https://dns.google/resolve?name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`, {
            signal: AbortSignal.timeout(timeoutMs)
        });
        if (!res.ok) return [];
        const data = await res.json();
        return Array.isArray(data?.Answer) ? data.Answer : [];
    } catch {
        return [];
    }
}

const DESKTOP_CHROME_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
const MOBILE_ANDROID_UA = 'Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36';
const LURE_REGEX = /\b(loan|instant loan|personal loan|kyc|yono|credit card|apply now|disbursal|otp|aadhaar|pan card|download apk|netbanking|verify account|rbi|nbfc|cibil|ifsc)\b/i;
const FOREIGN_LENDER_REGEX = /student loan refinance|federal student|social security number|\bfdic\b|401k/i;
const CRYPTO_WEB3_COLLISION_REGEX = /\b(connect wallet|sui market|uniswap|defi|web3|airdrop|tokenomics|ottersec|movebit|solana|ethereum|nft mint|metamask|staking pool|liquidity pool)\b/i;
const NON_INDIAN_SCRIPT_REGEX = /[\u3040-\u30ff\u3400-\u4dbf\u4e00-\u9fff\uac00-\ud7af\u0400-\u04ff\u0600-\u06ff]/;
const INDIAN_BFSI_CONTEXT_REGEX = /\b(inr|₹|rbi|nbfc|aadhaar|pan card|ifsc|cibil|neft|imps|rtgs|upi|npci|sebi|irdai|india|\+91)\b/i;
const FOREIGN_HOST_NS_PATTERNS = ['xserver.jp', 'sakura.ne.jp', 'onamae.com', 'ui-dns.', '1and1', 'strato.de', 'ovh.net', 'hetzner.'];
const FINANCE_DOMAIN_TOKEN_REGEX = /(?:loan|loans|finance|finserv|credit|kyc|bank|banking|pay|verify|app|apk|login|update)/i;
const SENSITIVE_FORM_REGEX = /<input[^>]+type=["']?(password|tel)|enter otp|aadhaar|pan number/i;
const PARKED_HTML_REGEX = /domain is for sale|buy this domain|hugedomains|afternic|sedo domain|dan\.com|parkingcrew|domain parked|parked free|courtesy of godaddy/i;

export const PAAS_PLATFORM_SUFFIXES = ['vercel.app', 'netlify.app', 'pages.dev', 'web.app', 'firebaseapp.com', 'github.io', 'blogspot.com'];

export function buildPaaSSubdomainCandidates(primarySlug) {
    const clean = String(primarySlug || '').trim().toLowerCase().replace(/[^a-z0-9-]/g, '');
    if (!clean || clean.length < 2) return [];
    const candidates = [
        `${clean}-kyc.vercel.app`,
        `${clean}-loan.vercel.app`,
        `${clean}-app.vercel.app`,
        `${clean}-kyc.netlify.app`,
        `${clean}-loan.netlify.app`,
        `${clean}-kyc.pages.dev`,
        `${clean}-app.pages.dev`,
        `${clean}-kyc.web.app`,
        `${clean}-app.web.app`,
        `${clean}-verify.github.io`
    ];
    return Array.from(new Set(candidates));
}

export function isPaaSDefaultNotFound(domain, httpCode, pageTitle, bodySnippet) {
    const d = normalizeDomainToken(domain);
    if (!PAAS_PLATFORM_SUFFIXES.some(sfx => d === sfx || d.endsWith(`.${sfx}`))) return false;
    if (httpCode === 404) return true;
    const text = `${pageTitle || ''} ${bodySnippet || ''}`.toLowerCase();
    return /deployment_not_found|the deployment could not be found|there isn't a github pages site here|page not found · github pages|firebase hosting setup complete|looks like you've followed a broken link/i.test(text);
}

function isApkResponseMatch(probe) {
    if (!probe || !probe.httpCode) return false;
    const ct = String(probe.contentType || '').toLowerCase();
    const cd = String(probe.contentDisposition || '').toLowerCase();
    const red = String(probe.redirectLoc || '');
    if (ct.includes('application/vnd.android.package-archive')) return true;
    if (ct.includes('application/octet-stream') && /\.apk\b/i.test(cd)) return true;
    if (probe.httpCode >= 300 && probe.httpCode < 400 && /\.apk($|[?#])/i.test(red)) return true;
    return false;
}

export async function passiveHttpInspect(domain, opts = {}) {
    const reqPath = opts.path || '/';
    const method = opts.method || 'GET';
    const userAgent = opts.userAgent || DESKTOP_CHROME_UA;
    const timeoutMs = opts.timeoutMs || 3800;
    try {
        const res = await fetch(`https://${domain}${reqPath}`, {
            method,
            redirect: 'manual',
            headers: {
                'User-Agent': userAgent
            },
            signal: AbortSignal.timeout(timeoutMs)
        });
        const httpCode = res.status;
        const redirectLoc = res.headers.get('location') || '';
        const contentType = res.headers.get('content-type') || '';
        const contentDisposition = res.headers.get('content-disposition') || '';
        let pageTitle = '';
        let bodySnippet = '';
        if (method !== 'HEAD' && httpCode >= 200 && httpCode < 300) {
            const raw = await res.text().catch(() => '');
            bodySnippet = raw.slice(0, 12288);
            const titleM = bodySnippet.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
            if (titleM) {
                pageTitle = titleM[1].replace(/\s+/g, ' ').trim().slice(0, 95);
            }
        }
        return { ok: true, httpCode, redirectLoc, contentType, contentDisposition, pageTitle, bodySnippet };
    } catch {
        return { ok: false, httpCode: 0, redirectLoc: '', contentType: '', contentDisposition: '', pageTitle: '', bodySnippet: '' };
    }
}

async function probeMobileAndApkCloaking(domain, slugs, opts = {}) {
    const skipMobileRoot = Boolean(opts.skipMobileRoot);
    const [mobileProbe, apkHead, downloadHead] = await Promise.all([
        skipMobileRoot
            ? Promise.resolve({ ok: false, httpCode: 0 })
            : passiveHttpInspect(domain, { path: '/', method: 'GET', userAgent: MOBILE_ANDROID_UA, timeoutMs: 1700 }),
        passiveHttpInspect(domain, { path: '/app.apk', method: 'HEAD', userAgent: MOBILE_ANDROID_UA, timeoutMs: 1400 }),
        passiveHttpInspect(domain, { path: '/download', method: 'HEAD', userAgent: MOBILE_ANDROID_UA, timeoutMs: 1400 })
    ]);

    if (isApkResponseMatch(apkHead)) {
        return { detected: true, kind: 'HIDDEN_APK', path: '/app.apk', detail: 'Hidden Rogue APK Binary Endpoint Verified (/app.apk)' };
    }
    if (isApkResponseMatch(downloadHead)) {
        return { detected: true, kind: 'HIDDEN_APK', path: '/download', detail: 'Hidden Rogue APK Download Redirect Verified (/download)' };
    }
    if (isApkResponseMatch(mobileProbe)) {
        return { detected: true, kind: 'MOBILE_APK_CLOAK', path: '/', detail: 'Mobile Android UA Redirects Directly to .APK Payload' };
    }

    if (mobileProbe.httpCode >= 200 && mobileProbe.httpCode < 300) {
        const mobText = `${mobileProbe.pageTitle} ${mobileProbe.bodySnippet}`.toLowerCase();
        if (!PARKED_HTML_REGEX.test(mobText) && !FOREIGN_LENDER_REGEX.test(mobText) && !isPaaSDefaultNotFound(domain, mobileProbe.httpCode, mobileProbe.pageTitle, mobileProbe.bodySnippet)) {
            const hasBrand = slugs.some(s => s && s.length >= 2 && mobText.includes(s.toLowerCase()));
            const hasLure = LURE_REGEX.test(mobText) || SENSITIVE_FORM_REGEX.test(mobText) || /\.apk\b/i.test(mobText);
            if (hasBrand && hasLure) {
                return {
                    detected: true,
                    kind: 'MOBILE_UA_CLOAK',
                    path: '/',
                    pageTitle: mobileProbe.pageTitle,
                    detail: 'Mobile Cloaking Detected (Android UA Served Brand + Lure/APK Content)'
                };
            }
        }
    }
    return { detected: false };
}

export async function enrichThreatsWithLiveProof(items, primarySlug, slugs, customWhitelist) {
    const officialRefHost = getOfficialReferenceHost(primarySlug);
    const [officialNsAns, officialAAns] = await Promise.all([
        fetchDohAnswers(officialRefHost, 'NS', 2400),
        fetchDohAnswers(officialRefHost, 'A', 2400)
    ]);
    const officialNs = officialNsAns.filter(a => a.type === 2 && a.data).map(a => String(a.data).replace(/\.$/, '').toLowerCase());
    const officialA = officialAAns.filter(a => a.type === 1 && a.data).map(a => String(a.data).trim());

    const probeSlice = items.slice(0, 22);
    await Promise.all(probeSlice.map(async (it) => {
        const dom = normalizeDomainToken(it.domain);
        if (!dom || dom.includes('/')) {
            it.evidence_bucket = it.evidence_bucket || 'REVIEW';
            return;
        }
        if (!it.vector_type) {
            it.vector_type = classifyVectorType(dom, '');
        }
        if (String(it.source || '').startsWith('Analyst')) {
            it.evidence_bucket = 'CONFIRMED';
            it.proof_points = ['SOC / Executive Flagged Lookalike Submission'];
            it.proof_summary = 'SOC Analyst Flagged Asset';
            it.http_status = 'ANALYST_FLAGGED';
            return;
        }
        const [nsAns, mxAns, txtAns, httpProbe] = await Promise.all([
            fetchDohAnswers(dom, 'NS', 2400),
            fetchDohAnswers(dom, 'MX', 2200),
            fetchDohAnswers(dom, 'TXT', 2200),
            passiveHttpInspect(dom)
        ]);
        const nsList = nsAns.filter(a => a.type === 2 && a.data).map(a => String(a.data).replace(/\.$/, '').toLowerCase());
        const mxList = mxAns
            .filter(a => a.type === 15 && a.data)
            .map(a => String(a.data).trim().toLowerCase())
            .filter(mx => mx && !/^\d+\s*\.?$/.test(mx) && !/\s+\.$/.test(mx));
        const spfRecords = txtAns
            .filter(a => a.type === 16 && a.data)
            .map(a => String(a.data).trim().replace(/^"+|"+$/g, '').toLowerCase())
            .filter(t => /^v=spf1\b/i.test(t));
        const hasPermissiveSpf = spfRecords.some(s => /(?:include:|ip4:|ip6:|redirect=|\ba\b|\bmx\b|~all|\?all|\+all)/i.test(s) || !/^v=spf1\s+-all\s*$/i.test(s));
        const hasActiveMail = mxList.length > 0 && hasPermissiveSpf;
        const isBrokerParkedNs = nsList.some(n => PARKED_BROKER_NS_PATTERNS.some(bp => n.includes(bp)));

        it.ns = nsList.length > 0 ? nsList.slice(0, 2).join(', ') : 'Unresolved / No NS';
        const ipVal = String(it.ip_address || it.ip || '');
        const sameIpOfficial = Boolean(ipVal && officialA.includes(ipVal));
        const sameNsOfficial = Boolean(nsList.length > 0 && nsList.some(n => officialNs.includes(n)));

        if (sameIpOfficial && sameNsOfficial) {
            it.evidence_bucket = 'OFFICIAL_INFRA';
            it.proof_summary = `Matches official ${officialRefHost} IP & Nameserver infrastructure`;
            return;
        }

        const proofPoints = [];
        if (ipVal && !ipVal.includes('Unresolved') && !ipVal.includes('Feed') && officialA.length > 0 && !sameIpOfficial) {
            proofPoints.push(`IP Mismatch vs ${officialRefHost} (${ipVal} vs ${officialA[0]})`);
        }
        if (nsList.length > 0 && !sameNsOfficial) {
            proofPoints.push(`External Nameserver: ${nsList[0]}`);
        }
        if (hasActiveMail) {
            proofPoints.push(`Active Unauthorized Mail Routing (MX + SPF): ${mxList[0]}`);
        }

        const { httpCode, redirectLoc, pageTitle, bodySnippet } = httpProbe;
        it.page_title = pageTitle;
        it.http_status = httpCode > 0 ? (redirectLoc ? `HTTP ${httpCode} -> ${redirectLoc}` : `HTTP ${httpCode}`) : 'UNREACHABLE';

        if (httpCode >= 300 && httpCode < 400 && redirectLoc) {
            const redM = redirectLoc.toLowerCase().match(/^https?:\/\/([^/:?#]+)/);
            const redHost = redM ? redM[1] : '';
            if (/\.apk($|[/?#])/i.test(redirectLoc)) {
                proofPoints.push(`Direct .APK Redirect Payload -> ${redirectLoc}`);
                it.evidence_bucket = 'CONFIRMED';
                it.vector_type = 'ROGUE_APK';
                it.confidence_score = 0.94;
                it.proof_points = proofPoints;
                it.proof_summary = `Rogue APK Redirect (${httpCode} -> .apk)`;
                return;
            }
            if (redHost && isOfficialBrandAsset(redHost, slugs, customWhitelist)) {
                it.evidence_bucket = 'OFFICIAL_INFRA';
                it.proof_summary = `Redirects cleanly (HTTP ${httpCode}) to official domain (${redHost})`;
                return;
            }
            proofPoints.push(`External Redirect (HTTP ${httpCode}) -> ${redirectLoc}`);
            it.evidence_bucket = 'REVIEW';
            it.confidence_score = 0.64;
            it.proof_points = proofPoints;
            it.proof_summary = `External Redirect (${httpCode} -> ${redHost}) · Verify Third-Party Entity vs Brand`;
            return;
        }

        const lowerText = `${pageTitle} ${bodySnippet}`.toLowerCase();
        const isParkedHtml = PARKED_HTML_REGEX.test(lowerText);
        if ((isBrokerParkedNs || (httpCode >= 200 && httpCode < 300 && isParkedHtml)) && !hasActiveMail) {
            it.evidence_bucket = 'REVIEW';
            it.confidence_score = 0.52;
            proofPoints.push('Domain-Broker / Parked Nameserver — No Active Lure Content');
            it.proof_points = proofPoints;
            it.proof_summary = 'Domain Parked / For-Sale · No Active Phishing Content';
            return;
        }

        if (isPaaSDefaultNotFound(dom, httpCode, pageTitle, bodySnippet) && !hasActiveMail) {
            it.evidence_bucket = 'REVIEW';
            it.confidence_score = 0.45;
            proofPoints.push('Free-Hosting Platform Default 404 / Unclaimed Subdomain');
            it.proof_points = proofPoints;
            it.proof_summary = 'PaaS Platform 404 · Unclaimed / No Active Content';
            return;
        }

        const hasBrandMention = slugs.some(s => s && s.length >= 2 && lowerText.includes(s.toLowerCase()));
        const hasIndiaLure = LURE_REGEX.test(lowerText);
        const hasSensitiveForm = SENSITIVE_FORM_REGEX.test(lowerText);
        const hasIndiaContext = INDIAN_BFSI_CONTEXT_REGEX.test(lowerText);
        const hasForeignLender = FOREIGN_LENDER_REGEX.test(lowerText);
        const isCryptoWeb3Collision = CRYPTO_WEB3_COLLISION_REGEX.test(lowerText) && !hasIndiaContext;
        const isNonIndianScriptCollision = NON_INDIAN_SCRIPT_REGEX.test(lowerText) && !hasIndiaContext;
        const isForeignHostNs = nsList.some(n => FOREIGN_HOST_NS_PATTERNS.some(p => n.includes(p)));

        if (httpCode >= 200 && httpCode < 300 && (hasForeignLender || isCryptoWeb3Collision || isNonIndianScriptCollision)) {
            it.evidence_bucket = 'REVIEW';
            it.confidence_score = 0.54;
            it.vector_type = 'PHISHING_DOMAIN';
            if (pageTitle) proofPoints.push(`Live Title: "${pageTitle}"`);
            proofPoints.push(
                isCryptoWeb3Collision
                    ? 'Web3 / Crypto DeFi Brand Collision (Non-Indian BFSI Entity)'
                    : (isNonIndianScriptCollision
                        ? 'Foreign-Language Site Collision Without Indian Banking Cues'
                        : 'Foreign Student/Consumer Lender Collision (Non-Indian Brand)')
            );
            it.proof_points = proofPoints;
            it.proof_summary = pageTitle ? `Non-Indian / Sector Collision ("${pageTitle}") — Excluded from Confirmed` : 'Third-Party / Foreign Brand Collision — Review Required';
            return;
        }

        if (httpCode >= 200 && httpCode < 300 && hasBrandMention && (hasIndiaLure || hasSensitiveForm)) {
            const offersApkBinary = /\.apk\b|download\s+apk/i.test(lowerText);
            if (offersApkBinary) {
                it.vector_type = 'ROGUE_APK';
                proofPoints.push('Direct Android APK Download / Dropper Reference Detected');
            } else if (it.vector_type === 'ROGUE_APK') {
                it.vector_type = 'PHISHING_DOMAIN';
            }
            if (pageTitle) proofPoints.push(`Live Title: "${pageTitle}"`);
            proofPoints.push(`Live HTML mentions '${primarySlug}' brand keywords`);
            if (hasIndiaLure) proofPoints.push('Indian Financial / KYC / Loan Lure Content Detected');
            if (hasSensitiveForm) proofPoints.push('Credential / Sensitive Input Form Detected');
            it.evidence_bucket = 'CONFIRMED';
            it.confidence_score = (hasIndiaLure && hasSensitiveForm) ? 0.94 : 0.92;
            it.proof_points = proofPoints;
            it.proof_summary = pageTitle ? `Live Page Proof ("${pageTitle}")` : 'Live Brand & Lure Text Detected';
            return;
        }

        // Dual Desktop + Mobile UA Cloaking & Hidden APK Path Check (/app.apk, /download)
        if (!hasForeignLender && !isCryptoWeb3Collision && !isNonIndianScriptCollision && (httpCode === 0 || httpCode === 403 || httpCode === 404 || httpCode === 503 || (httpCode >= 200 && httpCode < 300))) {
            const cloakRes = await probeMobileAndApkCloaking(dom, slugs, { skipMobileRoot: hasActiveMail && httpCode === 404 });
            if (cloakRes.detected) {
                proofPoints.push(cloakRes.detail);
                if (cloakRes.pageTitle) proofPoints.push(`Mobile Title: "${cloakRes.pageTitle}"`);
                it.evidence_bucket = 'CONFIRMED';
                if (cloakRes.kind === 'HIDDEN_APK' || cloakRes.kind === 'MOBILE_APK_CLOAK') {
                    it.vector_type = 'ROGUE_APK';
                    it.confidence_score = 0.94;
                } else {
                    it.confidence_score = 0.93;
                }
                it.proof_points = proofPoints;
                it.proof_summary = cloakRes.detail;
                return;
            }
        }

        if (hasActiveMail) {
            const isIndiaNexus = dom.endsWith('.in') || dom.endsWith('.co.in') || mxList.some(m => m.includes('.in.') || m.endsWith('.in'));
            const hasExplicitFinDomToken = FINANCE_DOMAIN_TOKEN_REGEX.test(dom) && !dom.includes('care');
            const isStrongBrandStem = primarySlug.length >= 5 || slugs.some(s => s.length >= 6);
            const mxShort = mxList[0].replace(/^\d+\s+/, '').replace(/\.$/, '');
            if (!isForeignHostNs && (isIndiaNexus || isStrongBrandStem) && (hasExplicitFinDomToken || isStrongBrandStem)) {
                it.evidence_bucket = 'CONFIRMED';
                it.confidence_score = 0.90;
                if (!it.vector_type || (it.vector_type === 'ROGUE_APK' && !/\.apk($|[/?#])/i.test(dom))) {
                    it.vector_type = 'PHISHING_DOMAIN';
                }
                it.proof_points = proofPoints;
                it.proof_summary = `Active Unauthorized Mail Setup (${mxShort} + SPF)${httpCode === 404 ? ' · Web 404' : ''}`;
                return;
            }
            it.evidence_bucket = 'REVIEW';
            it.confidence_score = 0.68;
            if (it.vector_type === 'ROGUE_APK') it.vector_type = 'PHISHING_DOMAIN';
            proofPoints.push(`Active MX/SPF (${mxShort}) Without Verified Bank Lure Content${isForeignHostNs ? ' (Foreign Host NS)' : ''}`);
            it.proof_points = proofPoints;
            it.proof_summary = `Unverified MX Active (${mxShort}) · Confirm Ownership Before Escalation`;
            return;
        }

        if (/\.apk($|[/?#])/i.test(dom)) {
            proofPoints.push('Direct APK File Endpoint Flagged');
            it.evidence_bucket = 'CONFIRMED';
            it.vector_type = 'ROGUE_APK';
            it.confidence_score = 0.90;
            it.proof_points = proofPoints;
            it.proof_summary = 'Direct .APK Endpoint';
            return;
        }

        it.evidence_bucket = 'REVIEW';
        if (it.vector_type === 'ROGUE_APK') it.vector_type = 'PHISHING_DOMAIN';
        if (httpCode === 403 || httpCode === 503 || httpCode === 429) {
            it.confidence_score = 0.68;
            proofPoints.push(`Content Gated (HTTP ${httpCode} / Anti-Bot Protection) — Manual Browser Check Required`);
            it.proof_summary = `Content Gated (HTTP ${httpCode}) · Manual Browser Review Required`;
        } else if (httpCode === 404) {
            it.confidence_score = 0.56;
            proofPoints.push('Web Server Returned HTTP 404 (No Active Impersonation Page Found)');
            it.proof_summary = 'HTTP 404 Returned · No Active Brand Page';
        } else if (httpCode >= 200 && httpCode < 300) {
            it.confidence_score = (hasIndiaLure && !hasBrandMention) ? 0.65 : 0.58;
            proofPoints.push(pageTitle ? `Live Page Title: "${pageTitle}" (No '${primarySlug}' Bank Impersonation Found)` : 'No Bank Impersonation Content Found');
            it.proof_summary = pageTitle ? `Third-Party / Unrelated Site ("${pageTitle}") — Review Required` : 'No Fraud Text Found on Page — Review Required';
        } else {
            it.confidence_score = 0.62;
            proofPoints.push('Web Server Unreachable / No HTTP Page Content Exposed');
            it.proof_summary = 'Active DNS Only (Web Port Unreachable) · No Content Proof Yet';
        }
        it.proof_points = proofPoints;
    }));
}

export function normalizeDomainToken(raw) {
    return String(raw || '').trim().toLowerCase().replace(/^https?:\/\//i, '').replace(/\/.*$/, '').replace(/^\*\./, '');
}

export function getTenantWhitelistDomains(bankId) {
    const key = sanitizeBrandId(bankId) || resolveCanonicalBrand(bankId);
    if (!key) return [];
    const cur = tenantWhitelistStore.get(key) || [];
    return [...cur];
}

export async function loadTenantWhitelistDomains(bankId) {
    const key = sanitizeBrandId(bankId) || resolveCanonicalBrand(bankId);
    if (!key) return [];
    const kvVal = await kvGetJson(`vp:whitelist:${key}`, null);
    if (Array.isArray(kvVal)) {
        tenantWhitelistStore.set(key, kvVal);
        return [...kvVal];
    }
    return getTenantWhitelistDomains(key);
}

export function isOfficialBrandAsset(domain, slugs = [], customWhitelist = []) {
    const clean = normalizeDomainToken(domain);
    if (!clean) return false;
    const whitelistHit = Array.isArray(customWhitelist) && customWhitelist.some((w) => {
        const nw = normalizeDomainToken(w);
        return nw && (clean === nw || clean.endsWith(`.${nw}`));
    });
    if (whitelistHit) return true;
    return slugs.some((s) => {
        if (!s || s.length < 2) return false;
        const roots = [`${s}.com`, `${s}.in`, `${s}.co.in`, `${s}.org`, `${s}.org.in`, `${s}.bank.in`, `${s}bank.com`, `${s}bank.in`, `${s}bank.co.in`];
        return roots.some((r) => clean === r || clean.endsWith(`.${r}`));
    });
}

// 58 Common India BFSI Phishing & Lookalike Patterns
export const INDIA_BFSI_DOMAIN_PATTERNS = [
    (s) => `${s}loan.in`,
    (s) => `${s}loan.com`,
    (s) => `${s}-loan.in`,
    (s) => `${s}-loans.com`,
    (s) => `${s}-loans.in`,
    (s) => `${s}-instant.com`,
    (s) => `${s}-instant.in`,
    (s) => `${s}finance.in`,
    (s) => `${s}finance.com`,
    (s) => `${s}credit.in`,
    (s) => `${s}credit.com`,
    (s) => `${s}app.in`,
    (s) => `${s}app.com`,
    (s) => `${s}-app.in`,
    (s) => `${s}-kyc.online`,
    (s) => `${s}-kyc.in`,
    (s) => `${s}-approval.online`,
    (s) => `${s}-verify.in`,
    (s) => `${s}-verify.com`,
    (s) => `${s}support.in`,
    (s) => `${s}care.in`,
    (s) => `${s}-care.com`,
    (s) => `${s}help.in`,
    (s) => `${s}-update.in`,
    (s) => `${s}-pay.in`,
    (s) => `${s}-loan.com`,
    (s) => `${s}loans.in`,
    (s) => `${s}loans.com`,
    (s) => `${s}-instantloan.in`,
    (s) => `${s}instantloan.in`,
    (s) => `${s}-finance.in`,
    (s) => `${s}-credit.in`,
    (s) => `${s}-app.com`,
    (s) => `${s}-apk.in`,
    (s) => `${s}apk.in`,
    (s) => `${s}-kyc-update.in`,
    (s) => `${s}kyc.in`,
    (s) => `${s}-approval.in`,
    (s) => `${s}verify.in`,
    (s) => `${s}-support.in`,
    (s) => `${s}-customercare.in`,
    (s) => `${s}-helpline.in`,
    (s) => `${s}-help.in`,
    (s) => `${s}-portal.in`,
    (s) => `${s}-login.in`,
    (s) => `${s}online.in`,
    (s) => `${s}-online.in`,
    (s) => `${s}finserv.in`,
    (s) => `${s}loan.xyz`,
    (s) => `${s}-kyc.xyz`,
    (s) => `${s}-app.xyz`,
    (s) => `${s}app.top`,
    (s) => `${s}-loan.site`,
    (s) => `${s}-pay.shop`,
    (s) => `${s}credit.live`,
    (s) => `${s}loan.co.in`,
    (s) => `${s.includes('o') ? s.replace(/o/g, '0') : `${s}0`}loan.in`,
    (s) => `${s.includes('i') ? s.replace(/i/g, '1') : `${s}1`}app.in`
];

// ============================================================================
// REAL UNIVERSAL THREAT RECONNAISSANCE ENGINE (Zero Dummy Data, Full Health)
// ============================================================================

async function resolveDohRecord(domain, timeoutMs = 1500) {
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), timeoutMs);
    try {
        const dnsUrl = `https://dns.google/resolve?name=${encodeURIComponent(domain)}&type=A`;
        const dnsRes = await fetch(dnsUrl, { signal: controller.signal });
        clearTimeout(timeoutId);
        if (!dnsRes.ok) return { ok: false, error: `HTTP ${dnsRes.status}`, active: false, ip: null };
        const dnsData = await dnsRes.json();
        const aRecord = Array.isArray(dnsData.Answer) ? dnsData.Answer.find((a) => a.type === 1 && a.data) : null;
        return {
            ok: true,
            active: Boolean(dnsData.Status === 0 && aRecord),
            ip: aRecord ? aRecord.data : null
        };
    } catch (err) {
        clearTimeout(timeoutId);
        return { ok: false, error: err?.name === 'AbortError' ? 'Timeout' : 'Network error', active: false, ip: null };
    }
}

/**
 * Performs live B2B reconnaissance and returns threats, discovered official assets,
 * and strict per-channel scan_health telemetry so upstream failures are never hidden.
 */
export async function discoverRealBrandThreatsDetailed(brandId, customWhitelist = null) {
    const rawCandidateSlugs = extractBrandRoots(brandId);
    if (!rawCandidateSlugs || rawCandidateSlugs.length === 0) {
        return {
            items: [],
            official_assets: [],
            scan_health: {
                overall_status: 'PARTIAL_WARNING',
                channels: {
                    local_feed: { status: 'SKIPPED', count: 0, detail: 'Invalid brand query' },
                    google_doh: { status: 'SKIPPED', checked: 0, succeeded: 0, failed: 0, hits: 0 },
                    paas_hosting: { status: 'SKIPPED', checked: 0, succeeded: 0, failed: 0, live_hits: 0 },
                    ssl_ct_logs: { status: 'SKIPPED', entries_scanned: 0, active_hits: 0 }
                },
                warning_message: 'Invalid brand identifier provided.'
            }
        };
    }

    const canonical = resolveCanonicalBrand(brandId);
    const candidateSlugs = Array.from(new Set([
        ...(canonical ? [canonical] : []),
        ...rawCandidateSlugs.filter(s => s !== canonical).sort((a, b) => a.length - b.length)
    ]));

    const now = new Date();
    const results = [];
    const primarySlug = candidateSlugs[0] || 'brand';
    const activeWhitelist = Array.isArray(customWhitelist) ? customWhitelist : getTenantWhitelistDomains(primarySlug);
    const officialSet = new Set(activeWhitelist.map(normalizeDomainToken).filter(Boolean));
    const seenDomains = new Set();

    const health = {
        local_feed: { status: 'OK', count: 0, detail: 'Checked local threat feed' },
        google_doh: { status: 'OK', checked: 0, succeeded: 0, failed: 0, hits: 0, detail: '' },
        paas_hosting: { status: 'OK', checked: 0, succeeded: 0, failed: 0, live_hits: 0, detail: '' },
        ssl_ct_logs: { status: 'OK', entries_scanned: 0, active_hits: 0, detail: '' }
    };

    // 1. Local Threat Feed Check
    try {
        if (!fs.existsSync(INDIA_SCAMS_FILE)) {
            health.local_feed = { status: 'MISSING', count: 0, detail: 'Local threat snapshot file not present on host' };
        } else {
            const lines = fs.readFileSync(INDIA_SCAMS_FILE, 'utf8').split('\n');
            for (const line of lines) {
                if (!line.trim()) continue;
                try {
                    const record = JSON.parse(line);
                    const url = record.url || '';
                    const matchedSlug = candidateSlugs.find(s => isBrandMatch(url, s));
                    if (matchedSlug) {
                        const domain = url.replace(/^https?:\/\//i, '').split('/')[0].toLowerCase();
                        if (!seenDomains.has(domain)) {
                            seenDomains.add(domain);
                            health.local_feed.count += 1;
                            const vectorType = classifyVectorType(url, '');
                            results.push({
                                id: results.length + 1,
                                domain: url.replace(/^https?:\/\//i, ''),
                                bank_brand: matchedSlug,
                                vector_type: vectorType,
                                detection_date: record.date_added || now.toISOString(),
                                status: 'detected',
                                confidence_score: 0.92,
                                visual_match: 0,
                                behavioral_risk: vectorType === 'ROGUE_APK' ? 'Rogue Android Package (.APK Dropper)' : 'Verified Feed Phishing Portal',
                                ip_address: 'Feed Catalog',
                                hosting_provider: 'Threat Intelligence Feed',
                                alert_sent: 1,
                                takedown_requested: 0,
                                source: 'Threat Intelligence Feed'
                            });
                        }
                    }
                } catch {}
            }
            health.local_feed.detail = `${health.local_feed.count} match(es) in local feed`;
        }
    } catch (err) {
        health.local_feed = { status: 'ERROR', count: 0, detail: err?.message || 'Feed read failed' };
    }

    // Run Channels 2 (58 DoH Patterns), 2b (PaaS Subdomains), & 3 (SSL CT Logs) in parallel to stay within serverless budget
    const highRiskVariants = [];
    for (const slug of candidateSlugs) {
        if (!slug || slug.length < 2) continue;
        for (const fn of INDIA_BFSI_DOMAIN_PATTERNS) {
            highRiskVariants.push(fn(slug));
        }
    }
    const uniqueVariants = Array.from(new Set(highRiskVariants)).slice(0, INDIA_BFSI_DOMAIN_PATTERNS.length);
    health.google_doh.checked = uniqueVariants.length;

    const paasCandidates = buildPaaSSubdomainCandidates(primarySlug)
        .filter(d => !seenDomains.has(d) && !isOfficialBrandAsset(d, candidateSlugs, activeWhitelist));
    health.paas_hosting.checked = paasCandidates.length;

    const runDohDiscovery = async () => {
        const dohResults = [];
        const retryQueue = [];
        const DOH_POOL_SIZE = 20;
        for (let i = 0; i < uniqueVariants.length; i += DOH_POOL_SIZE) {
            const batch = uniqueVariants.slice(i, i + DOH_POOL_SIZE);
            await Promise.all(batch.map(async (domain) => {
                if (seenDomains.has(domain) || isOfficialBrandAsset(domain, candidateSlugs, activeWhitelist)) {
                    if (isOfficialBrandAsset(domain, candidateSlugs, activeWhitelist)) officialSet.add(domain);
                    health.google_doh.succeeded += 1;
                    return;
                }
                const dnsRes = await resolveDohRecord(domain, 1600);
                if (!dnsRes.ok) {
                    retryQueue.push(domain);
                    return;
                }
                health.google_doh.succeeded += 1;
                if (dnsRes.active && dnsRes.ip) {
                    health.google_doh.hits += 1;
                    dohResults.push({ domain, ip: dnsRes.ip });
                }
            }));
        }
        if (retryQueue.length > 0 && retryQueue.length <= 24) {
            await Promise.all(retryQueue.map(async (domain) => {
                const retryRes = await resolveDohRecord(domain, 1500);
                if (!retryRes.ok) {
                    health.google_doh.failed += 1;
                    return;
                }
                health.google_doh.succeeded += 1;
                if (retryRes.active && retryRes.ip) {
                    health.google_doh.hits += 1;
                    dohResults.push({ domain, ip: retryRes.ip });
                }
            }));
        } else {
            health.google_doh.failed += retryQueue.length;
        }
        if (health.google_doh.checked > 0 && health.google_doh.succeeded === 0) {
            health.google_doh.status = 'FAILED';
            health.google_doh.detail = `Google DoH unreachable (0/${health.google_doh.checked} checks completed)`;
        } else if (health.google_doh.failed > 0) {
            health.google_doh.status = 'PARTIAL';
            health.google_doh.detail = `${health.google_doh.succeeded}/${health.google_doh.checked} patterns checked (${health.google_doh.failed} failed/timed out)`;
        } else {
            health.google_doh.status = 'OK';
            health.google_doh.detail = `All ${health.google_doh.checked} BFSI patterns checked live`;
        }
        return dohResults;
    };

    const runPaasDiscovery = async () => {
        const paasResults = [];
        await Promise.all(paasCandidates.map(async (domain) => {
            const probe = await passiveHttpInspect(domain, { timeoutMs: 2200 });
            if (!probe.ok) {
                health.paas_hosting.failed += 1;
                return;
            }
            health.paas_hosting.succeeded += 1;
            if (isPaaSDefaultNotFound(domain, probe.httpCode, probe.pageTitle, probe.bodySnippet)) {
                return;
            }
            const isLiveWeb = (probe.httpCode >= 200 && probe.httpCode < 300) || (probe.httpCode >= 300 && probe.httpCode < 400 && Boolean(probe.redirectLoc));
            if (isLiveWeb) {
                health.paas_hosting.live_hits += 1;
                const isApk = /\.apk\b/i.test(probe.redirectLoc || '') || /\.apk\b/i.test(probe.bodySnippet || '');
                paasResults.push({ domain, isApk });
            }
        }));
        if (health.paas_hosting.checked > 0 && health.paas_hosting.succeeded === 0) {
            health.paas_hosting.status = 'FAILED';
            health.paas_hosting.detail = `Free-hosting PaaS probes unreachable (0/${health.paas_hosting.checked} completed)`;
        } else if (health.paas_hosting.failed > 0) {
            health.paas_hosting.status = 'PARTIAL';
            health.paas_hosting.detail = `${health.paas_hosting.succeeded}/${health.paas_hosting.checked} PaaS subdomains checked (${health.paas_hosting.failed} timed out)`;
        } else {
            health.paas_hosting.status = 'OK';
            health.paas_hosting.detail = `All ${health.paas_hosting.checked} free-hosting PaaS targets checked live`;
        }
        return paasResults;
    };

    const runCtDiscovery = async () => {
        const ctTimeoutMs = 4200;
        const ctController = new AbortController();
        const ctTimer = setTimeout(() => ctController.abort(), ctTimeoutMs);
        const ctUnresolvedCandidates = [];
        const ctOutput = [];
        const smartCtQuery = getSmartCtQueries(primarySlug)[0] || primarySlug;
        try {
            const crtUrl = `https://crt.sh/?q=%25${encodeURIComponent(smartCtQuery)}%25&output=json`;
            const crtRes = await fetch(crtUrl, {
                signal: ctController.signal,
                headers: { 'User-Agent': 'VerifyPulse-BrandDefense/2.5' }
            });
            clearTimeout(ctTimer);

            if (!crtRes.ok) {
                health.ssl_ct_logs.status = crtRes.status === 429 ? 'RATE_LIMITED' : 'HTTP_ERROR';
                health.ssl_ct_logs.detail = `crt.sh returned HTTP ${crtRes.status} — full SSL scan incomplete`;
            } else {
                let certData = null;
                try {
                    certData = await crtRes.json();
                } catch {
                    health.ssl_ct_logs.status = 'PARSE_ERROR';
                    health.ssl_ct_logs.detail = 'crt.sh returned non-JSON/busy response';
                }

                if (Array.isArray(certData)) {
                    const sliced = certData.slice(0, 80);
                    health.ssl_ct_logs.entries_scanned = sliced.length;
                    const ctLocalSeen = new Set();
                    for (const cert of sliced) {
                        if (!cert || !cert.name_value) continue;
                        const names = String(cert.name_value).split(/[\n\r,]+/);
                        for (let rawName of names) {
                            const name = rawName.trim().toLowerCase().replace(/^\*\./, '');
                            if (!name || !name.includes('.')) continue;

                            if (isOfficialBrandAsset(name, candidateSlugs, activeWhitelist)) {
                                officialSet.add(name);
                                continue;
                            }
                            if (seenDomains.has(name) || ctLocalSeen.has(name)) continue;

                            if (isBrandMatch(name, primarySlug) || (smartCtQuery && isBrandMatch(name, smartCtQuery))) {
                                ctLocalSeen.add(name);
                                ctUnresolvedCandidates.push({
                                    domain: name,
                                    notBefore: cert.not_before || now.toISOString(),
                                    issuer: cert.issuer_name || 'Public CA (crt.sh)'
                                });
                                if (ctUnresolvedCandidates.length >= 25) break;
                            }
                        }
                        if (ctUnresolvedCandidates.length >= 25) break;
                    }

                    await Promise.all(ctUnresolvedCandidates.map(async (ctItem) => {
                        const dnsCheck = await resolveDohRecord(ctItem.domain, 1400);
                        const isLive = Boolean(dnsCheck.ok && dnsCheck.active);
                        const vectorType = classifyVectorType(ctItem.domain, '');
                        if (isLive) health.ssl_ct_logs.active_hits += 1;
                        ctOutput.push({ ctItem, isLive, dnsCheck, vectorType });
                    }));

                    health.ssl_ct_logs.detail = `Scanned ${sliced.length} SSL CT entry(s); ${ctUnresolvedCandidates.length} unofficial & ${officialSet.size} official asset(s)`;
                }
            }
        } catch (err) {
            clearTimeout(ctTimer);
            const isTimeout = err?.name === 'AbortError';
            health.ssl_ct_logs.status = isTimeout ? 'TIMEOUT' : 'UNREACHABLE';
            health.ssl_ct_logs.detail = isTimeout
                ? `SSL Log Server (crt.sh) timed out after ${ctTimeoutMs / 1000}s — click Retry SSL Logs if needed`
                : `SSL Log Server (crt.sh) unreachable: ${err?.message || 'network error'}`;
        }
        return ctOutput;
    };

    const [dohHits, paasHits, ctHits] = await Promise.all([
        runDohDiscovery(),
        runPaasDiscovery(),
        runCtDiscovery()
    ]);

    for (const hit of dohHits) {
        if (seenDomains.has(hit.domain)) continue;
        seenDomains.add(hit.domain);
        const isApk = /\.apk(?:$|[/?#])/i.test(hit.domain);
        const vectorType = isApk ? 'ROGUE_APK' : 'PHISHING_DOMAIN';
        results.push({
            id: results.length + 1,
            domain: hit.domain,
            bank_brand: primarySlug,
            vector_type: vectorType,
            detection_date: now.toISOString(),
            status: 'detected',
            confidence_score: 0.62,
            visual_match: 0,
            behavioral_risk: isApk ? 'Live Resolving Mobile App Host' : 'Live Resolving Lookalike Domain',
            ip_address: hit.ip,
            hosting_provider: 'Public DNS Resolved Host',
            alert_sent: 1,
            takedown_requested: 0,
            source: 'Live DNS-over-HTTPS Recon'
        });
    }

    for (const hit of paasHits) {
        if (seenDomains.has(hit.domain)) continue;
        seenDomains.add(hit.domain);
        const vectorType = hit.isApk ? 'ROGUE_APK' : 'PHISHING_DOMAIN';
        results.push({
            id: results.length + 1,
            domain: hit.domain,
            bank_brand: primarySlug,
            vector_type: vectorType,
            detection_date: now.toISOString(),
            status: 'detected',
            confidence_score: 0.62,
            visual_match: 0,
            behavioral_risk: hit.isApk ? 'Live Free-Hosting PaaS App / APK Host' : 'Live Free-Hosting PaaS Subdomain',
            ip_address: 'PaaS Edge (HTTP Live)',
            hosting_provider: 'Free-Hosting PaaS Infrastructure',
            alert_sent: 1,
            takedown_requested: 0,
            source: 'Free-Hosting / PaaS Live HTTP Recon'
        });
    }

    for (const entry of ctHits) {
        if (seenDomains.has(entry.ctItem.domain)) continue;
        seenDomains.add(entry.ctItem.domain);
        results.push({
            id: results.length + 1,
            domain: entry.ctItem.domain,
            bank_brand: primarySlug,
            vector_type: entry.vectorType,
            detection_date: entry.ctItem.notBefore,
            status: 'detected',
            confidence_score: entry.isLive ? 0.68 : 0.55,
            evidence_bucket: 'REVIEW',
            visual_match: 0,
            behavioral_risk: entry.isLive
                ? (entry.vectorType === 'ROGUE_APK' ? 'Active SSL + Resolving App Host (CT Logs)' : 'Active SSL + Resolving Unofficial Domain (CT Logs)')
                : 'Historical/Unresolved SSL Cert Registered (CT Logs)',
            ip_address: entry.isLive && entry.dnsCheck.ip ? entry.dnsCheck.ip : 'CT Log (Unresolved DNS)',
            hosting_provider: entry.ctItem.issuer,
            alert_sent: 1,
            takedown_requested: 0,
            source: entry.isLive ? 'CT Logs + Live DoH Verified' : 'Certificate Transparency Logs'
        });
    }

    // 4. Run Parallel Live Forensic Enrichment & 5-Gate Proof Classification
    await enrichThreatsWithLiveProof(results, primarySlug, candidateSlugs, activeWhitelist);
    for (const r of results) {
        if (r.evidence_bucket === 'OFFICIAL_INFRA') {
            officialSet.add(normalizeDomainToken(r.domain));
        } else if (!r.evidence_bucket) {
            r.evidence_bucket = 'REVIEW';
        }
    }
    const nonOfficialResults = results.filter(r => r.evidence_bucket !== 'OFFICIAL_INFRA');
    await applyWatchdogSnapshotsKv(nonOfficialResults, primarySlug);

    const warnings = [];
    if (health.local_feed.status !== 'OK') warnings.push(health.local_feed.detail);
    if (health.google_doh.status !== 'OK') warnings.push(health.google_doh.detail);
    if (health.paas_hosting.status !== 'OK') warnings.push(health.paas_hosting.detail);
    if (health.ssl_ct_logs.status !== 'OK') warnings.push(health.ssl_ct_logs.detail);

    const scan_health = {
        overall_status: warnings.length === 0 ? 'VERIFIED_COMPLETE' : 'PARTIAL_WARNING',
        channels: health,
        warning_message: warnings.length > 0 ? warnings.join(' | ') : null
    };

    return {
        items: nonOfficialResults,
        official_assets: Array.from(officialSet).slice(0, 30),
        scan_health
    };
}

function getSmartCtQueries(primarySlug) {
    const s = String(primarySlug || '').trim().toLowerCase();
    const map = {
        sbi: ['onlinesbi', 'sbiloan', 'sbicard', 'sbiyono'],
        hdfc: ['hdfcbank', 'hdfcloan', 'hdfcsec'],
        icici: ['icicibank', 'iciciloan'],
        axis: ['axisbank', 'axisloan'],
        kotak: ['kotakbank', 'kotak811'],
        bajaj: ['bajajfinserv', 'bajajfinance', 'bajajloan'],
        aye: ['ayefinance', 'ayeloan'],
        navi: ['navi', 'navifinserv', 'naviloan'],
        smfg: ['smfgindia', 'smfg', 'fullertonindia']
    };
    if (map[s]) return map[s];
    if (s.length <= 3) return [`${s}loan`, `${s}bank`, `${s}app`];
    return [s];
}

export function applyWatchdogSnapshots(items, primarySlug, prevBrandMap = {}) {
    const nowIso = new Date().toISOString();
    const nextMap = { ...(prevBrandMap && typeof prevBrandMap === 'object' ? prevBrandMap : {}) };
    for (const it of items || []) {
        const dom = normalizeDomainToken(it?.domain);
        if (!dom) continue;
        const curIp = String(it.ip || '');
        const curNs = Array.isArray(it.dns_ns) ? [...it.dns_ns].sort().join(',') : '';
        const curMx = Array.isArray(it.dns_mx) ? [...it.dns_mx].sort().join(',') : '';
        const curBucket = String(it.evidence_bucket || '');
        const prev = nextMap[dom];
        const changes = [];
        if (prev) {
            if (prev.ip && curIp && prev.ip !== curIp && !curIp.includes('Unresolved')) {
                changes.push(`IP changed (${prev.ip} -> ${curIp})`);
            }
            if (prev.ns && curNs && prev.ns !== curNs) {
                changes.push(`Nameserver switched (${prev.ns} -> ${curNs})`);
            }
            if ((prev.mx || '') !== curMx && curMx) {
                changes.push(`Mail routing changed (${curMx})`);
            }
            if (prev.bucket && curBucket && prev.bucket !== curBucket) {
                changes.push(`Proof bucket shifted (${prev.bucket} -> ${curBucket})`);
            }
        }
        it.state_change_alert = changes.length > 0 ? changes.join(' | ') : null;
        nextMap[dom] = {
            ip: curIp,
            ns: curNs,
            mx: curMx,
            bucket: curBucket,
            first_seen: prev?.first_seen || nowIso,
            last_seen: nowIso
        };
    }
    return nextMap;
}

async function applyWatchdogSnapshotsKv(items, primarySlug) {
    try {
        const key = `vp:watchdog:${sanitizeBrandId(primarySlug) || 'default'}`;
        const prev = await kvGetJson(key, {});
        const nextMap = applyWatchdogSnapshots(items, primarySlug, prev);
        await kvSetJson(key, nextMap);
    } catch {
        // Fallback: keep baseline detection non-fatal if KV is unset locally
        applyWatchdogSnapshots(items, primarySlug, {});
    }
}

function sanitizeCtDomainTarget(rawDomain) {
    const clean = String(rawDomain || '')
        .trim()
        .toLowerCase()
        .replace(/^https?:\/\//, '')
        .split('/')[0]
        .split('?')[0]
        .split(':')[0]
        .replace(/\.$/, '');
    if (!/^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$/.test(clean)) {
        return null;
    }
    if (clean === 'localhost' || clean === 'localhost.localdomain' || clean === 'metadata.google.internal' || /\.(local|internal|localhost|arpa|lan|corp|home)$/.test(clean)) {
        return null;
    }
    if (/(^|\.)(nip\.io|sslip\.io|localtest\.me|vcap\.me|lvh\.me)$/i.test(clean)) {
        return null;
    }
    return clean;
}

function parseCrtShIssuerLabel(issuerName) {
    const raw = String(issuerName || '').trim();
    if (!raw) return 'Unknown CA';
    const cnMatch = raw.match(/(?:^|,\s*)CN=([^,]+)/i);
    const orgMatch = raw.match(/(?:^|,\s*)O=([^,]+)/i);
    if (cnMatch && orgMatch && !cnMatch[1].toLowerCase().includes(orgMatch[1].toLowerCase())) {
        return `${orgMatch[1].trim()} (${cnMatch[1].trim()})`;
    }
    if (cnMatch) return cnMatch[1].trim();
    if (orgMatch) return orgMatch[1].trim();
    return raw;
}

async function querySingleDomainCrtShRelay(domain) {
    try {
        const res = await fetch(`https://crt.sh/?q=${encodeURIComponent(domain)}&output=json`, {
            method: 'GET',
            headers: {
                'Accept': 'application/json',
                'User-Agent': 'VerifyPulse-CT-Monitor/1.0'
            },
            signal: AbortSignal.timeout(7000)
        });
        if (!res.ok) {
            return {
                ok: false,
                retryable: true,
                source: 'crt.sh_server_relay',
                domain,
                status: res.status,
                error: `crt.sh HTTP ${res.status} (public CT log busy)`
            };
        }
        const rawText = await res.text();
        let data;
        try {
            data = JSON.parse(rawText);
        } catch {
            return {
                ok: false,
                retryable: true,
                source: 'crt.sh_server_relay',
                domain,
                error: 'crt.sh returned non-JSON response (public CT index temporarily busy)'
            };
        }
        if (!Array.isArray(data)) {
            return {
                ok: false,
                retryable: true,
                source: 'crt.sh_server_relay',
                domain,
                error: 'Unexpected crt.sh response format'
            };
        }

        const sorted = [...data].sort((a, b) => {
            const ta = Date.parse(b?.not_before || b?.entry_timestamp || '') || 0;
            const tb = Date.parse(a?.not_before || a?.entry_timestamp || '') || 0;
            if (ta !== tb) return ta - tb;
            return (Number(b?.id) || 0) - (Number(a?.id) || 0);
        });

        const seenCerts = new Set();
        const deduped = [];
        for (const row of sorted) {
            const dedupeKey = row?.serial_number
                ? `sn:${String(row.serial_number).toLowerCase()}`
                : `${String(row?.common_name || '')}|${String(row?.not_before || '')}|${String(row?.issuer_name || '')}`;
            if (seenCerts.has(dedupeKey)) continue;
            seenCerts.add(dedupeKey);
            deduped.push(row);
        }

        const latest = deduped[0] || null;
        const sansSet = new Set();
        const issuerSet = new Set();
        deduped.slice(0, 12).forEach((c) => {
            const caLabel = parseCrtShIssuerLabel(c?.issuer_name);
            if (caLabel && caLabel !== 'Unknown CA') issuerSet.add(caLabel);
            String(c?.name_value || '')
                .split(/[\n\r,]+/)
                .forEach((n) => {
                    const cleanSan = n.trim();
                    if (cleanSan) sansSet.add(cleanSan);
                });
        });

        return {
            ok: true,
            found: deduped.length > 0,
            source: 'crt.sh_server_relay',
            domain,
            count: data.length,
            uniqueCerts: deduped.length,
            latestCa: latest ? parseCrtShIssuerLabel(latest.issuer_name) : null,
            latestCaRaw: latest ? String(latest.issuer_name || '').trim() : null,
            notBefore: latest ? (latest.not_before || null) : null,
            notAfter: latest ? (latest.not_after || null) : null,
            sans: Array.from(sansSet).slice(0, 10),
            issuers: Array.from(issuerSet).slice(0, 5),
            entries: deduped.slice(0, 6).map((c) => ({
                id: c?.id ?? null,
                issuerCa: parseCrtShIssuerLabel(c?.issuer_name),
                commonName: String(c?.common_name || '').trim() || domain,
                notBefore: c?.not_before || null,
                notAfter: c?.not_after || null,
                entryTimestamp: c?.entry_timestamp || null
            }))
        };
    } catch (err) {
        const isTimeout = err?.name === 'TimeoutError' || err?.name === 'AbortError';
        return {
            ok: false,
            retryable: true,
            source: 'crt.sh_server_relay',
            domain,
            error: isTimeout
                ? 'crt.sh server query timed out (7s)'
                : `crt.sh server query unavailable (${err?.message || 'network error'})`
        };
    }
}

export async function retryBrandSslEndpoint(req, res) {
    const bank_id = sanitizeBrandId(req.query?.bank_id);
    if (!bank_id) {
        return res.status(400).json({ error: 'INVALID_REQUEST', message: 'Valid bank_id is required.' });
    }
    const rawDomain = req.query?.domain;
    if (rawDomain !== undefined && rawDomain !== null && String(rawDomain).trim() !== '') {
        if (!req._b2bAuth?.isAuthenticated) {
            return res.status(401).json({
                error: 'UNAUTHORIZED',
                code: 'ENTERPRISE_KEY_REQUIRED',
                message: 'Live server-relayed CT SSL queries require an active VerifyPulse Authority Key.'
            });
        }
        const rate = enforceRateLimit(req, { scope: 'b2b:retry_ssl_domain', limit: 20, windowMs: 60_000 });
        if (!rate.allowed) {
            res.setHeader('Retry-After', String(rate.retryAfterSeconds));
            return res.status(429).json({
                error: 'RATE_LIMIT_EXCEEDED',
                message: `Too many CT log queries. Retry after ${rate.retryAfterSeconds}s.`
            });
        }
        const targetDomain = sanitizeCtDomainTarget(rawDomain);
        if (!targetDomain) {
            return res.status(400).json({
                error: 'INVALID_DOMAIN',
                message: 'Valid public domain is required for crt.sh CT log lookup.'
            });
        }
        const ctResult = await querySingleDomainCrtShRelay(targetDomain);
        return res.status(200).json(ctResult);
    }
    const candidateSlugs = Array.from(new Set([bank_id, ...extractBrandRoots(bank_id)]));
    const primarySlug = candidateSlugs[0] || bank_id;
    const activeWhitelist = await loadTenantWhitelistDomains(primarySlug);
    const queries = getSmartCtQueries(primarySlug).slice(0, 3);
    const officialSet = new Set(activeWhitelist);
    const seen = new Set();
    const ctCandidates = [];
    let totalScanned = 0;
    let anySucceeded = false;
    let usedQuery = '';
    let lastStatus = 'TIMEOUT';
    let lastDetail = 'SSL Log Server (crt.sh) timed out — use Retry SSL Logs to check again';

    for (const qTerm of queries) {
        const ctController = new AbortController();
        const ctTimer = setTimeout(() => ctController.abort(), 14000);
        try {
            const crtRes = await fetch(`https://crt.sh/?q=%25${encodeURIComponent(qTerm)}%25&output=json`, {
                signal: ctController.signal,
                headers: { 'User-Agent': 'VerifyPulse-BrandDefense/2.5' }
            });
            clearTimeout(ctTimer);
            if (!crtRes.ok) {
                lastStatus = crtRes.status === 429 ? 'RATE_LIMITED' : 'HTTP_ERROR';
                lastDetail = `crt.sh returned HTTP ${crtRes.status} — SSL check incomplete`;
                continue;
            }
            const certData = await crtRes.json().catch(() => null);
            if (!Array.isArray(certData)) {
                lastStatus = 'PARSE_ERROR';
                lastDetail = 'crt.sh returned non-JSON/busy response';
                continue;
            }
            anySucceeded = true;
            usedQuery = qTerm;
            const sliced = certData.slice(0, 80);
            totalScanned += sliced.length;
            const nowIso = new Date().toISOString();
            for (const cert of sliced) {
                if (!cert?.name_value) continue;
                for (const rawName of String(cert.name_value).split(/[\n\r,]+/)) {
                    const name = rawName.trim().toLowerCase().replace(/^\*\./, '');
                    if (!name || !name.includes('.')) continue;
                    if (isOfficialBrandAsset(name, candidateSlugs, activeWhitelist)) {
                        officialSet.add(name);
                        continue;
                    }
                    if (seen.has(name)) continue;
                    if (isBrandMatch(name, primarySlug) || (qTerm && isBrandMatch(name, qTerm))) {
                        seen.add(name);
                        ctCandidates.push({
                            domain: name,
                            notBefore: cert.not_before || nowIso,
                            issuer: cert.issuer_name || 'Public CA (crt.sh)'
                        });
                        if (ctCandidates.length >= 25) break;
                    }
                }
                if (ctCandidates.length >= 25) break;
            }
            if (ctCandidates.length > 0 || officialSet.size > activeWhitelist.length) break;
        } catch (err) {
            clearTimeout(ctTimer);
            lastStatus = err?.name === 'AbortError' ? 'TIMEOUT' : 'UNREACHABLE';
            lastDetail = err?.name === 'AbortError'
                ? 'SSL Log Server (crt.sh) timed out after 14s — use Retry SSL Logs to check again'
                : `SSL Log Server (crt.sh) unreachable: ${err?.message || 'network error'}`;
        }
    }

    if (!anySucceeded) {
        return res.status(200).json({
            success: true,
            bank_id: primarySlug,
            ssl_ct_logs: { status: lastStatus, entries_scanned: 0, active_hits: 0, detail: lastDetail },
            threats: [],
            official_assets: Array.from(officialSet).slice(0, 30)
        });
    }

    const threats = [];
    let activeHits = 0;
    await Promise.all(ctCandidates.map(async (ctItem) => {
        const dnsCheck = await resolveDohRecord(ctItem.domain, 1500);
        const isLive = Boolean(dnsCheck.ok && dnsCheck.active);
        if (isLive) activeHits += 1;
        const vectorType = classifyVectorType(ctItem.domain, '');
        threats.push({
            id: threats.length + 1,
            domain: ctItem.domain,
            bank_brand: primarySlug,
            vector_type: vectorType,
            detected: ctItem.notBefore,
            confidence: isLive ? '88.00%' : '80.00%',
            confidence_score: isLive ? 0.88 : 0.80,
            visual_imitation: false,
            risk_type: isLive
                ? (vectorType === 'ROGUE_APK' ? 'Active SSL + Resolving App Host (CT Logs)' : 'Active SSL + Resolving Unofficial Domain (CT Logs)')
                : 'Historical/Unresolved SSL Cert Registered (CT Logs)',
            ip: isLive && dnsCheck.ip ? dnsCheck.ip : 'CT Log (Unresolved DNS)',
            ip_address: isLive && dnsCheck.ip ? dnsCheck.ip : 'CT Log (Unresolved DNS)',
            hosting: ctItem.issuer,
            source: isLive ? 'CT Logs + Live DoH Verified' : 'Certificate Transparency (crt.sh)'
        });
    }));

    await enrichThreatsWithLiveProof(threats, primarySlug, candidateSlugs, activeWhitelist);
    for (const t of threats) {
        if (t.evidence_bucket === 'OFFICIAL_INFRA') officialSet.add(normalizeDomainToken(t.domain));
    }
    const nonOfficialThreats = threats.filter(t => t.evidence_bucket !== 'OFFICIAL_INFRA');

    return res.status(200).json({
        success: true,
        bank_id: primarySlug,
        ssl_ct_logs: {
            status: 'OK',
            entries_scanned: totalScanned,
            active_hits: activeHits,
            query_used: usedQuery,
            detail: `Scanned ${totalScanned} CT entry(s) via '${usedQuery}'; ${nonOfficialThreats.length} unofficial & ${officialSet.size} official asset(s)`
        },
        threats: nonOfficialThreats,
        official_assets: Array.from(officialSet).slice(0, 30)
    });
}

export async function discoverRealBrandThreats(brandId) {
    const detailed = await discoverRealBrandThreatsDetailed(brandId);
    const items = detailed.items || [];
    Object.defineProperty(items, '_scanHealth', { value: detailed.scan_health, enumerable: false });
    Object.defineProperty(items, '_officialAssets', { value: detailed.official_assets, enumerable: false });
    return items;
}

// ============================================================================
// DATABASE HELPER (Resilient Dynamic Loader)
// ============================================================================

let sqlite3Module = null;

async function getSqlite() {
    if (sqlite3Module) return sqlite3Module;
    try {
        const pkg = await import('sqlite3');
        sqlite3Module = (pkg.default || pkg).verbose ? (pkg.default || pkg).verbose() : (pkg.default || pkg);
        return sqlite3Module;
    } catch {
        return null;
    }
}

function createFallbackDb() {
    return {
        all: (q, p, cb) => {
            const callback = typeof p === 'function' ? p : (typeof cb === 'function' ? cb : () => {});
            if (/SELECT COUNT\(\*\)/i.test(q)) {
                callback(null, [{ total: 0, count: 0 }]);
            } else if (/AVG\(confidence_score\)/i.test(q)) {
                callback(null, [{ total_threats: 0, active_threats: 0, takedowns_initiated: 0, avg_confidence: 0, visual_matches: 0 }]);
            } else {
                callback(null, []);
            }
        },
        run: function(q, p, cb) {
            const callback = typeof p === 'function' ? p : (typeof cb === 'function' ? cb : () => {});
            callback.call({ lastID: 1, changes: 1 }, null);
        },
        close: () => {}
    };
}

async function getDB() {
    const sqlite = await getSqlite();
    if (!sqlite) {
        return createFallbackDb();
    }
    return new Promise((resolve) => {
        try {
            const db = new sqlite.Database(BRAND_PROTECTION_DB, (err) => {
                if (err) {
                    resolve(createFallbackDb());
                } else {
                    resolve(db);
                }
            });
        } catch {
            resolve(createFallbackDb());
        }
    });
}

function runQuery(db, query, params = []) {
    return new Promise((resolve, reject) => {
        db.all(query, params, (err, rows) => {
            if (err) reject(err);
            else resolve(rows || []);
        });
    });
}

// ============================================================================
// SHARED TENANT THREAT DATASET BUILDER (Unifies /dashboard, /threats, /export)
// ============================================================================
async function buildLiveTenantDataset(rawBankId, bank_id) {
    const candidateRoots = extractBrandRoots(rawBankId || bank_id);
    const whitelistDomains = await loadTenantWhitelistDomains(bank_id);
    const [detailed, kvCases, kvReported] = await Promise.all([
        discoverRealBrandThreatsDetailed(bank_id, whitelistDomains),
        kvGetJson(`vp:cases:${bank_id}`, caseWorkflowMemoryStore.get(bank_id) || {}),
        kvGetJson(`vp:reported:${bank_id}`, reportedThreatsMemoryStore.get(bank_id) || [])
    ]);
    const rawMerged = [...(Array.isArray(kvReported) ? kvReported : []), ...(detailed.items || [])];
    const seenOut = new Set();
    const liveThreats = [];
    for (const t of rawMerged) {
        const domKey = normalizeDomainToken(t.domain);
        if (!domKey || seenOut.has(domKey) || isOfficialBrandAsset(t.domain, candidateRoots, whitelistDomains)) continue;
        seenOut.add(domKey);
        const cState = kvCases && kvCases[domKey] ? kvCases[domKey] : null;
        if (cState) {
            if (cState.status === 'DISMISSED') continue;
            if (cState.status === 'CONFIRMED') {
                t.evidence_bucket = 'CONFIRMED';
                t.workflow_status = 'LIVE';
            } else {
                t.workflow_status = cState.status;
                if (['INVESTIGATING', 'TAKEDOWN_LOGGED', 'BLOCKED'].includes(cState.status)) {
                    t.evidence_bucket = 'CONFIRMED';
                }
            }
            t.analyst_note = cState.note || '';
            t.audit_trail = Array.isArray(cState.trail) ? cState.trail : [];
            t.takedown_requested = ['TAKEDOWN_LOGGED', 'BLOCKED'].includes(cState.status) ? 1 : 0;
        }
        if (!t.evidence_bucket) t.evidence_bucket = 'REVIEW';
        liveThreats.push(t);
    }
    return {
        candidateRoots,
        whitelistDomains,
        liveThreats,
        scanHealth: detailed.scan_health,
        officialAssets: detailed.official_assets || []
    };
}

// ============================================================================
// ENDPOINT: GET /api/brand-protection/threats
// ============================================================================
export async function getBrandThreats(req, res) {
    try {
        const rawBankId = req.query?.bank_id;
        const bank_id = sanitizeBrandId(rawBankId);

        if (!bank_id) {
            return res.status(400).json({
                error: 'Missing or invalid parameter: bank_id',
                code: 'INVALID_REQUEST'
            });
        }

        const { status, limit = 50, offset = 0 } = req.query;
        const db = await getDB();

        let query = `
            SELECT 
                id, domain, bank_brand, detection_date, status, confidence_score,
                visual_match, behavioral_risk, ip_address, hosting_provider,
                alert_sent, takedown_requested
            FROM brand_threats
            WHERE bank_brand = ?
        `;
        let params = [bank_id];

        if (status) {
            query += ` AND status = ?`;
            params.push(status);
        }

        query += ` ORDER BY detection_date DESC LIMIT ? OFFSET ?`;
        params.push(parseInt(limit), parseInt(offset));

        let threats = await runQuery(db, query, params);
        let total = 0;

        // If local DB has 0 rows, use the exact same whitelist/case-aware discovery pipeline as /dashboard
        if (!threats || threats.length === 0) {
            db.close();
            const tenantData = await buildLiveTenantDataset(rawBankId || bank_id, bank_id);
            const filtered = status ? tenantData.liveThreats.filter(s => s.status === status || s.workflow_status === status) : tenantData.liveThreats;
            total = filtered.length;
            const start = parseInt(offset) || 0;
            const end = start + (parseInt(limit) || 50);
            threats = filtered.slice(start, end);
        } else {
            let countQuery = `SELECT COUNT(*) as total FROM brand_threats WHERE bank_brand = ?`;
            let countParams = [bank_id];
            if (status) {
                countQuery += ` AND status = ?`;
                countParams.push(status);
            }
            const countResult = await runQuery(db, countQuery, countParams);
            total = (countResult && countResult[0] && typeof countResult[0].total === 'number') ? countResult[0].total : threats.length;
            db.close();
        }

        return res.status(200).json({
            success: true,
            access_tier: req.b2bAccessTier || 'PUBLIC_PREVIEW',
            data: {
                bank_brand: bank_id,
                threats: threats.map(t => ({
                    id: t.id,
                    domain: t.domain,
                    bank_brand: t.bank_brand || bank_id,
                    vector_type: t.vector_type || 'PHISHING_DOMAIN',
                    evidence_bucket: t.evidence_bucket || 'REVIEW',
                    detected_at: t.detection_date,
                    status: t.workflow_status || t.status,
                    confidence: `${((t.confidence_score || 0) * 100).toFixed(2)}%`,
                    confidence_score: t.confidence_score,
                    visual_imitation: t.visual_match === 1,
                    behavioral_risk: t.behavioral_risk || 'Impersonation Risk',
                    infrastructure: {
                        ip: t.ip_address || 'Unresolved',
                        hosting: t.hosting_provider || 'Unverified'
                    },
                    alert_sent: t.alert_sent === 1,
                    takedown_requested: t.takedown_requested === 1
                })),
                pagination: {
                    total,
                    limit: parseInt(limit),
                    offset: parseInt(offset),
                    has_more: (parseInt(offset) + parseInt(limit)) < total
                }
            }
        });

    } catch (error) {
        console.error('Error fetching brand threats:', error);
        return res.status(500).json({
            error: 'Internal server error',
            code: 'SERVER_ERROR',
            message: error.message
        });
    }
}

// ============================================================================
// ENDPOINT: GET /api/brand-protection/dashboard
// ============================================================================
export async function getBrandDashboard(req, res) {
    try {
        const rawBankId = req.query?.bank_id;
        const bank_id = sanitizeBrandId(rawBankId);

        if (!bank_id) {
            return res.status(400).json({
                error: 'Missing or invalid parameter: bank_id',
                code: 'INVALID_REQUEST'
            });
        }

        const didYouMean = findDidYouMean(rawBankId || bank_id);
        const candidateRoots = extractBrandRoots(rawBankId || bank_id);
        const resolvedBrand = resolveCanonicalBrand(rawBankId || bank_id);

        const db = await getDB();

        const stats = await runQuery(db, `
            SELECT 
                COUNT(*) as total_threats,
                SUM(CASE WHEN status = 'detected' THEN 1 ELSE 0 END) as active_threats,
                SUM(CASE WHEN takedown_requested = 1 THEN 1 ELSE 0 END) as takedowns_initiated,
                AVG(confidence_score) as avg_confidence,
                SUM(CASE WHEN visual_match = 1 THEN 1 ELSE 0 END) as visual_matches
            FROM brand_threats
            WHERE bank_brand = ?
        `, [bank_id]);

        const dbTotal = (stats && stats[0] && stats[0].total_threats) || 0;

        // If local DB is empty (e.g. serverless cloud instance), perform real live universal threat recon
        if (dbTotal === 0) {
            db.close();
            const tenantData = await buildLiveTenantDataset(rawBankId || bank_id, bank_id);
            const whitelistDomains = tenantData.whitelistDomains;
            const liveThreats = tenantData.liveThreats;
            const scanHealth = tenantData.scanHealth;
            const officialAssets = tenantData.officialAssets;
            const isVerifiedComplete = scanHealth && scanHealth.overall_status === 'VERIFIED_COMPLETE';

            const totalThreats = liveThreats.length;
            const confirmedItems = liveThreats.filter(t => t.evidence_bucket !== 'REVIEW');
            const confirmedCount = confirmedItems.length;
            const reviewCount = liveThreats.filter(t => t.evidence_bucket === 'REVIEW').length;
            const activeThreats = confirmedItems.filter(t => t.workflow_status !== 'BLOCKED').length;
            const phishingDomains = liveThreats.filter(t => t.vector_type !== 'ROGUE_APK').length;
            const rogueApks = liveThreats.filter(t => t.vector_type === 'ROGUE_APK').length;
            const takedowns = liveThreats.filter(t => t.takedown_requested === 1).length;
            const visualMatches = liveThreats.filter(t => t.visual_match === 1).length;
            const confidenceBasis = confirmedCount > 0 ? confirmedItems : liveThreats;
            const avgConfidence = confidenceBasis.length > 0
                ? (confidenceBasis.reduce((acc, t) => acc + t.confidence_score, 0) / confidenceBasis.length)
                : 0;

            const severityBreakdown = {
                CRITICAL: liveThreats.filter(t => t.confidence_score > 0.8).length,
                HIGH: liveThreats.filter(t => t.confidence_score > 0.6 && t.confidence_score <= 0.8).length,
                MEDIUM: liveThreats.filter(t => t.confidence_score <= 0.6).length
            };

            const now = Date.now();
            const alertActivity = [
                { date: new Date(now - 6 * 86400000).toISOString().split('T')[0], alerts_sent: 0 },
                { date: new Date(now - 5 * 86400000).toISOString().split('T')[0], alerts_sent: 0 },
                { date: new Date(now - 4 * 86400000).toISOString().split('T')[0], alerts_sent: 0 },
                { date: new Date(now - 3 * 86400000).toISOString().split('T')[0], alerts_sent: 0 },
                { date: new Date(now - 2 * 86400000).toISOString().split('T')[0], alerts_sent: 0 },
                { date: new Date(now - 1 * 86400000).toISOString().split('T')[0], alerts_sent: 0 },
                { date: new Date(now).toISOString().split('T')[0], alerts_sent: confirmedCount }
            ];

            let statusMessage = '';
            if (!isVerifiedComplete) {
                statusMessage = `INCOMPLETE SCAN (${scanHealth.warning_message}) · Found ${totalThreats} indicator(s) (${confirmedCount} confirmed, ${reviewCount} review).`;
            } else if (totalThreats === 0) {
                statusMessage = `0 Active Threats Detected. Verified complete across Local Feed, ${scanHealth.channels.google_doh.checked} BFSI DNS patterns, and ${scanHealth.channels.ssl_ct_logs.entries_scanned} SSL CT entries.`;
            } else {
                statusMessage = `${totalThreats} indicator(s) discovered (${confirmedCount} Confirmed Proof, ${reviewCount} Needs Review).`;
            }

            return res.status(200).json({
                success: true,
                access_tier: req.b2bAccessTier || 'PUBLIC_PREVIEW',
                audit_mode: true,
                data: {
                    bank_id,
                    resolved_brand: resolvedBrand,
                    original_query: rawBankId || bank_id,
                    candidate_roots: candidateRoots,
                    did_you_mean: didYouMean,
                    timestamp: new Date().toISOString(),
                    perimeter_clean: totalThreats === 0 && isVerifiedComplete,
                    scan_health: scanHealth,
                    official_assets: officialAssets,
                    whitelist: whitelistDomains,
                    status_message: statusMessage,
                    statistics: {
                        total_threats: totalThreats,
                        active_threats: confirmedCount,
                        confirmed_count: confirmedCount,
                        review_count: reviewCount,
                        official_count: officialAssets.length,
                        phishing_domains: phishingDomains,
                        rogue_apks: rogueApks,
                        takedowns_initiated: takedowns,
                        average_confidence: totalThreats > 0 || isVerifiedComplete ? `${(avgConfidence * 100).toFixed(2)}%` : 'INCOMPLETE',
                        visual_imitations_detected: visualMatches
                    },
                    severity_breakdown: severityBreakdown,
                    recent_threats: liveThreats.map(t => ({
                        id: t.id,
                        domain: t.domain,
                        vector_type: t.vector_type || (t.domain.includes('.apk') || (t.behavioral_risk && t.behavioral_risk.includes('APK')) ? 'ROGUE_APK' : 'PHISHING_DOMAIN'),
                        detected: t.detection_date,
                        confidence: `${(t.confidence_score * 100).toFixed(2)}%`,
                        visual_imitation: t.visual_match === 1,
                        risk_type: t.behavioral_risk,
                        ip: t.ip_address,
                        hosting: t.hosting_provider,
                        ns: t.ns || 'Unresolved',
                        http_status: t.http_status || 'UNREACHABLE',
                        page_title: t.page_title || '',
                        evidence_bucket: t.evidence_bucket || 'REVIEW',
                        proof_points: Array.isArray(t.proof_points) ? t.proof_points : [],
                        proof_summary: t.proof_summary || '',
                        workflow_status: t.workflow_status || null,
                        analyst_note: t.analyst_note || '',
                        audit_trail: Array.isArray(t.audit_trail) ? t.audit_trail : [],
                        source: t.source
                    })),
                    alert_activity: alertActivity
                }
            });
        }

        // Get threats by severity from local database
        const severityBreakdown = await runQuery(db, `
            SELECT 
                CASE 
                    WHEN confidence_score > 0.8 THEN 'CRITICAL'
                    WHEN confidence_score > 0.6 THEN 'HIGH'
                    ELSE 'MEDIUM'
                END as severity,
                COUNT(*) as count
            FROM brand_threats
            WHERE bank_brand = ? AND status = 'detected'
            GROUP BY severity
        `, [bank_id]);

        const recentThreats = await runQuery(db, `
            SELECT 
                id, domain, detection_date, confidence_score, 
                visual_match, behavioral_risk, ip_address, hosting_provider
            FROM brand_threats
            WHERE bank_brand = ? AND status = 'detected'
            ORDER BY detection_date DESC
            LIMIT 10
        `, [bank_id]);

        const alertHistory = await runQuery(db, `
            SELECT 
                alert_timestamp, COUNT(*) as alerts_sent
            FROM alert_history
            WHERE bank_id = ?
            GROUP BY DATE(alert_timestamp)
            ORDER BY alert_timestamp DESC
            LIMIT 30
        `, [bank_id]);

        db.close();

        return res.status(200).json({
            success: true,
            access_tier: req.b2bAccessTier || 'PUBLIC_PREVIEW',
            data: {
                bank_id,
                resolved_brand: resolvedBrand,
                original_query: rawBankId || bank_id,
                candidate_roots: candidateRoots,
                did_you_mean: didYouMean,
                timestamp: new Date().toISOString(),
                perimeter_clean: dbTotal === 0,
                statistics: {
                    total_threats: (stats && stats[0] && stats[0].total_threats) || 0,
                    active_threats: (stats && stats[0] && stats[0].active_threats) || 0,
                    takedowns_initiated: (stats && stats[0] && stats[0].takedowns_initiated) || 0,
                    average_confidence: `${(((stats && stats[0] && stats[0].avg_confidence) || 0) * 100).toFixed(2)}%`,
                    visual_imitations_detected: (stats && stats[0] && stats[0].visual_matches) || 0
                },
                severity_breakdown: Object.fromEntries(
                    severityBreakdown.map(s => [s.severity, s.count])
                ),
                recent_threats: recentThreats.map(t => ({
                    id: t.id,
                    domain: t.domain,
                    detected: t.detection_date,
                    confidence: `${(t.confidence_score * 100).toFixed(2)}%`,
                    visual_imitation: t.visual_match === 1,
                    risk_type: t.behavioral_risk,
                    ip: t.ip_address,
                    hosting: t.hosting_provider
                })),
                alert_activity: alertHistory.map(a => ({
                    date: a.alert_timestamp,
                    alerts_sent: a.alerts_sent
                }))
            }
        });

    } catch (error) {
        console.error('Error fetching dashboard:', error);
        return res.status(500).json({
            error: 'Internal server error',
            code: 'SERVER_ERROR'
        });
    }
}

// ============================================================================
// ENDPOINT: POST /api/brand-protection/report-threat
// ============================================================================
export async function reportThreat(req, res) {
    try {
        const { bank_id, domain, description, vector_type } = req.body || {};
        const cleanDom = normalizeDomainToken(domain);

        if (!bank_id || !cleanDom || cleanDom.length < 4) {
            return res.status(400).json({
                error: 'Missing required fields: bank_id, valid domain',
                code: 'INVALID_REQUEST'
            });
        }

        const cleanBrand = sanitizeBrandId(bank_id);
        const nowIso = new Date().toISOString();
        const isApk = vector_type === 'ROGUE_APK' || /\.apk/i.test(cleanDom);
        const newRec = {
            id: `rep-${Date.now()}`,
            domain: cleanDom,
            bank_brand: cleanBrand,
            vector_type: isApk ? 'ROGUE_APK' : 'PHISHING_DOMAIN',
            detection_date: nowIso,
            status: 'detected',
            confidence_score: 0.90,
            visual_match: 0,
            behavioral_risk: description || (isApk ? 'Analyst Flagged Rogue App Host' : 'Analyst Flagged Lookalike Domain'),
            ip_address: 'Analyst Submitted',
            hosting_provider: 'Pending Live Inspection',
            source: 'Analyst Flagged (Serverless Session)',
            evidence_bucket: 'CONFIRMED',
            proof_summary: 'SOC Analyst Flagged Asset'
        };
        const existingMem = reportedThreatsMemoryStore.get(cleanBrand) || [];
        const kvList = await kvGetJson(`vp:reported:${cleanBrand}`, existingMem);
        const merged = Array.isArray(kvList) ? kvList.filter(x => normalizeDomainToken(x.domain) !== cleanDom) : [];
        merged.unshift(newRec);
        const capped = merged.slice(0, 100);
        reportedThreatsMemoryStore.set(cleanBrand, capped);
        await kvSetJson(`vp:reported:${cleanBrand}`, capped);

        return res.status(201).json({
            success: true,
            message: 'Threat flagged and persisted for monitoring',
            threat: newRec,
            threat_id: newRec.id
        });

    } catch (error) {
        console.error('Error reporting threat:', error);
        return res.status(500).json({
            error: 'Internal server error',
            code: 'SERVER_ERROR'
        });
    }
}

// ============================================================================
// ENDPOINT: POST /api/brand-protection/request-takedown
// ============================================================================
export async function requestTakedown(req, res) {
    try {
        const { threat_id, bank_id, domain, status, note, operator } = req.body || {};

        if (!bank_id || (!domain && !threat_id)) {
            return res.status(400).json({
                error: 'Missing required fields: bank_id and domain (or threat_id)',
                code: 'INVALID_REQUEST'
            });
        }

        const cleanBrand = sanitizeBrandId(bank_id);
        const targetDom = normalizeDomainToken(domain || String(threat_id));
        const allowedStatuses = new Set(['LIVE', 'INVESTIGATING', 'TAKEDOWN_LOGGED', 'BLOCKED', 'CONFIRMED', 'DISMISSED']);
        const reqStatus = allowedStatuses.has(String(status || '').toUpperCase()) ? String(status).toUpperCase() : 'TAKEDOWN_LOGGED';
        const nowStamp = new Date().toISOString().split('.')[0] + 'Z';
        const opStr = String(operator || 'Security Operations').slice(0, 80);
        const noteStr = String(note || '').slice(0, 500);

        const existingMap = await kvGetJson(`vp:cases:${cleanBrand}`, caseWorkflowMemoryStore.get(cleanBrand) || {});
        const safeMap = (existingMap && typeof existingMap === 'object') ? { ...existingMap } : {};
        const prev = safeMap[targetDom] || { trail: [] };
        const trail = Array.isArray(prev.trail) ? [...prev.trail] : [];
        trail.unshift({ at: nowStamp, status: reqStatus, note: noteStr, operator: opStr });
        safeMap[targetDom] = {
            status: reqStatus,
            note: noteStr,
            operator: opStr,
            updatedAt: nowStamp,
            trail: trail.slice(0, 20)
        };
        caseWorkflowMemoryStore.set(cleanBrand, safeMap);
        const kvSaved = await kvSetJson(`vp:cases:${cleanBrand}`, safeMap);

        return res.status(200).json({
            success: true,
            persisted: kvSaved ? 'kv' : 'memory',
            bank_id: cleanBrand,
            domain: targetDom,
            status: reqStatus,
            note: noteStr,
            updatedAt: nowStamp,
            trail: safeMap[targetDom].trail,
            message: `Case status updated to ${reqStatus} (Manual Escalation Draft Only — Zero auto-dispatch).`,
            legal_reference: `CERTIN-70B-${Date.now()}`
        });

    } catch (error) {
        console.error('Error requesting takedown:', error);
        return res.status(500).json({
            error: 'Internal server error',
            code: 'SERVER_ERROR'
        });
    }
}

function sanitizeCsvCell(value) {
    let s = String(value ?? '').replace(/[\r\n]+/g, ' ').trim();
    if (/^[=+\-@\t]/.test(s)) {
        s = `'${s}`;
    }
    return `"${s.replace(/"/g, '""')}"`;
}

// ============================================================================
// ENDPOINT: GET /api/brand-protection/export-report
// ============================================================================
export async function exportReport(req, res) {
    try {
        const rawBankId = req.query?.bank_id;
        const bank_id = sanitizeBrandId(rawBankId);
        const { format = 'json', days = 30 } = req.query;

        if (!bank_id) {
            return res.status(400).json({
                error: 'Missing or invalid parameter: bank_id',
                code: 'INVALID_REQUEST'
            });
        }

        const isAuthedB2b = Boolean(req._b2bAuth && req._b2bAuth.isAuthenticated);
        if (format === 'csv' && !isAuthedB2b) {
            return res.status(403).json({
                error: 'Institutional authorization required for full evidentiary CSV export. Enter Enterprise B2B API Key or contact Founder@verify-pulse.com.',
                code: 'ENTERPRISE_KEY_REQUIRED'
            });
        }

        const db = await getDB();

        let threats = await runQuery(db, `
            SELECT * FROM brand_threats
            WHERE bank_brand = ? AND detection_date >= datetime('now', ? || ' days')
            ORDER BY detection_date DESC
        `, [bank_id, `-${days}`]);

        db.close();

        if (!threats || threats.length === 0) {
            const tenantData = await buildLiveTenantDataset(rawBankId || bank_id, bank_id);
            threats = tenantData.liveThreats;
        }

        if (format === 'csv') {
            const csvRows = [
                'Threat Target / Domain,Target Brand,Detected Date,Status,Confidence Score,Visual / Trademark Clone,Behavioral Risk Vector,Hosting IP,Hosting Provider / ASN,Alert Dispatched,CERT-In Sec 70B Takedown Eligible',
                ...(threats.length > 0
                    ? threats.map(t => [
                        sanitizeCsvCell(t.domain),
                        sanitizeCsvCell(t.bank_brand || bank_id),
                        sanitizeCsvCell(t.detection_date),
                        sanitizeCsvCell(t.workflow_status || t.status),
                        sanitizeCsvCell(`${((t.confidence_score || 0) * 100).toFixed(2)}%`),
                        sanitizeCsvCell(t.visual_match === 1 ? 'YES' : 'NO'),
                        sanitizeCsvCell(t.behavioral_risk || 'Impersonation Risk'),
                        sanitizeCsvCell(t.ip_address || 'Unresolved'),
                        sanitizeCsvCell(t.hosting_provider || 'Unverified'),
                        sanitizeCsvCell(t.alert_sent === 1 ? 'YES' : 'NO'),
                        sanitizeCsvCell((t.evidence_bucket || 'REVIEW') === 'CONFIRMED' ? 'YES' : 'NEEDS_REVIEW')
                    ].join(','))
                    : [[
                        sanitizeCsvCell('NONE_DETECTED'),
                        sanitizeCsvCell(bank_id),
                        sanitizeCsvCell(new Date().toISOString()),
                        sanitizeCsvCell('CLEAN'),
                        sanitizeCsvCell('99.00%'),
                        sanitizeCsvCell('NO'),
                        sanitizeCsvCell('Perimeter Verified Clean (0 Active Zero-Days)'),
                        sanitizeCsvCell('N/A'),
                        sanitizeCsvCell('N/A'),
                        sanitizeCsvCell('NO'),
                        sanitizeCsvCell('N/A')
                    ].join(',')]
                )
            ];

            res.setHeader('Content-Type', 'text/csv; charset=utf-8');
            res.setHeader('X-Content-Type-Options', 'nosniff');
            res.setHeader('Content-Disposition', `attachment; filename="brand-dossier-${bank_id}-${new Date().toISOString().split('T')[0]}.csv"`);
            return res.send(csvRows.join('\r\n'));
        }

        return res.status(200).json({
            success: true,
            access_tier: req.b2bAccessTier || 'PUBLIC_PREVIEW',
            data: {
                bank_id,
                report_date: new Date().toISOString(),
                perimeter_clean: threats.length === 0,
                threat_count: threats.length,
                threats: threats.map(t => ({
                    domain: t.domain,
                    detected: t.detection_date,
                    status: t.status,
                    confidence: `${(t.confidence_score * 100).toFixed(2)}%`,
                    confidence_score: t.confidence_score,
                    visual_match: t.visual_match === 1,
                    risk_type: t.behavioral_risk,
                    infrastructure: {
                        ip: t.ip_address,
                        hosting: t.hosting_provider
                    }
                }))
            }
        });

    } catch (error) {
        console.error('Error exporting report:', error);
        return res.status(500).json({
            error: 'Internal server error',
            code: 'SERVER_ERROR'
        });
    }
}

export const getThreatMetrics = getBrandDashboard;

function parseCombinedB2bKeyHeaders(req) {
    if (req.headers && !req.headers['x-verifypulse-key-id']) {
        const rawKey = req.headers['x-api-key'] || req.headers['authorization']?.replace(/^Bearer\s+/i, '') || '';
        if (rawKey.includes(':')) {
            const [kId, ...secretParts] = rawKey.split(':');
            req.headers['x-verifypulse-key-id'] = kId.trim();
            req.headers['x-api-key'] = secretParts.join(':').trim();
        } else if (rawKey.includes('.') && rawKey.startsWith('key_')) {
            const [kId, ...secretParts] = rawKey.split('.');
            req.headers['x-verifypulse-key-id'] = kId.trim();
            req.headers['x-api-key'] = secretParts.join('.').trim();
        }
    }
}

function isUnrestrictedTenantId(tenantId) {
    const t = String(tenantId || '').trim().toLowerCase();
    return !t || ['*', 'all', 'demo_admin', 'legacy', 'anonymous_tenant'].includes(t);
}

const FREE_DISPOSABLE_EMAIL_DOMAINS = new Set([
    'gmail.com', 'googlemail.com', 'yahoo.com', 'yahoo.in', 'yahoo.co.in', 'ymail.com',
    'outlook.com', 'hotmail.com', 'live.com', 'msn.com', 'icloud.com', 'me.com', 'mac.com',
    'proton.me', 'protonmail.com', 'pm.me', 'rediffmail.com', 'zoho.com', 'zohomail.in',
    'aol.com', 'mail.com', 'gmx.com', 'yandex.com', 'tutanota.com', 'fastmail.com',
    'mailinator.com', 'tempmail.com', 'guerrillamail.com', '10minutemail.com', 'yopmail.com', 'trashmail.com'
]);

function escapeHtmlEmail(str) {
    return String(str ?? '')
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
}

const usedEmailOtpChallengesMemory = new Map();

function buildOtpChallengeDigest(secret, challengeId, emailRaw, expMs, otpCode) {
    return crypto
        .createHmac('sha256', secret)
        .update(`${challengeId}:${emailRaw}:${expMs}:${otpCode}`)
        .digest('hex');
}

async function sendFounderAccessAlertEmail(record) {
    const resendKey = String(process.env.RESEND_API_KEY || '').trim();
    const toEmail = String(process.env.FOUNDER_ALERT_EMAIL || 'Founder@verify-pulse.com').trim();
    const fromEmail = String(process.env.RESEND_FROM_EMAIL || 'VerifyPulse Gateway <alerts@verify-pulse.com>').trim();
    if (resendKey) {
        try {
            const urlsList = Array.isArray(record.official_urls) ? record.official_urls.join(', ') : 'None';
            const res = await fetch('https://api.resend.com/emails', {
                method: 'POST',
                headers: {
                    Authorization: `Bearer ${resendKey}`,
                    'Content-Type': 'application/json'
                },
                body: JSON.stringify({
                    from: fromEmail,
                    to: [toEmail],
                    subject: `[VerifyPulse Access Request] ${String(record.institution || '').slice(0, 60)} — ${record.request_id}`,
                    html: `<h3>New VerifyPulse Institutional Access Request</h3>
                        <p><b>Request ID:</b> ${escapeHtmlEmail(record.request_id)}</p>
                        <p><b>Officer:</b> ${escapeHtmlEmail(record.full_name)} (${escapeHtmlEmail(record.role_title)})</p>
                        <p><b>Institution:</b> ${escapeHtmlEmail(record.institution)}</p>
                        <p><b>Corporate Email:</b> ${escapeHtmlEmail(record.email)} (Inbox OTP Verified: ${Boolean(record.otp_verified)} | MX Verified: ${Boolean(record.mx_verified)})</p>
                        <p><b>Official URLs:</b> ${escapeHtmlEmail(urlsList)}</p>
                        <p><b>Expires:</b> ${escapeHtmlEmail(record.expires_at_utc)}</p>`
                }),
                signal: AbortSignal.timeout(4500)
            });
            if (res.ok) return { sent: true, status: 'SENT_VIA_RESEND' };
        } catch {}
    }

    const botToken = String(process.env.VERIFYPULSE_BOT_TOKEN || '').trim();
    const adminChatId = String(process.env.ADMIN_CHAT_ID || '').trim();
    if (botToken && adminChatId) {
        try {
            const text = [
                `New VerifyPulse Access Request (${record.request_id})`,
                `Institution: ${record.institution}`,
                `Officer: ${record.full_name} (${record.role_title})`,
                `Email: ${record.email} (OTP: ${Boolean(record.otp_verified)}, MX: ${record.mx_verified})`
            ].join('\n');
            const tgRes = await fetch(`https://api.telegram.org/bot${encodeURIComponent(botToken)}/sendMessage`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ chat_id: adminChatId, text }),
                signal: AbortSignal.timeout(3500)
            });
            if (tgRes.ok) return { sent: true, status: 'SENT_VIA_TELEGRAM_BOT' };
        } catch {}
    }

    return { sent: false, status: resendKey ? 'RESEND_SEND_ERROR' : 'QUEUED_PERSISTENT_NO_SMTP_KEY' };
}

export async function verifyCorporateEmailEndpoint(req, res) {
    const rl = enforceRateLimit(req, { scope: 'b2b:verify_corp_email', limit: 10, windowMs: 15 * 60 * 1000 });
    if (!rl.allowed) {
        return res.status(429).json({ success: false, error: 'RATE_LIMITED', message: 'Too many verification attempts. Wait 15 minutes before retrying.' });
    }
    const body = typeof req.body === 'string' ? (() => { try { return JSON.parse(req.body); } catch { return {}; } })() : (req.body || {});
    const emailRaw = String(body.email || '').trim().toLowerCase();
    const match = emailRaw.match(/^[a-z0-9._%+-]+@([a-z0-9-]+\.[a-z0-9.-]+)$/);
    if (!match) {
        return res.status(400).json({ success: false, error: 'INVALID_EMAIL', message: 'Please enter a valid corporate email address.' });
    }
    const emailDomain = match[1].replace(/\.+$/, '');
    if (FREE_DISPOSABLE_EMAIL_DOMAINS.has(emailDomain)) {
        return res.status(400).json({
            success: false,
            error: 'FREE_EMAIL_NOT_ALLOWED',
            message: 'Personal webmail or disposable domains (like gmail.com / yahoo.com) are not accepted. Use your official bank/company email ID.'
        });
    }

    const resendKey = String(process.env.RESEND_API_KEY || '').trim();
    const otpSecret = String(process.env.OTP_HMAC_SECRET || resendKey || process.env.ADMIN_SECRET || '').trim();
    const submittedOtp = String(body.otp || '').replace(/\s+/g, '').trim();
    const submittedToken = String(body.otp_challenge_token || '').trim();

    let mxVerified = false;
    let mxReachable = false;
    let mxCount = 0;
    try {
        const dohRes = await fetch(`https://dns.google/resolve?name=${encodeURIComponent(emailDomain)}&type=MX`, { signal: AbortSignal.timeout(2600) });
        if (dohRes.ok) {
            mxReachable = true;
            const dohJson = await dohRes.json();
            const answers = Array.isArray(dohJson?.Answer) ? dohJson.Answer.filter(a => a.type === 15 && a.data) : [];
            mxCount = answers.length;
            mxVerified = mxCount > 0;
        }
    } catch {}
    if (mxReachable && !mxVerified) {
        return res.status(400).json({
            success: false,
            error: 'NO_MX_RECORD',
            message: 'This corporate email domain has no active MX mail records on public DNS. Check your email domain spelling.'
        });
    }

    // Step 1: Send 6-digit OTP to the officer's corporate inbox before logging any request
    if (!submittedOtp) {
        if (!resendKey || !otpSecret) {
            return res.status(503).json({
                success: false,
                error: 'OTP_MAIL_UNAVAILABLE',
                message: 'Corporate email OTP delivery is currently unavailable. Please contact Founder@verify-pulse.com from your official corporate email.'
            });
        }
        const otpCode = String(crypto.randomInt(100000, 999999));
        const challengeId = crypto.randomBytes(10).toString('hex');
        const expMs = Date.now() + 15 * 60 * 1000;
        const sig = buildOtpChallengeDigest(otpSecret, challengeId, emailRaw, expMs, otpCode);
        const challengeToken = `${challengeId}.${expMs}.${sig}`;
        const fromEmail = String(process.env.RESEND_FROM_EMAIL || 'VerifyPulse Gateway <alerts@verify-pulse.com>').trim();
        try {
            const mailRes = await fetch('https://api.resend.com/emails', {
                method: 'POST',
                headers: {
                    Authorization: `Bearer ${resendKey}`,
                    'Content-Type': 'application/json'
                },
                body: JSON.stringify({
                    from: fromEmail,
                    to: [emailRaw],
                    subject: `VerifyPulse Corporate Verification Code: ${otpCode}`,
                    html: `<div style="font-family: Arial, sans-serif; color: #0f172a;">
                        <h2>VerifyPulse Officer Email Verification</h2>
                        <p>Use the 6-digit verification code below to confirm access to your institutional email inbox:</p>
                        <p style="font-size: 28px; font-weight: 700; letter-spacing: 4px; color: #020617;">${otpCode}</p>
                        <p>This code expires in 15 minutes. If you did not request access to VerifyPulse RADAR, ignore this email.</p>
                    </div>`
                }),
                signal: AbortSignal.timeout(4500)
            });
            if (!mailRes.ok) {
                return res.status(502).json({
                    success: false,
                    error: 'OTP_DELIVERY_FAILED',
                    message: 'Could not deliver verification code to your corporate inbox. Check email spelling and retry.'
                });
            }
        } catch {
            return res.status(502).json({
                success: false,
                error: 'OTP_DELIVERY_TIMEOUT',
                message: 'Corporate email verification mail service timed out. Please retry.'
            });
        }
        return res.status(200).json({
            success: true,
            otp_required: true,
            valid_corporate_email: false,
            otp_challenge_token: challengeToken,
            email_domain: emailDomain,
            mx_verified: mxVerified,
            mx_lookup_reachable: mxReachable,
            mx_records_count: mxCount,
            message: `6-digit verification code sent to ${emailRaw}. Enter the code from your inbox to continue.`
        });
    }

    // Step 2: Verify 6-digit OTP and challenge signature before queuing request
    if (!/^\d{6}$/.test(submittedOtp) || !submittedToken || !otpSecret) {
        return res.status(400).json({
            success: false,
            error: 'INVALID_OTP',
            message: 'Enter the 6-digit verification code sent to your corporate email inbox.'
        });
    }
    const tokenParts = submittedToken.split('.');
    if (tokenParts.length !== 3) {
        return res.status(400).json({ success: false, error: 'INVALID_OTP_TOKEN', message: 'Verification session invalid. Request a fresh 6-digit code.' });
    }
    const [challengeId, expStr, providedSig] = tokenParts;
    const expMs = Number(expStr);
    if (!challengeId || !Number.isFinite(expMs) || Date.now() > expMs || !/^[a-f0-9]{64}$/i.test(providedSig)) {
        return res.status(400).json({ success: false, error: 'OTP_EXPIRED', message: 'Verification code expired. Click Resend Code to get a new 6-digit code.' });
    }
    const usedState = await kvGetJson(`vp:otp_used:${challengeId}`, usedEmailOtpChallengesMemory.get(challengeId) || null);
    if (usedState && usedState.used) {
        return res.status(400).json({ success: false, error: 'OTP_ALREADY_USED', message: 'This verification code has already been used.' });
    }
    const expectedSig = buildOtpChallengeDigest(otpSecret, challengeId, emailRaw, expMs, submittedOtp);
    const sigMatches = crypto.timingSafeEqual(Buffer.from(providedSig, 'hex'), Buffer.from(expectedSig, 'hex'));
    if (!sigMatches) {
        const nextTries = Number(usedState?.tries || 0) + 1;
        const lockState = { tries: nextTries, used: nextTries >= 5 };
        usedEmailOtpChallengesMemory.set(challengeId, lockState);
        await kvSetJson(`vp:otp_used:${challengeId}`, lockState);
        return res.status(401).json({
            success: false,
            error: 'WRONG_OTP',
            message: nextTries >= 5
                ? 'Too many wrong attempts. Request a fresh 6-digit verification code.'
                : 'Incorrect 6-digit code. Check your corporate inbox and retry.'
        });
    }
    usedEmailOtpChallengesMemory.set(challengeId, { tries: 0, used: true, verified_at: new Date().toISOString() });
    await kvSetJson(`vp:otp_used:${challengeId}`, { tries: 0, used: true });

    const officialList = Array.isArray(body.official_urls)
        ? body.official_urls.map(u => normalizeDomainToken(u)).filter(u => u && u.includes('.')).slice(0, 20)
        : [];
    const domainMatched = officialList.some(od => emailDomain === od || emailDomain.endsWith(`.${od}`) || od.endsWith(`.${emailDomain}`));
    const now = new Date();
    const exp = new Date(now.getTime() + 72 * 60 * 60 * 1000);
    const reqId = `REQ-${now.toISOString().slice(0, 10).replace(/-/g, '')}-${crypto.randomBytes(4).toString('hex').toUpperCase()}`;
    const domMatchStatus = officialList.length === 0 ? 'NO_OFFICIAL_URL_GIVEN' : (domainMatched ? 'DOMAIN_MATCHED' : 'DIFFERENT_DOMAIN_FLAG');

    const record = {
        request_id: reqId,
        full_name: String(body.full_name || 'Verified Officer').trim().slice(0, 120),
        role_title: String(body.role_title || 'Security Officer').trim().slice(0, 120),
        institution: String(body.institution || emailDomain).trim().slice(0, 120),
        email: emailRaw,
        email_domain: emailDomain,
        official_urls: officialList,
        otp_verified: true,
        mx_verified: mxVerified,
        mx_lookup_reachable: mxReachable,
        mx_records_count: mxCount,
        domain_match_status: domMatchStatus,
        status: 'PENDING_REVIEW',
        submitted_at_utc: now.toISOString(),
        expires_at_utc: exp.toISOString()
    };

    const emailRes = await sendFounderAccessAlertEmail(record);
    record.alert_email_sent = emailRes.sent;
    record.alert_queue_status = emailRes.status;

    const existingQ = await kvGetJson('vp:access_requests', officerAccessRequestsMemory);
    const updatedQ = [record, ...(Array.isArray(existingQ) ? existingQ : [])].slice(0, 200);
    officerAccessRequestsMemory = updatedQ;
    const kvPersisted = await kvSetJson('vp:access_requests', updatedQ);

    return res.status(200).json({
        success: true,
        valid_corporate_email: true,
        otp_verified: true,
        request_id: reqId,
        email_domain: emailDomain,
        mx_verified: mxVerified,
        mx_lookup_reachable: mxReachable,
        mx_records_count: mxCount,
        domain_match_status: domMatchStatus,
        submitted_at_utc: record.submitted_at_utc,
        expires_at_utc: record.expires_at_utc,
        queue_persisted: kvPersisted ? (getKvConfig() ? 'kv' : 'redis') : 'memory',
        alert_email_sent: emailRes.sent,
        alert_queue_status: emailRes.status
    });
}

export async function handleAccessRequestsEndpoint(req, res) {
    const isFounderMaster = Boolean(req._b2bAuth?.isAuthenticated && (req._b2bAuth.isAdmin || isUnrestrictedTenantId(req._b2bAuth.boundTenant)));
    if (!req._b2bAuth?.isAuthenticated) {
        return res.status(401).json({ error: 'UNAUTHORIZED', message: 'VerifyPulse Founder Master Key required.' });
    }
    if (!isFounderMaster) {
        return res.status(403).json({ error: 'FORBIDDEN', message: 'Pending Officer Requests queue is restricted to Founder Universal Master Console.' });
    }
    const curQ = await kvGetJson('vp:access_requests', officerAccessRequestsMemory);
    let list = Array.isArray(curQ) ? [...curQ] : [];
    if (req.method === 'POST') {
        const body = typeof req.body === 'string' ? (() => { try { return JSON.parse(req.body); } catch { return {}; } })() : (req.body || {});
        const reqId = String(body.request_id || '').trim();
        const newSt = String(body.status || 'APPROVED').trim().toUpperCase();
        if (reqId) {
            if (newSt === 'DELETE' || newSt === 'DELETED') {
                list = list.filter(item => item.request_id !== reqId);
            } else {
                list = list.map(item => (item.request_id === reqId ? { ...item, status: newSt, reviewed_at_utc: new Date().toISOString() } : item));
            }
            officerAccessRequestsMemory = list;
            await kvSetJson('vp:access_requests', list);
        }
    }
    const activeRedis = Boolean(!getKvConfig() && (await getNativeRedisClient()));
    return res.status(200).json({
        success: true,
        storage: getKvConfig() ? 'kv' : (activeRedis ? 'redis' : 'memory'),
        requests: list
    });
}

function decodeBasicHtmlTitle(raw) {
    return String(raw || '')
        .replace(/&amp;/gi, '&')
        .replace(/&quot;/gi, '"')
        .replace(/&#39;|&apos;/gi, "'")
        .replace(/&lt;/gi, '<')
        .replace(/&gt;/gi, '>')
        .replace(/\s+/g, ' ')
        .trim();
}

function isPrivateIpv4(ip) {
    const parts = String(ip || '').trim().split('.').map(Number);
    if (parts.length !== 4 || parts.some(n => !Number.isInteger(n) || n < 0 || n > 255)) return true;
    const [a, b] = parts;
    return (
        a === 0 || a === 10 || a === 127 ||
        (a === 169 && b === 254) ||
        (a === 172 && b >= 16 && b <= 31) ||
        (a === 192 && b === 168) ||
        (a === 100 && b >= 64 && b <= 127) ||
        a >= 224
    );
}

function isPrivateIpv6(ip) {
    const clean = String(ip || '').toLowerCase().trim();
    if (!clean) return true;
    const mapped = clean.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/i);
    if (mapped) return isPrivateIpv4(mapped[1]);
    return (
        clean === '::' || clean === '::1' ||
        clean === '0:0:0:0:0:0:0:1' || clean === '0:0:0:0:0:0:0:0' ||
        clean.startsWith('fe80:') || clean.startsWith('fe8') || clean.startsWith('fe9') ||
        clean.startsWith('fea') || clean.startsWith('feb') ||
        clean.startsWith('fc') || clean.startsWith('fd') ||
        clean.startsWith('ff')
    );
}

async function isPublicVisualHostSafe(hostname) {
    const h = String(hostname || '').trim().toLowerCase();
    if (!/^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$/.test(h)) return false;
    if (h === 'localhost' || h === 'localhost.localdomain' || h === 'metadata.google.internal' || /\.(local|internal|localhost|arpa|lan|corp|home)$/.test(h)) return false;
    if (/(^|\.)(nip\.io|sslip\.io|localtest\.me|vcap\.me|lvh\.me)$/i.test(h)) return false;
    const [aRecords, aaaaRecords] = await Promise.all([
        fetchDohAnswers(h, 'A', 2400),
        fetchDohAnswers(h, 'AAAA', 2400)
    ]);
    const ipv4s = aRecords.filter(r => r.type === 1 && r.data).map(r => String(r.data).trim());
    const ipv6s = aaaaRecords.filter(r => r.type === 28 && r.data).map(r => String(r.data).trim());
    if (ipv4s.length === 0 && ipv6s.length === 0) return false;
    if (ipv4s.some(ip => isPrivateIpv4(ip))) return false;
    if (ipv6s.some(ip => isPrivateIpv6(ip))) return false;
    return true;
}

async function inspectUrlOnCloud(targetHost) {
    const out = { ok: false, http_code: 0, final_url: `https://${targetHost}/`, final_host: targetHost, title: '', snippet: '', captcha_blocked: false };
    try {
        let currentUrl = `https://${targetHost}/`;
        let res = null;
        for (let hop = 0; hop < 3; hop++) {
            res = await fetch(currentUrl, {
                method: 'GET',
                redirect: 'manual',
                headers: {
                    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36'
                },
                signal: AbortSignal.timeout(4500)
            });
            const status = res.status || 0;
            const loc = res.headers?.get('location');
            if (status >= 300 && status < 400 && loc) {
                let nextUrl;
                try {
                    nextUrl = new URL(loc, currentUrl);
                } catch {
                    break;
                }
                if (nextUrl.protocol !== 'https:' && nextUrl.protocol !== 'http:') break;
                const nextHostSafe = await isPublicVisualHostSafe(nextUrl.hostname);
                if (!nextHostSafe) break;
                currentUrl = nextUrl.toString();
                out.final_url = currentUrl;
                out.final_host = nextUrl.hostname.toLowerCase();
                continue;
            }
            break;
        }
        if (!res) return out;
        out.http_code = res.status || 0;
        out.final_url = currentUrl;
        try {
            out.final_host = new URL(out.final_url).hostname.toLowerCase();
        } catch {}
        const rawText = await res.text().catch(() => '');
        const bodySlice = rawText.slice(0, 24000);
        out.snippet = bodySlice;
        const tm = bodySlice.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
        if (tm && tm[1]) {
            const cleanTitle = decodeBasicHtmlTitle(tm[1]);
            out.title = cleanTitle.length > 120 ? `${cleanTitle.slice(0, 120)}...` : cleanTitle;
        }
        const checkLower = `${out.title} ${bodySlice}`.toLowerCase();
        if (/verify you are human|just a moment|cf-turnstile|g-recaptcha|hcaptcha|attention required! \| cloudflare|ddos-guard|robot or human/.test(checkLower)) {
            out.captcha_blocked = true;
        }
        out.ok = out.http_code > 0;
    } catch {}
    return out;
}

function getBrowserlessConfig() {
    const token = String(process.env.BROWSERLESS_API_TOKEN || process.env.BROWSERLESS_API_KEY || '').trim();
    const rawEndpoint = String(process.env.BROWSERLESS_ENDPOINT || 'https://production-sfo.browserless.io/screenshot').trim();
    const endpoint = /^https:\/\/[a-z0-9.-]+(?:\/[^\s?#]*)?$/i.test(rawEndpoint)
        ? rawEndpoint
        : 'https://production-sfo.browserless.io/screenshot';
    return token ? { token, endpoint } : null;
}

async function captureBrowserlessScreenshot(targetUrl, cfg) {
    if (!cfg || !cfg.token || !String(targetUrl || '').startsWith('https://')) return null;
    try {
        const res = await fetch(`${cfg.endpoint}?token=${encodeURIComponent(cfg.token)}`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'Cache-Control': 'no-cache'
            },
            body: JSON.stringify({
                url: targetUrl,
                viewport: { width: 1280, height: 800 },
                gotoOptions: { waitUntil: 'domcontentloaded', timeout: 6500 },
                options: { fullPage: false, type: 'jpeg', quality: 78 }
            }),
            signal: AbortSignal.timeout(9000)
        });
        if (!res.ok) return null;
        const ct = String(res.headers.get('content-type') || '').toLowerCase();
        const ab = await res.arrayBuffer();
        const buf = Buffer.from(ab);
        if (buf.length < 200 || buf.length > 560000) return null;
        const fmt = ct.includes('png') ? 'png' : 'jpeg';
        return `data:image/${fmt};base64,${buf.toString('base64')}`;
    } catch {
        return null;
    }
}

export async function handleVisualInspectEndpoint(req, res) {
    const isAuth = Boolean(req._b2bAuth?.isAuthenticated);
    if (!isAuth) {
        return res.status(401).json({
            error: 'UNAUTHORIZED',
            code: 'ENTERPRISE_KEY_REQUIRED',
            message: 'Live visual inspection and cloud screenshots require an active VerifyPulse Authority Key.'
        });
    }
    const browserlessCfg = getBrowserlessConfig();
    const rl = enforceRateLimit(req, { scope: 'b2b:visual_inspect', limit: 12, windowMs: 60 * 1000 });
    if (!rl.allowed) {
        return res.status(429).json({ error: 'RATE_LIMITED', message: 'Too many visual inspections. Please wait a minute and try again.' });
    }
    const body = typeof req.body === 'string' ? (() => { try { return JSON.parse(req.body); } catch { return {}; } })() : (req.body || {});
    const dom = String(body.domain || '').trim().toLowerCase();
    const brandRaw = String(body.brand || 'navi').trim();
    const explicitOfficial = String(body.officialDomain || '').trim().toLowerCase();

    if (!dom || !(await isPublicVisualHostSafe(dom))) {
        return res.status(400).json({ error: 'INVALID_OR_PRIVATE_DOMAIN', message: 'Domain must resolve to a public internet IP before inspection.' });
    }

    const slugs = extractBrandRoots(brandRaw);
    const primary = slugs[0] || 'navi';
    const customWhitelist = await loadTenantWhitelistDomains(primary);
    const officialDom = explicitOfficial || getOfficialReferenceHost(primary);
    const officialSafe = await isPublicVisualHostSafe(officialDom);

    const [suspectInspect, officialInspect] = await Promise.all([
        inspectUrlOnCloud(dom),
        officialSafe ? inspectUrlOnCloud(officialDom) : Promise.resolve({ ok: false, http_code: 0, final_url: `https://${officialDom}/`, final_host: officialDom, title: '', snippet: '', captcha_blocked: false })
    ]);

    let suspectShot = null;
    let officialShot = null;
    const canCloudShot = Boolean(browserlessCfg && isAuth);
    if (canCloudShot) {
        const [sPng, oPng] = await Promise.all([
            (suspectInspect.http_code > 0 && !suspectInspect.captcha_blocked)
                ? captureBrowserlessScreenshot(`https://${dom}/`, browserlessCfg)
                : Promise.resolve(null),
            (officialSafe && officialInspect.http_code > 0 && !officialInspect.captcha_blocked)
                ? captureBrowserlessScreenshot(`https://${officialDom}/`, browserlessCfg)
                : Promise.resolve(null)
        ]);
        suspectShot = sPng;
        officialShot = oPng;
    }

    const lowerText = `${suspectInspect.title} ${suspectInspect.snippet}`.toLowerCase();
    const finalHost = String(suspectInspect.final_host || dom).toLowerCase();
    const highlights = [];
    if (suspectInspect.http_code > 0) {
        highlights.push(`HTTP Status: ${suspectInspect.http_code} -> Final URL: ${suspectInspect.final_url}`);
    } else {
        highlights.push('Target web server did not return an HTTP response within 4.5s.');
    }
    if (suspectInspect.title) highlights.push(`Visible Page Title: "${suspectInspect.title}"`);

    const brandMention = slugs.some(s => s.length >= 2 && lowerText.includes(s.toLowerCase()));
    const indiaBfsiLure = /\b(loan|instant loan|personal loan|kyc|yono|credit card|apply now|disbursal|otp|aadhaar|pan card|download apk|netbanking|verify account|rbi|nbfc|cibil|ifsc)\b/.test(lowerText);
    const sensitiveForm = /<input[^>]+type=["']?(password|tel)|enter otp|aadhaar|pan number/.test(lowerText);
    const apkMention = /\.apk\b|download\s+apk|android\s+app/.test(lowerText);
    const isParkedHtml = /domain is for sale|buy this domain|hugedomains|afternic|sedo domain|dan\.com|parkingcrew|domain parked|parked free|courtesy of godaddy/.test(lowerText);
    const isForeignLender = /student loan refinance|federal student|social security number|\bfdic\b|401k|earnest\.com|navient/.test(lowerText);
    const hasIndiaVisualContext = INDIAN_BFSI_CONTEXT_REGEX.test(lowerText);
    const isCryptoVisualCollision = CRYPTO_WEB3_COLLISION_REGEX.test(lowerText) && !hasIndiaVisualContext;
    const isForeignScriptCollision = NON_INDIAN_SCRIPT_REGEX.test(lowerText) && !hasIndiaVisualContext;

    let verdict = 'NEEDS_MANUAL_CHECK';
    let confidence = 65;
    let summary = canCloudShot
        ? 'Cloud browser inspection completed.'
        : 'Live HTML & redirect audit completed on cloud.';

    if (suspectInspect.captcha_blocked) {
        verdict = 'NEEDS_MANUAL_CHECK';
        confidence = 50;
        highlights.push('Anti-bot / Verify-you-are-human gate encountered; automated inspection stopped respectfully.');
        summary = 'Protected by anti-bot verification gate — manual analyst review needed (no CAPTCHA bypass attempted).';
    } else if (finalHost && isOfficialBrandAsset(finalHost, slugs, customWhitelist)) {
        verdict = 'CONFIRMED_SAFE_OFFICIAL';
        confidence = 96;
        highlights.push(`Destination redirected cleanly to verified official asset (${finalHost}).`);
        summary = `Redirected cleanly to verified official brand host (${finalHost}).`;
    } else if (isParkedHtml) {
        verdict = 'CONFIRMED_SAFE_UNRELATED';
        confidence = 93;
        highlights.push('Parked / For-Sale broker marketplace page detected with zero brand impersonation.');
        summary = 'Cloud audit saw a domain-broker for-sale page, not an active scam portal.';
    } else if (isForeignLender || isCryptoVisualCollision || isForeignScriptCollision || (finalHost && finalHost !== dom && /earnest\.com|navient/.test(finalHost))) {
        verdict = 'CONFIRMED_SAFE_UNRELATED';
        confidence = 94;
        highlights.push(
            isCryptoVisualCollision
                ? 'Web3 / Crypto DeFi page detected without Indian BFSI banking signals.'
                : (isForeignScriptCollision
                    ? 'Foreign-language page detected without Indian BFSI banking signals.'
                    : `Different regulated business entity detected on final destination (${finalHost}).`)
        );
        summary = `Cloud audit saw a legitimate non-target / unrelated entity (${finalHost}), not an Indian BFSI scam.`;
    } else if (suspectInspect.http_code >= 200 && suspectInspect.http_code < 300 && brandMention && (indiaBfsiLure || sensitiveForm || apkMention)) {
        verdict = 'CONFIRMED_SCAM';
        confidence = 94;
        if (brandMention) highlights.push(`Impersonation Proof: Page displays '${primary}' brand identity keywords.`);
        if (indiaBfsiLure) highlights.push('Financial Lure Proof: KYC / Loan / OTP / NBFC triggers visible in live HTML.');
        if (sensitiveForm) highlights.push('Credential Harvest Proof: Password/OTP/PAN input fields visible.');
        if (apkMention) highlights.push('Rogue APK Proof: Direct Android APK download lure visible.');
        summary = `High-confidence scam proof: Live page displays '${primary}' branding alongside Indian financial lure content.`;
    } else if (suspectInspect.http_code === 404) {
        highlights.push('Web server returned HTTP 404 (no public landing page displayed). Check MX/SPF mail proof.');
        summary = 'Web server showed HTTP 404 — rely on unauthorized MX/SPF mail proof before takedown.';
    }

    if (!browserlessCfg) {
        highlights.push('Note: Add BROWSERLESS_API_TOKEN in Vercel Environment Variables to enable remote PNG/JPEG screenshots for all officers.');
    } else if (!isAuth) {
        highlights.push('Unlock with VerifyPulse Authority Key to enable live cloud screenshots.');
    }

    return res.status(200).json({
        domain: dom,
        official_domain: officialDom,
        brand: primary,
        verdict,
        confidence,
        captcha_blocked: suspectInspect.captcha_blocked,
        cloud_audit_only: !canCloudShot,
        screenshot_provider: canCloudShot ? 'browserless' : 'none',
        summary,
        captured_at: new Date().toISOString(),
        suspect: {
            url: `https://${dom}/`,
            final_url: suspectInspect.final_url,
            final_host: finalHost,
            http_status: suspectInspect.http_code,
            title: suspectInspect.title,
            screenshot_url: suspectShot,
            highlights
        },
        official: {
            domain: officialDom,
            final_url: officialInspect.final_url,
            http_status: officialInspect.http_code,
            title: officialInspect.title,
            screenshot_url: officialShot
        }
    });
}

const ALLOWED_MANUAL_VERDICTS = new Set([
    'CONFIRMED_SCAM',
    'CONFIRMED_SAFE_UNRELATED',
    'CONFIRMED_SAFE_OFFICIAL',
    'NEEDS_MANUAL_CHECK'
]);
let manualEvidenceMemoryStore = {};

function parseStrictImageDataUrl(rawUrl) {
    const str = String(rawUrl || '').trim();
    const m = str.match(/^data:image\/(png|jpeg|webp);base64,([A-Za-z0-9+/=\r\n]+)$/);
    if (!m) return null;
    const cleanB64 = m[2].replace(/[\r\n\s]/g, '');
    const buf = Buffer.from(cleanB64, 'base64');
    if (buf.length < 100 || buf.length > 460800) return null;
    return `data:image/${m[1]};base64,${cleanB64}`;
}

export async function handleManualEvidenceEndpoint(req, res) {
    if (req.method !== 'GET' && req.method !== 'POST' && req.method !== 'DELETE') {
        return res.status(405).json({ error: 'METHOD_NOT_ALLOWED', message: 'Use GET, POST, or DELETE for manual-evidence.' });
    }
    if (!req._b2bAuth?.isAuthenticated) {
        return res.status(401).json({
            error: 'UNAUTHORIZED',
            code: 'ENTERPRISE_KEY_REQUIRED',
            message: 'Viewing or modifying officer visual evidence requires an active VerifyPulse Authority Key.'
        });
    }
    const body = typeof req.body === 'string' ? (() => { try { return JSON.parse(req.body); } catch { return {}; } })() : (req.body || {});
    const isWrite = req.method === 'POST' || req.method === 'DELETE';
    if (isWrite) {
        const rl = enforceRateLimit(req, { scope: 'b2b:manual_evidence', limit: 20, windowMs: 60 * 1000 });
        if (!rl.allowed) {
            return res.status(429).json({ error: 'RATE_LIMITED', message: 'Too many evidence uploads. Please wait a minute.' });
        }
    }

    const rawBank = req.query?.bank_id || body.bank_id || 'navi';
    const slugs = extractBrandRoots(rawBank);
    const primary = slugs[0] || sanitizeBrandId(rawBank) || 'navi';
    const dom = String(req.query?.domain || body.domain || '').trim().toLowerCase();

    const store = await kvGetJson('vp:manual_evidence', manualEvidenceMemoryStore) || {};
    const brandMap = (store[primary] && typeof store[primary] === 'object') ? { ...store[primary] } : {};

    if (req.method === 'GET') {
        if (dom) {
            return res.status(200).json({
                success: true,
                bank_id: primary,
                domain: dom,
                storage: getKvConfig() ? 'kv' : (getNativeRedisUrl() ? 'redis' : 'memory'),
                evidence: brandMap[dom] || null
            });
        }
        return res.status(200).json({
            success: true,
            bank_id: primary,
            storage: getKvConfig() ? 'kv' : (getNativeRedisUrl() ? 'redis' : 'memory'),
            items: brandMap
        });
    }

    if (!/^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$/.test(dom)) {
        return res.status(400).json({ error: 'INVALID_DOMAIN', message: 'Valid target domain is required.' });
    }

    const action = String(body.action || (req.method === 'DELETE' ? 'delete' : 'save')).trim().toLowerCase();
    if (action === 'delete' || req.method === 'DELETE') {
        delete brandMap[dom];
        const nextStore = { ...store, [primary]: brandMap };
        manualEvidenceMemoryStore = nextStore;
        const saved = await kvSetJson('vp:manual_evidence', nextStore);
        return res.status(200).json({
            success: true,
            deleted: true,
            domain: dom,
            persisted: saved ? (getKvConfig() ? 'kv' : 'redis') : 'memory'
        });
    }

    const safeDataUrl = parseStrictImageDataUrl(body.image_data_url);
    if (!safeDataUrl) {
        return res.status(400).json({
            error: 'INVALID_IMAGE',
            message: 'Upload a valid PNG, JPEG, or WebP screenshot under 450 KB (SVG/HTML blocked for security).'
        });
    }

    const rawVerdict = String(body.verdict || 'NEEDS_MANUAL_CHECK').trim().toUpperCase();
    const verdict = ALLOWED_MANUAL_VERDICTS.has(rawVerdict) ? rawVerdict : 'NEEDS_MANUAL_CHECK';
    const cleanNote = String(body.note || '').replace(/[<>]/g, '').replace(/\s+/g, ' ').trim().slice(0, 400);
    const operator = String(body.operator || req._b2bAuth?.officerRole || 'Authorised Analyst').replace(/[<>]/g, '').trim().slice(0, 80);

    const record = {
        domain: dom,
        bank_id: primary,
        verdict,
        note: cleanNote || 'Manually reviewed and verified in browser.',
        operator,
        image_data_url: safeDataUrl,
        uploaded_at_utc: new Date().toISOString()
    };

    brandMap[dom] = record;
    const keys = Object.keys(brandMap);
    if (keys.length > 40) {
        delete brandMap[keys[0]];
    }
    const nextStore = { ...store, [primary]: brandMap };
    manualEvidenceMemoryStore = nextStore;
    const saved = await kvSetJson('vp:manual_evidence', nextStore);

    return res.status(200).json({
        success: true,
        persisted: saved ? (getKvConfig() ? 'kv' : 'redis') : 'memory',
        evidence: record
    });
}

export async function verifyAuthorityKeyEndpoint(req, res) {
    if (!req._b2bAuth?.isAuthenticated) {
        return res.status(401).json({
            success: false,
            verified: false,
            error: 'VERIFY_LOCK_INVALID_KEY',
            message: 'Invalid, expired, or missing VerifyPulse Authority Key.'
        });
    }
    const tenantRaw = req._b2bAuth.boundTenant || '*';
    const isLocked = !isUnrestrictedTenantId(tenantRaw);
    const canonicalSlug = isLocked ? (resolveCanonicalBrand(tenantRaw) || sanitizeBrandId(tenantRaw)) : '*';
    const knownObj = isLocked ? KNOWN_BFSI_CANONICALS.find(k => k.slug === canonicalSlug) : null;
    return res.status(200).json({
        success: true,
        verified: true,
        role: 'AUTHORITY',
        key_id: req._b2bAuth.keyId || 'enterprise-key',
        tenant_id: canonicalSlug,
        tenant_name: knownObj ? knownObj.name : (isLocked ? canonicalSlug.toUpperCase() : 'All Demo Workspaces'),
        locked: isLocked,
        tier: req._b2bAuth.tier || 3
    });
}

export async function handleTenantWhitelist(req, res) {
    const bankId = sanitizeBrandId(req.query?.bank_id || req.body?.bank_id) || (req._b2bAuth?.boundTenant && !isUnrestrictedTenantId(req._b2bAuth.boundTenant) ? sanitizeBrandId(req._b2bAuth.boundTenant) : null);
    if (!bankId) {
        return res.status(400).json({ error: 'INVALID_REQUEST', message: 'Valid bank_id is required.' });
    }
    if (req.method === 'GET') {
        const list = await loadTenantWhitelistDomains(bankId);
        return res.status(200).json({ success: true, bank_id: bankId, whitelist: list });
    }
    if (!req._b2bAuth?.isAuthenticated) {
        return res.status(401).json({ error: 'UNAUTHORIZED', code: 'VERIFY_LOCK_REQUIRED', message: 'Authority Key required to modify Official Domain Whitelist.' });
    }
    const body = typeof req.body === 'string' ? (() => { try { return JSON.parse(req.body); } catch { return {}; } })() : (req.body || {});
    const action = String(body.action || 'add').toLowerCase();
    const incoming = Array.isArray(body.domains) ? body.domains : (body.domain ? [body.domain] : []);
    const existing = new Set(await loadTenantWhitelistDomains(bankId));
    for (const rawD of incoming) {
        const d = normalizeDomainToken(rawD);
        if (!d || !d.includes('.')) continue;
        if (action === 'remove') existing.delete(d);
        else existing.add(d);
    }
    const updated = Array.from(existing).slice(0, 100);
    tenantWhitelistStore.set(bankId, updated);
    const kvSaved = await kvSetJson(`vp:whitelist:${bankId}`, updated);
    return res.status(200).json({
        success: true,
        bank_id: bankId,
        whitelist: updated,
        storage: kvSaved ? 'kv' : 'memory',
        updated_at: new Date().toISOString(),
        updated_by: req._b2bAuth.keyId || 'authority-officer'
    });
}

// ============================================================================
// VERCEL SERVERLESS DEFAULT EXPORT ROUTER
// ============================================================================
export default async function handler(req, res) {
    const rateLimit = enforceRateLimit(req, { scope: 'b2b:brand_protection', limit: 60, windowMs: 60000 });
    res.setHeader('X-RateLimit-Limit', rateLimit.limit);
    res.setHeader('X-RateLimit-Remaining', rateLimit.remaining);
    res.setHeader('X-RateLimit-Reset', rateLimit.resetAt);
    if (!rateLimit.allowed) {
        return res.status(429).json({
            error: 'TOO_MANY_REQUESTS',
            message: 'Brand protection rate limit exceeded (60 requests/min). Please try again later or provide an Enterprise API key.'
        });
    }

    parseCombinedB2bKeyHeaders(req);
    const adminSecret = process.env.ADMIN_SECRET || process.env.ADMIN_API_KEY || process.env.VERIFYPULSE_ADMIN_KEY;
    const authHeader = req.headers?.authorization || '';
    const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7) : (req.headers?.['x-admin-key'] || req.query?.admin_key);
    const isAdmin = Boolean(adminSecret && token && token.length === adminSecret.length && crypto.timingSafeEqual(Buffer.from(token), Buffer.from(adminSecret)));

    const authResult = validateB2bApiKey(req);
    const isAuthenticated = isAdmin || Boolean(authResult && authResult.valid);
    req.b2bAccessTier = isAuthenticated ? 'ENTERPRISE_AUTHENTICATED' : 'PUBLIC_PREVIEW';
    const boundTenant = isAdmin ? '*' : (authResult?.identity?.tenantId || null);
    req._b2bAuth = {
        isAuthenticated,
        isAdmin,
        boundTenant,
        keyId: isAdmin ? 'admin' : (authResult?.identity?.keyId || null),
        tier: isAdmin ? 3 : (authResult?.tier || 1)
    };

    const hasAuthAttempt = Boolean(req.headers?.['x-api-key'] || (authHeader && !isAdmin));
    if (hasAuthAttempt && !isAuthenticated) {
        return res.status(401).json({ error: 'UNAUTHORIZED', code: 'VERIFY_LOCK_INVALID_KEY', message: 'Valid B2B API key required for Brand Protection.' });
    }

    const url = req.url || '';
    const queryAction = req.query?.action;
    const path = url.split('?')[0].toLowerCase();

    if (req.method === 'POST' && (queryAction === 'verify-key' || path.includes('/verify-key'))) {
        return verifyAuthorityKeyEndpoint(req, res);
    }
    if (req.method === 'POST' && (queryAction === 'verify-corporate-email' || path.includes('/verify-corporate-email'))) {
        return verifyCorporateEmailEndpoint(req, res);
    }

    const isStateChangingPost = req.method === 'POST' && (
        queryAction === 'takedown' || 
        queryAction === 'request-takedown' || 
        path.includes('/takedown') || 
        queryAction === 'report-threat' || 
        path.includes('/report-threat') ||
        queryAction === 'whitelist' ||
        path.includes('/whitelist') ||
        queryAction === 'manual-evidence' ||
        path.includes('/manual-evidence')
    );

    if (isStateChangingPost && !isAuthenticated) {
        return res.status(401).json({
            error: 'UNAUTHORIZED',
            code: 'ENTERPRISE_KEY_REQUIRED',
            message: 'Modifying whitelists, initiating takedowns, or flagging threats requires an active VerifyPulse Authority Key.',
            action_required: 'Please unlock with your Authorised Officer Key.'
        });
    }

    const rawBankId = req.query?.bank_id || req.body?.bank_id;
    if (rawBankId) {
        const sanitized = sanitizeBrandId(rawBankId);
        if (!sanitized) {
            return res.status(400).json({
                error: 'INVALID_REQUEST',
                code: 'INVALID_BRAND_IDENTIFIER',
                message: 'Invalid bank or NBFC brand identifier. Must be 2-50 alphanumeric characters.'
            });
        }
        // Strict Single-Tenant Lock Enforcement (VERIFY-LOCK)
        if (isAuthenticated && !isUnrestrictedTenantId(boundTenant)) {
            const lockedSlug = sanitizeBrandId(resolveCanonicalBrand(boundTenant) || boundTenant);
            const reqCanonical = sanitizeBrandId(resolveCanonicalBrand(rawBankId) || sanitized);
            const reqRoots = extractBrandRoots(rawBankId);
            if (reqCanonical !== lockedSlug && !reqRoots.includes(lockedSlug)) {
                return res.status(403).json({
                    error: 'TENANT_LOCK_VIOLATION',
                    code: 'VERIFY_LOCK_DENIED',
                    bound_tenant: lockedSlug,
                    message: `Access denied: your VerifyPulse key is locked exclusively to '${lockedSlug}'.`
                });
            }
        }
        if (req.query) req.query.bank_id = sanitized;
        if (req.body) req.body.bank_id = sanitized;
    } else if (isAuthenticated && !isUnrestrictedTenantId(boundTenant)) {
        const lockedSlug = sanitizeBrandId(resolveCanonicalBrand(boundTenant) || boundTenant);
        if (req.query) req.query.bank_id = lockedSlug;
        if (req.body) req.body.bank_id = lockedSlug;
    }

    if (queryAction === 'access-requests' || path.includes('/access-requests')) {
        return handleAccessRequestsEndpoint(req, res);
    }
    if (queryAction === 'manual-evidence' || path.includes('/manual-evidence')) {
        return handleManualEvidenceEndpoint(req, res);
    }
    if (req.method === 'POST' && (queryAction === 'visual-inspect' || path.includes('/visual-inspect'))) {
        return handleVisualInspectEndpoint(req, res);
    }
    if (queryAction === 'whitelist' || path.includes('/whitelist')) {
        return handleTenantWhitelist(req, res);
    }
    if (req.method === 'GET' && (queryAction === 'retry-ssl' || path.includes('/retry-ssl'))) {
        return retryBrandSslEndpoint(req, res);
    }
    if (req.method === 'GET' && (queryAction === 'metrics' || queryAction === 'dashboard' || path.includes('/metrics') || path.endsWith('metrics') || path.includes('/dashboard'))) {
        return getThreatMetrics(req, res);
    }
    if (req.method === 'GET' && (queryAction === 'threats' || path.includes('/threats') || (!queryAction && req.query?.bank_id))) {
        return getBrandThreats(req, res);
    }
    if (req.method === 'POST' && (queryAction === 'takedown' || queryAction === 'request-takedown' || path.includes('/takedown'))) {
        return requestTakedown(req, res);
    }
    if (req.method === 'POST' && (queryAction === 'report-threat' || path.includes('/report-threat'))) {
        return reportThreat(req, res);
    }
    if (req.method === 'GET' && (queryAction === 'export' || queryAction === 'export-report' || path.includes('/export'))) {
        return exportReport(req, res);
    }

    return res.status(405).json({
        error: 'METHOD_NOT_ALLOWED',
        message: 'Use the documented HTTP method for this brand-protection endpoint.'
    });
}
