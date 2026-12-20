// Isolated local Node.js B2B Staging Server for /radar-lab-staging.html
// Connects ONLY B2B RADAR & Brand Monitoring endpoints (no B2C endpoints).

import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import brandProtectionHandler from '../api/brand_protection_api.js';
import zeroDayHandler from '../api/zeroday.js';
import takedownHandler from '../api/takedown.js';
import statusHandler from '../api/status.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');
const PORT = Number(process.env.PORT || 4173);

const MIME_TYPES = {
    '.html': 'text/html; charset=utf-8',
    '.js': 'application/javascript; charset=utf-8',
    '.css': 'text/css; charset=utf-8',
    '.json': 'application/json; charset=utf-8',
    '.png': 'image/png',
    '.jpg': 'image/jpeg',
    '.webp': 'image/webp',
    '.svg': 'image/svg+xml',
    '.ttf': 'font/ttf'
};

function enhanceRes(res) {
    res.status = (code) => { res.statusCode = code; return res; };
    res.json = (payload) => {
        if (!res.headersSent) res.setHeader('Content-Type', 'application/json; charset=utf-8');
        res.end(JSON.stringify(payload));
        return res;
    };
    res.send = (body) => { res.end(body); return res; };
    return res;
}

function readBody(req) {
    return new Promise((resolve) => {
        const chunks = [];
        req.on('data', (c) => chunks.push(c));
        req.on('end', () => {
            const raw = Buffer.concat(chunks).toString('utf8');
            if (!raw) return resolve(undefined);
            try { return resolve(JSON.parse(raw)); } catch { return resolve(raw); }
        });
    });
}

const server = http.createServer(async (req, res) => {
    const parsed = new URL(req.url || '/', `http://127.0.0.1:${PORT}`);
    const pathname = parsed.pathname;
    req.query = Object.fromEntries(parsed.searchParams.entries());
    enhanceRes(res);

    if (pathname === '/' || pathname === '/radar-lab-staging') {
        res.statusCode = 302;
        res.setHeader('Location', '/radar-lab-staging.html');
        return res.end();
    }

    if (pathname.startsWith('/api/brand-protection/')) {
        if (pathname.endsWith('/dashboard')) req.query.action = 'dashboard';
        else if (pathname.endsWith('/threats')) req.query.action = 'threats';
        else if (pathname.endsWith('/report-threat')) req.query.action = 'report-threat';
        else if (pathname.endsWith('/request-takedown')) req.query.action = 'request-takedown';
        else if (pathname.endsWith('/export-report')) req.query.action = 'export-report';
        else if (pathname.endsWith('/verify-key')) req.query.action = 'verify-key';
        else if (pathname.endsWith('/verify-corporate-email')) req.query.action = 'verify-corporate-email';
        else if (pathname.endsWith('/retry-ssl')) req.query.action = 'retry-ssl';
        else if (pathname.endsWith('/whitelist')) req.query.action = 'whitelist';
        if (req.method === 'POST') req.body = await readBody(req);
        return brandProtectionHandler(req, res);
    }

    if (pathname === '/api/zeroday' && req.method === 'POST') {
        req.body = await readBody(req);
        return zeroDayHandler(req, res);
    }

    if (pathname === '/api/takedown' && req.method === 'POST') {
        req.body = await readBody(req);
        return takedownHandler(req, res);
    }

    if (pathname === '/api/status') {
        return statusHandler(req, res);
    }

    const safeRel = path.normalize(pathname).replace(/^(\.\.(\/|\\|$))+/, '');
    const filePath = path.join(ROOT_DIR, safeRel);
    if (!filePath.startsWith(ROOT_DIR) || !fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
        res.statusCode = 404;
        return res.end('Not found');
    }

    const ext = path.extname(filePath).toLowerCase();
    res.setHeader('Content-Type', MIME_TYPES[ext] || 'application/octet-stream');
    fs.createReadStream(filePath).pipe(res);
});

server.listen(PORT, '127.0.0.1', () => {
    console.log(`[VerifyPulse B2B RADAR Staging] Listening on http://127.0.0.1:${PORT}/radar-lab-staging.html`);
});
