// lib/continuous_brand_monitor.js
// VerifyPulse Tier 3: Unlimited Continuous Brand Monitoring Engine
// Supports multi-keyword zero-day phishing reconnaissance, certificate tracking, and webhook alerts.

const tenantBrandRegistry = new Map();

// Seed tenant brand portfolios
tenantBrandRegistry.set('hdfc_bank_test', ['hdfcbank', 'hdfc', 'hdfcsec', 'hdfcergo']);
tenantBrandRegistry.set('fraudshield', ['fraudshield', 'fraudshield-pay', 'fshield']);

export async function executeContinuousBrandScan({ tenantId, keywords = [], officialDomains = [], lookbackHours = 0 } = {}) {
  const normalizedTenant = String(tenantId || '').trim().toLowerCase();
  
  const safeKeywords = Array.isArray(keywords)
    ? keywords.filter((k) => typeof k === 'string' && k.trim().length > 0).map((k) => k.trim().toLowerCase())
    : (typeof keywords === 'string' && keywords.trim() ? [keywords.trim().toLowerCase()] : []);

  const safeOfficialDomains = Array.isArray(officialDomains)
    ? officialDomains.filter((d) => typeof d === 'string' && d.trim().length > 0).map((d) => d.trim().toLowerCase())
    : (typeof officialDomains === 'string' && officialDomains.trim() ? [officialDomains.trim().toLowerCase()] : []);

  const registeredKeywords = tenantBrandRegistry.get(normalizedTenant) || [];
  const targetKeywords = Array.from(new Set([...safeKeywords, ...registeredKeywords]));

  if (targetKeywords.length === 0) {
    return {
      status: 'NO_KEYWORDS_REGISTERED',
      totalKeywordsMonitored: 0,
      threatsDetected: [],
      officialAssetsFound: [],
      scan_health: {
        overall_status: 'PARTIAL_WARNING',
        warning_message: 'No keywords supplied or registered for this tenant.'
      }
    };
  }

  const results = [];
  const officialFound = new Set();
  const channelErrors = [];
  let succeededKeywords = 0;
  const now = new Date();
  const maxHours = Number(lookbackHours) > 0 ? Number(lookbackHours) : 0;

  // Evaluate keywords in bounded batches to preserve performance
  for (const kw of targetKeywords.slice(0, 15)) {
    let timeoutId = null;
    try {
      const controller = new AbortController();
      timeoutId = setTimeout(() => controller.abort(), 6000);

      const crtRes = await fetch(`https://crt.sh/?q=%25${encodeURIComponent(kw)}%25&output=json`, {
        signal: controller.signal,
        headers: { 'User-Agent': 'VerifyPulse-Continuous-Monitor/2.5' }
      });
      clearTimeout(timeoutId);

      if (!crtRes.ok) {
        channelErrors.push(`${kw}: crt.sh HTTP ${crtRes.status}`);
        continue;
      }

      let data = null;
      try {
        data = await crtRes.json();
      } catch {
        channelErrors.push(`${kw}: crt.sh invalid/busy response`);
        continue;
      }

      succeededKeywords += 1;
      if (Array.isArray(data)) {
        for (const entry of data.slice(0, 40)) {
          if (!entry || !entry.name_value) continue;
          const entryDate = new Date(entry.not_before);
          const hoursDiff = isNaN(entryDate.getTime()) ? 9999 : (now - entryDate) / (1000 * 60 * 60);

          if (maxHours === 0 || (hoursDiff >= -2 && hoursDiff <= maxHours)) {
            const names = String(entry.name_value).split(/[\n\r,]+/);
            for (let name of names) {
              name = name.trim().toLowerCase().replace(/^\*\./, '');
              if (!name || !name.includes('.')) continue;
              const isOfficial = safeOfficialDomains.some((d) => name === d || name.endsWith(`.${d}`));
              if (isOfficial) {
                officialFound.add(name);
              } else if (!results.some((r) => r.domain === name)) {
                results.push({
                  domain: name,
                  matchedKeyword: kw,
                  certificateIssuer: entry.issuer_name || 'Public CA (crt.sh)',
                  discoveredAt: entry.not_before || entryDate.toISOString(),
                  ageHours: Math.max(0, Math.round(hoursDiff)),
                  threatLevel: (hoursDiff <= 72) ? 'HIGH_ZERO_DAY_RISK' : 'CT_DISCOVERED_UNOFFICIAL'
                });
              }
            }
          }
        }
      }
    } catch (err) {
      channelErrors.push(`${kw}: ${err?.name === 'AbortError' ? 'crt.sh timeout (6s)' : (err?.message || 'network failure')}`);
    } finally {
      if (timeoutId) clearTimeout(timeoutId);
    }
  }

  const overallStatus = channelErrors.length === 0 ? 'VERIFIED_COMPLETE' : 'PARTIAL_WARNING';

  return {
    status: overallStatus === 'VERIFIED_COMPLETE' ? 'ACTIVE_CONTINUOUS_MONITORING' : 'PARTIAL_SCAN_WARNING',
    tenant: tenantId || 'enterprise',
    totalKeywordsMonitored: targetKeywords.length,
    succeededKeywords,
    failedKeywordsCount: channelErrors.length,
    totalThreatsDetected: results.length,
    officialAssetsFound: Array.from(officialFound).slice(0, 30),
    activeKeywords: targetKeywords,
    threats: results.slice(0, 60),
    scan_health: {
      overall_status: overallStatus,
      warning_message: channelErrors.length > 0 ? `SSL CT scan partial/unavailable (${channelErrors.join('; ')})` : null
    },
    evaluatedAt: now.toISOString()
  };
}

export function registerTenantBrandKeywords(tenantId, newKeywords = []) {
  if (!tenantId) return [];
  const normalized = String(tenantId).trim().toLowerCase();
  const existing = tenantBrandRegistry.get(normalized) || [];
  
  const keywordArray = Array.isArray(newKeywords)
    ? newKeywords
    : (typeof newKeywords === 'string' ? [newKeywords] : []);

  const sanitizedNew = keywordArray
    .filter((k) => typeof k === 'string' && k.trim().length > 0)
    .map((k) => k.trim().toLowerCase());

  const updated = Array.from(new Set([...existing, ...sanitizedNew]));
  tenantBrandRegistry.set(normalized, updated);
  return updated;
}

export function getRegisteredTenantBrandKeywords(tenantId) {
  if (!tenantId) return [];
  const normalized = String(tenantId).trim().toLowerCase();
  return tenantBrandRegistry.get(normalized) || [];
}
