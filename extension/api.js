import { isTrustedLoopbackUrl } from "./threat-intel.mjs";
import diagnostic from "./diagnostics.mjs";
import { sanitizeUrlForAnalysis } from "./url-privacy.mjs";
import { authenticatedFetch, getExtensionSession } from "./auth.mjs";

const DEFAULT_API_URL = "https://spot-the-fake-two.vercel.app";
const LEGACY_DEFAULT_API_URL = "http://127.0.0.1:8000";
const ALLOWED_BRAND_CLAIMS = new Set(["paypal", "amazon", "microsoft", "apple", "google", "facebook", "instagram", "linkedin", "netflix"]);
const reportedOutcomes = new Set();
const pendingOutcomes = new Map();
let cacheSyncQueue = Promise.resolve();

function loopbackResult(url, signals) {
    return {
        url,
        allowed: true,
        risk_score: 0,
        risk_level: "LOW",
        risk_points: 0,
        phishing_probability: 0,
        legitimate_probability: 1,
        reasons: ["Local loopback destinations are excluded from remote phishing analysis."],
        features: {},
        domain_intelligence: { domain: "localhost", registration_available: false, domain_age_days: null, domain_age_risk: "UNKNOWN", lookup_error: "Loopback; lookup skipped." },
        ...(signals ? { page_analysis: signals } : {})
    };
}

async function getAPIUrl() {
    const stored = await chrome.storage.sync.get(["spotFakeApiUrl", "spotFakeApiUrlCustom"]);
    const migrateOldDefault = stored.spotFakeApiUrl === LEGACY_DEFAULT_API_URL && stored.spotFakeApiUrlCustom !== true;
    const configured = !stored.spotFakeApiUrl || migrateOldDefault
        ? DEFAULT_API_URL
        : stored.spotFakeApiUrl;
    if (migrateOldDefault) {
        await chrome.storage.sync.set({ spotFakeApiUrl: DEFAULT_API_URL, spotFakeApiUrlCustom: false });
    }

    try {
        const parsed = new URL(configured);
        const localHost = ["localhost", "127.0.0.1", "[::1]"].includes(parsed.hostname);
        if (!(["http:", "https:"].includes(parsed.protocol) &&
            (parsed.protocol === "https:" || localHost))) throw new Error();
        return parsed.origin;
    } catch {
        throw new Error("The configured API URL must use HTTP or HTTPS.");
    }
}

async function postJSON(path, body, source, { omitUrlDiagnostics = false } = {}) {
    const apiUrl = await getAPIUrl();
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 20000);
    let result;
    try {
        await diagnostic("analysis_submitted", { endpoint: path, ...(omitUrlDiagnostics ? {} : { url: body.url }), source });
        const response = await authenticatedFetch(`${apiUrl}${path}`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(body),
            signal: controller.signal
        });
        if (!response.ok) throw new Error(`API error: ${response.status}`);
        result = await response.json();
    } finally {
        clearTimeout(timeout);
    }
    await diagnostic("backend_response_received", {
        endpoint: path,
        ...(omitUrlDiagnostics ? {} : { url: body.url }),
        risk_level: result?.risk_level,
        risk_points: result?.risk_points,
        phishing_probability: result?.phishing_probability
    });
    if (!result || typeof result !== "object" || Array.isArray(result) ||
        typeof result.allowed !== "boolean" ||
        !["LOW", "MEDIUM", "HIGH", "UNKNOWN"].includes(result.risk_level) ||
        !Array.isArray(result.reasons) ||
        (result.phishing_probability !== undefined &&
            (!Number.isFinite(result.phishing_probability) || result.phishing_probability < 0 || result.phishing_probability > 1)) ||
        (result.risk_points !== undefined &&
            (!Number.isFinite(result.risk_points) || result.risk_points < 0 || result.risk_points > 100))) {
        throw new Error("Invalid response from the detection API.");
    }
    if (result.scan_reference !== undefined && result.scan_reference !== null &&
        (typeof result.scan_reference !== "string" || !/^[A-Za-z0-9_-]{40,64}$/.test(result.scan_reference))) {
        throw new Error("Invalid scan reference from the detection API.");
    }
    if (result.confirmed_malicious_domains !== undefined &&
        (!Array.isArray(result.confirmed_malicious_domains) ||
            result.confirmed_malicious_domains.length > 20 ||
            result.confirmed_malicious_domains.some(item => !item ||
                typeof item.domain !== "string" || item.confirmed !== true ||
                !Number.isFinite(item.confidence) || item.confidence < 0.99 ||
                !Number.isFinite(item.risk_points) || item.risk_points < 8 ||
                !Array.isArray(item.reasons)))) {
        throw new Error("Invalid malicious-domain evidence from the detection API.");
    }
    return result;
}

async function reportSecurityOutcome(scanReference, eventType) {
    if (typeof scanReference !== "string" || !/^[A-Za-z0-9_-]{40,64}$/.test(scanReference) ||
        !["warning", "block"].includes(eventType)) return false;
    if (!await getExtensionSession()) return false;
    const key = `${eventType}:${scanReference}`;
    if (reportedOutcomes.has(key)) return true;
    if (pendingOutcomes.has(key)) return pendingOutcomes.get(key);
    const operation = (async () => {
      try {
        const apiUrl = await getAPIUrl();
        const response = await authenticatedFetch(`${apiUrl}/api/v1/security-events/outcomes`, {
            method: "POST",
            headers: { "Content-Type": "application/json", Accept: "application/json" },
            body: JSON.stringify({ scan_reference: scanReference, event_type: eventType }),
            signal: AbortSignal.timeout(5000)
        });
        if (response.ok) {
            reportedOutcomes.add(key);
            if (reportedOutcomes.size > 1000) reportedOutcomes.delete(reportedOutcomes.values().next().value);
            return true;
        }
        return false;
      } catch {
        return false;
      } finally {
        pendingOutcomes.delete(key);
      }
    })();
    pendingOutcomes.set(key, operation);
    return operation;
}

async function getThreatCacheEntryId(url) {
    const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(url));
    return Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, "0")).join("");
}

async function syncThreatCache(threats) {
    if (!await getExtensionSession()) return null;
    const operation = cacheSyncQueue.then(async () => {
        try {
            const entries = await Promise.all(Object.values(threats || {})
                .filter(threat => threat && /^[A-Za-z0-9_-]{40,64}$/.test(threat.scan_reference || "") &&
                    ["url", "domain"].includes(threat.kind) && typeof threat.url === "string")
                .slice(0, 1000)
                .map(async threat => {
                    const cache_id = await getThreatCacheEntryId(threat.url);
                    return { cache_id, scan_reference: threat.scan_reference, kind: threat.kind };
                }));
            const apiUrl = await getAPIUrl();
            const response = await authenticatedFetch(`${apiUrl}/api/v1/threat-cache/sync`, {
                method: "POST",
                headers: { "Content-Type": "application/json", Accept: "application/json" },
                body: JSON.stringify({ entries }),
                signal: AbortSignal.timeout(8000)
            });
            if (!response.ok) return null;
            const result = await response.json();
            if (!Array.isArray(result?.removed_cache_ids) ||
                result.removed_cache_ids.some(id => typeof id !== "string" || !/^[0-9a-f]{64}$/.test(id))) return null;
            return result.removed_cache_ids;
        } catch {
            return null;
        }
    });
    cacheSyncQueue = operation.catch(() => null);
    return operation;
}

async function checkURL(url, options = {}) {
    if (isTrustedLoopbackUrl(url)) return loopbackResult(url);
    const safeUrl = sanitizeUrlForAnalysis(url);
    if (!safeUrl) return { allowed: true, risk_level: "UNKNOWN", risk_points: 0, reasons: [], error: true };
    try {
        return await postJSON("/api/v1/precheck", { url: safeUrl }, "url_precheck", options);

    } catch (error) {
        await diagnostic("backend_request_failed", { endpoint: "/api/v1/precheck", ...(options.omitUrlDiagnostics ? {} : { url }), status: error?.name === "AbortError" ? "timeout" : "unavailable" });

        return {
            allowed: true,
            risk_score: 0,
            risk_level: "UNKNOWN",
            error: true
        };
    }
}


function approvedPageSignals(signals) {
    const source = signals && typeof signals === "object" && !Array.isArray(signals) ? signals : {};
    const boundedCount = value => Number.isInteger(value) ? Math.max(0, Math.min(100, value)) : 0;
    return {
        password_field_count: boundedCount(source.password_field_count),
        login_form_count: boundedCount(source.login_form_count),
        external_form_count: boundedCount(source.external_form_count),
        suspicious_text_count: boundedCount(source.suspicious_text_count),
        urgency_signal: source.urgency_signal === true,
        payment_signal: source.payment_signal === true,
        iframe_count: boundedCount(source.iframe_count),
        brand_claims: Array.isArray(source.brand_claims)
            ? [...new Set(source.brand_claims.filter(value => ALLOWED_BRAND_CLAIMS.has(value)))].slice(0, 5)
            : []
    };
}

async function analyzePageSignals(url, signals) {
    if (isTrustedLoopbackUrl(url)) return loopbackResult(url, signals);
    const safeUrl = sanitizeUrlForAnalysis(url);
    if (!safeUrl) return { allowed: true, risk_level: "UNKNOWN", risk_points: 0, reasons: [], error: true };
    try {
        return await postJSON("/api/v1/analyze-page", { url: safeUrl, signals: approvedPageSignals(signals) }, "page_analysis");

    } catch (error) {
        await diagnostic("backend_request_failed", { endpoint: "/api/v1/analyze-page", url, status: error?.name === "AbortError" ? "timeout" : "unavailable" });

        return {
            allowed: true,
            risk_level: "UNKNOWN",
            risk_points: 0,
            reasons: [],
            error: true
        };
    }
}

export { checkURL, analyzePageSignals, reportSecurityOutcome, syncThreatCache, getThreatCacheEntryId };
