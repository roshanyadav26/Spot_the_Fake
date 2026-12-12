import test from "node:test";
import assert from "node:assert/strict";
import { isConfirmedThreat } from "../threat-intel.mjs";

const validResult = {
    allowed: true,
    risk_level: "LOW",
    risk_points: 0,
    phishing_probability: 0.02,
    reasons: []
};

const mockChrome = (apiUrl, session = null) => ({ storage: {
    sync: { get: async () => ({ spotFakeApiUrl: apiUrl }) },
    local: { get: async key => key === "spotFakeAuthSession" && session ? { [key]: session } : {}, set: async () => {}, remove: async () => {} }
} });
const connectedSession = {
    access_token: "test-access-token",
    refresh_token: "test-refresh-token",
    access_expires_at: Date.now() + 60_000,
    user: { id: "test-user", email: "test@example.com" }
};

test("precheck sends URLs to the configured local backend and validates the response", async () => {
    globalThis.chrome = mockChrome("http://localhost:8000");
    let request;
    globalThis.fetch = async (url, options) => {
        request = { url, options };
        return { ok: true, json: async () => validResult };
    };
    const { checkURL } = await import("../api.js");
    const result = await checkURL("https://safe.example/");
    assert.equal(result.allowed, true);
    assert.equal(isConfirmedThreat(result), false);
    assert.equal(request.url, "http://localhost:8000/api/v1/precheck");
    assert.deepEqual(JSON.parse(request.options.body), { url: "https://safe.example/" });
    assert.equal(new Headers(request.options.headers).has("Authorization"), false);
});

test("URL precheck still works anonymously when the extension is signed out", async () => {
    let storageReads = 0;
    globalThis.chrome = {
        storage: {
            sync: { get: async () => ({ spotFakeApiUrl: "https://api.example" }) },
            local: { get: async () => { storageReads += 1; return {}; } }
        }
    };
    let requestOptions;
    globalThis.fetch = async (_url, options) => {
        requestOptions = options;
        return { ok: true, json: async () => validResult };
    };
    const { checkURL } = await import("../api.js");
    const result = await checkURL("https://safe.example/");
    assert.equal(result.allowed, true);
    assert.equal(storageReads, 1);
    assert.equal(new Headers(requestOptions.headers).has("Authorization"), false);
});

test("signed-in extension URL prechecks send the account token for activity recording", async () => {
    globalThis.chrome = mockChrome("https://api.example", connectedSession);
    let requestOptions;
    const reference = "R".repeat(43);
    globalThis.fetch = async (_url, options) => {
        requestOptions = options;
        return { ok: true, json: async () => ({ ...validResult, scan_reference: reference }) };
    };
    const { checkURL } = await import("../api.js");
    const result = await checkURL("https://safe.example/account");
    assert.equal(result.scan_reference, reference);
    assert.equal(new Headers(requestOptions.headers).get("Authorization"), `Bearer ${connectedSession.access_token}`);
});

test("extension accepts the backend HIGH verdict and applies its stricter confirmation threshold", async () => {
    globalThis.chrome = mockChrome("https://api.example");
    const backendThreat = {
        allowed: false,
        risk_score: 1,
        risk_level: "HIGH",
        risk_points: 6,
        reasons: ["Synthetic phishing fixture"],
        phishing_probability: 0.95,
        legitimate_probability: 0.05,
        features: {},
        domain_intelligence: {}
    };
    globalThis.fetch = async () => ({ ok: true, json: async () => backendThreat });
    const { checkURL } = await import("../api.js");
    const received = await checkURL("https://synthetic-phishing.example/login");
    assert.deepEqual(received, backendThreat);
    assert.equal(isConfirmedThreat(received), true);
    assert.equal(isConfirmedThreat({ ...received, phishing_probability: 0.949 }), false);
    assert.equal(isConfirmedThreat({ ...received, allowed: true }), false);
});

test("offline and malformed API responses are treated as unknown and fail open", async () => {
    globalThis.chrome = mockChrome("https://api.example");
    globalThis.fetch = async () => { throw new TypeError("offline"); };
    const { checkURL } = await import("../api.js");
    const offline = await checkURL("https://offline.example/");
    assert.equal(offline.error, true);
    assert.equal(offline.allowed, true);
    globalThis.fetch = async () => ({ ok: true, json: async () => ({ allowed: "false", risk_level: "HIGH", reasons: [] }) });
    const malformed = await checkURL("https://bad-response.example/");
    assert.equal(malformed.error, true);
    assert.equal(malformed.risk_level, "UNKNOWN");
});

test("remote insecure backend URLs are rejected", async () => {
    globalThis.chrome = mockChrome("http://api.example");
    globalThis.fetch = async () => { throw new Error("fetch should not be reached"); };
    const { checkURL } = await import("../api.js");
    const result = await checkURL("https://target.example/");
    assert.equal(result.error, true);
});

test("loopback destinations bypass the remote detector", async () => {
    globalThis.chrome = mockChrome("https://api.example");
    globalThis.fetch = async () => { throw new Error("loopback must not be sent to a backend"); };
    const { checkURL, analyzePageSignals } = await import("../api.js");
    const precheck = await checkURL("http://127.0.0.1:8000/docs");
    const page = await analyzePageSignals("http://localhost:8000/docs", { password_field_count: 0 });
    assert.equal(precheck.risk_level, "LOW");
    assert.equal(precheck.allowed, true);
    assert.equal(page.allowed, true);
    assert.equal(page.page_analysis.password_field_count, 0);
});

test("API requests redact URL credentials, secrets, PII, and fragments before transmission", async () => {
    globalThis.chrome = mockChrome("https://api.example");
    let requestBody;
    globalThis.fetch = async (_url, options) => {
        requestBody = JSON.parse(options.body);
        return { ok: true, json: async () => validResult };
    };
    const { checkURL } = await import("../api.js");
    const result = await checkURL("https://user:password@safe.example/reset?access_token=SECRET123&email=person%40example.com#session-fragment");
    assert.equal(result.error, undefined);
    const sentUrl = requestBody.url;
    for (const secret of ["user", "password@", "SECRET123", "person%40example.com", "session-fragment"]) {
        assert.equal(sentUrl.includes(secret), false, secret);
    }
    assert.equal(new URL(sentUrl).username, "");
    assert.equal(new URL(sentUrl).hash, "");
});

test("page analysis omits search query text and sends only approved aggregate signals", async () => {
    globalThis.chrome = mockChrome("https://api.example");
    let sentBody;
    globalThis.fetch = async (_url, options) => {
        sentBody = JSON.parse(options.body);
        return { ok: true, json: async () => validResult };
    };
    const { analyzePageSignals } = await import("../api.js");
    await analyzePageSignals(
        "https://www.google.com/search?q=private+password+account+query",
        {
            password_field_count: 1,
            login_form_count: 1,
            external_form_count: 0,
            suspicious_text_count: 2,
            urgency_signal: true,
            payment_signal: false,
            iframe_count: 1,
            brand_claims: ["google", "private user@example.com"],
            text: "must never be sent",
            form_value: "must never be sent"
        }
    );
    assert.deepEqual(sentBody, {
        url: "https://www.google.com/search",
        signals: {
            password_field_count: 1,
            login_form_count: 1,
            external_form_count: 0,
            suspicious_text_count: 2,
            urgency_signal: true,
            payment_signal: false,
            iframe_count: 1,
            brand_claims: ["google"]
        }
    });
    assert.equal(JSON.stringify(sentBody).includes("private"), false);
    assert.equal(JSON.stringify(sentBody).includes("must never be sent"), false);
});

test("precheck preserves only a syntactically valid server scan reference", async () => {
    globalThis.chrome = mockChrome("https://api.example");
    const reference = "R".repeat(43);
    globalThis.fetch = async () => ({ ok: true, json: async () => ({ ...validResult, scan_reference: reference }) });
    const { checkURL } = await import("../api.js");
    const result = await checkURL("https://scan.example/");
    assert.equal(result.scan_reference, reference);
    globalThis.fetch = async () => ({ ok: true, json: async () => ({ ...validResult, scan_reference: "bad ref" }) });
    const invalid = await checkURL("https://invalid-reference.example/");
    assert.equal(invalid.error, true);
});

test("extension outcome report submits only its server reference and event type", async () => {
    globalThis.chrome = mockChrome("https://api.example", connectedSession);
    let sent;
    globalThis.fetch = async (url, options) => {
        sent = { url, body: JSON.parse(options.body) };
        return { ok: true };
    };
    const { reportSecurityOutcome } = await import("../api.js");
    const reference = "R".repeat(43);
    assert.equal(await reportSecurityOutcome(reference, "block"), true);
    assert.equal(sent.url, "https://api.example/api/v1/security-events/outcomes");
    assert.deepEqual(sent.body, { scan_reference: reference, event_type: "block" });
    let called = false;
    globalThis.fetch = async () => { called = true; return { ok: true }; };
    assert.equal(await reportSecurityOutcome("short", "block"), false);
    assert.equal(await reportSecurityOutcome(reference, "scan"), false);
    assert.equal(called, false);
});

test("repeated outcome reports are sent once per scan reference and outcome", async () => {
    globalThis.chrome = mockChrome("https://api.example", connectedSession);
    let calls = 0;
    globalThis.fetch = async () => { calls += 1; return { ok: true }; };
    const { reportSecurityOutcome } = await import("../api.js");
    const reference = "D".repeat(43);
    const first = reportSecurityOutcome(reference, "warning");
    const duplicate = reportSecurityOutcome(reference, "warning");
    assert.deepEqual(await Promise.all([first, duplicate]), [true, true]);
    assert.equal(calls, 1);
    assert.equal(await reportSecurityOutcome(reference, "warning"), true);
    assert.equal(calls, 1);
});

test("account-dependent reports and cache sync are skipped when signed out", async () => {
    globalThis.chrome = mockChrome("https://api.example");
    let calls = 0;
    globalThis.fetch = async () => { calls += 1; return { ok: true, json: async () => ({ removed_cache_ids: [] }) }; };
    const { reportSecurityOutcome, syncThreatCache } = await import("../api.js");
    assert.equal(await reportSecurityOutcome("S".repeat(43), "warning"), false);
    assert.equal(await syncThreatCache({}), null);
    assert.equal(calls, 0);
});

test("threat cache sync sends only opaque IDs, server references, and entry kinds", async () => {
    globalThis.chrome = mockChrome("https://api.example", connectedSession);
    let request;
    globalThis.fetch = async (url, options) => {
        request = { url, body: JSON.parse(options.body) };
        return { ok: true, json: async () => ({ removed_cache_ids: [] }) };
    };
    const { syncThreatCache } = await import("../api.js");
    const url = "https://bad.example/login?campaign=private-value#private-fragment";
    const reference = "C".repeat(43);
    assert.deepEqual(await syncThreatCache({
        [url]: { url, kind: "url", scan_reference: reference, risk_points: 8, reasons: ["private browsing detail"] }
    }), []);
    assert.equal(request.url, "https://api.example/api/v1/threat-cache/sync");
    assert.equal(request.body.entries.length, 1);
    assert.deepEqual(Object.keys(request.body.entries[0]).sort(), ["cache_id", "kind", "scan_reference"]);
    assert.equal(request.body.entries[0].kind, "url");
    assert.match(request.body.entries[0].cache_id, /^[0-9a-f]{64}$/);
    assert.equal(JSON.stringify(request.body).includes("bad.example"), false);
    assert.equal(JSON.stringify(request.body).includes("private-value"), false);
    assert.equal(JSON.stringify(request.body).includes("private-fragment"), false);
    assert.equal(JSON.stringify(request.body).includes("private browsing detail"), false);
});

test("threat cache synchronization failures are best effort and do not throw", async () => {
    globalThis.chrome = mockChrome("https://api.example", connectedSession);
    globalThis.fetch = async () => { throw new TypeError("offline"); };
    const { syncThreatCache } = await import("../api.js");
    assert.equal(await syncThreatCache({}), null);
});
