export const AUTH_STORAGE_KEY = "spotFakeAuthSession";
const DEFAULT_API_URL = "https://spot-the-fake-two.vercel.app";
const LEGACY_DEFAULT_API_URL = "http://127.0.0.1:8000";
let refreshInFlight;

async function apiOrigin() {
    const stored = await chrome.storage.sync.get(["spotFakeApiUrl", "spotFakeApiUrlCustom"]);
    const migrateOldDefault = stored.spotFakeApiUrl === LEGACY_DEFAULT_API_URL && stored.spotFakeApiUrlCustom !== true;
    const configured = !stored.spotFakeApiUrl || migrateOldDefault
        ? DEFAULT_API_URL
        : stored.spotFakeApiUrl;
    if (migrateOldDefault) {
        await chrome.storage.sync.set({ spotFakeApiUrl: DEFAULT_API_URL, spotFakeApiUrlCustom: false });
    }
    const parsed = new URL(configured);
    const localHost = ["localhost", "127.0.0.1", "[::1]"].includes(parsed.hostname);
    if (!["http:", "https:"].includes(parsed.protocol) || (parsed.protocol !== "https:" && !localHost)) {
        throw new Error("The configured backend must use HTTPS, except for local development.");
    }
    return parsed.origin;
}

async function storeTokens(payload) {
    if (!payload || typeof payload.access_token !== "string" || typeof payload.refresh_token !== "string" ||
        !Number.isFinite(payload.access_expires_in) || !payload.user || typeof payload.user.email !== "string") {
        throw new Error("The authentication service returned an invalid session.");
    }
    const session = {
        access_token: payload.access_token,
        refresh_token: payload.refresh_token,
        access_expires_at: Date.now() + payload.access_expires_in * 1000,
        user: { id: payload.user.id, email: payload.user.email }
    };
    await chrome.storage.local.set({ [AUTH_STORAGE_KEY]: session });
    return session;
}

export async function loginExtensionAccount(email, password) {
    const origin = await apiOrigin();
    const response = await fetch(`${origin}/api/v1/auth/extension/login`, {
        method: "POST", headers: { "Content-Type": "application/json", Accept: "application/json" },
        body: JSON.stringify({ email, password }), signal: AbortSignal.timeout(10000)
    });
    if (!response.ok) {
        if (response.status === 401) throw new Error("Email or password is incorrect.");
        if (response.status === 429) throw new Error("Too many sign-in attempts. Try again later.");
        if (response.status >= 500) throw new Error("Authentication service is unavailable.");
        throw new Error("Could not sign in. Check the account details and backend configuration.");
    }
    return storeTokens(await response.json());
}

async function refreshSession(session) {
    if (!session?.refresh_token) return null;
    if (refreshInFlight) return refreshInFlight;
    refreshInFlight = (async () => {
        const origin = await apiOrigin();
        const response = await fetch(`${origin}/api/v1/auth/refresh`, {
            method: "POST", headers: { "Content-Type": "application/json", Accept: "application/json" },
            body: JSON.stringify({ refresh_token: session.refresh_token }), signal: AbortSignal.timeout(8000)
        });
        if (response.status === 401) {
            await chrome.storage.local.remove(AUTH_STORAGE_KEY);
            return null;
        }
        if (!response.ok) return null;
        return storeTokens(await response.json());
    })().finally(() => { refreshInFlight = undefined; });
    return refreshInFlight;
}

export async function getExtensionSession() {
    const stored = await chrome.storage.local.get(AUTH_STORAGE_KEY);
    return stored[AUTH_STORAGE_KEY] || null;
}

export async function getValidAccessToken() {
    const session = await getExtensionSession();
    if (!session) return null;
    if (Number.isFinite(session.access_expires_at) && session.access_expires_at > Date.now() + 30000) return session.access_token;
    try {
        const next = await refreshSession(session);
        if (next) return next.access_token;
    } catch { /* Keep local protection operational during backend outages. */ }
    if (session.access_expires_at > Date.now()) return session.access_token;
    return null;
}

export async function authenticatedFetch(url, options = {}) {
    const token = await getValidAccessToken();
    const headers = new Headers(options.headers || {});
    if (token) headers.set("Authorization", `Bearer ${token}`);
    let response = await fetch(url, { ...options, headers });
    if (response.status === 401 && token) {
        const session = await getExtensionSession();
        let next = null;
        try { next = await refreshSession(session); } catch { /* Retry anonymously below; precheck remains public. */ }
        const retryHeaders = new Headers(options.headers || {});
        if (next?.access_token) retryHeaders.set("Authorization", `Bearer ${next.access_token}`);
        response = await fetch(url, { ...options, headers: retryHeaders });
    }
    return response;
}

export async function logoutExtensionAccount() {
    const session = await getExtensionSession();
    let serverRevoked = false;
    if (session?.refresh_token) {
        try {
            const origin = await apiOrigin();
            const response = await fetch(`${origin}/api/v1/auth/extension/logout`, {
                method: "POST", headers: { "Content-Type": "application/json", Accept: "application/json" },
                body: JSON.stringify({ refresh_token: session.refresh_token }), signal: AbortSignal.timeout(5000)
            });
            serverRevoked = response.ok;
        } catch { /* Local token deletion still protects this browser. */ }
    }
    await chrome.storage.local.remove(AUTH_STORAGE_KEY);
    return { serverRevoked };
}
