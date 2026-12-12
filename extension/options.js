"use strict";

const DEFAULT_API_URL = "https://spot-the-fake-two.vercel.app";
const LEGACY_DEFAULT_API_URL = "http://127.0.0.1:8000";
const apiUrlInput = document.getElementById("apiUrl");
const excludePrivateNetworksInput = document.getElementById("excludePrivateNetworks");
const status = document.getElementById("status");
const accountStatus = document.getElementById("accountStatus");
const accountForm = document.getElementById("accountForm");
const accountEmail = document.getElementById("accountEmail");
const accountPassword = document.getElementById("accountPassword");
const accountLogin = document.getElementById("accountLogin");
const accountLogout = document.getElementById("accountLogout");
const accountFeatureNotice = document.getElementById("accountFeatureNotice");
const accountSignInAvailable = true;

async function refreshAccountStatus() {
    try {
        const result = await chrome.runtime.sendMessage({ type: "AUTH_STATUS" });
        if (!result?.success) throw new Error(result?.error || "Could not read account status.");
        accountStatus.textContent = result.connected ? `Connected as ${result.user.email}.` : "No account is connected.";
        accountFeatureNotice.textContent = result.connected
            ? "Account activity and cloud threat-cache sync require this account and a reachable backend. Local protection remains active independently."
            : "Sign in with the same account as the dashboard to record extension scans in Security Activity. Local protection remains active while signed out.";
        accountLogin.hidden = result.connected;
        accountLogin.disabled = !accountSignInAvailable;
        accountEmail.disabled = !accountSignInAvailable;
        accountPassword.disabled = !accountSignInAvailable;
        accountLogout.hidden = !result.connected;
        accountEmail.hidden = result.connected;
        accountPassword.hidden = result.connected;
        accountForm.querySelectorAll("label").forEach(label => { label.hidden = result.connected; });
    } catch {
        accountStatus.textContent = "Account status is unavailable. Check that the extension service worker is running.";
        accountFeatureNotice.textContent = "Account activity and cloud threat-cache sync are temporarily unavailable. Local protection and URL scanning continue without an account.";
        accountLogin.disabled = !accountSignInAvailable;
        accountEmail.disabled = !accountSignInAvailable;
        accountPassword.disabled = !accountSignInAvailable;
    }
}

accountForm.addEventListener("submit", async event => {
    event.preventDefault();
    if (!accountSignInAvailable) {
        accountStatus.textContent = "Extension sign-in is temporarily unavailable.";
        return;
    }
    const email = accountEmail.value.trim();
    const password = accountPassword.value;
    accountPassword.value = "";
    accountLogin.disabled = true;
    accountStatus.textContent = "Signing in…";
    try {
        const result = await chrome.runtime.sendMessage({ type: "AUTH_LOGIN", email, password });
        if (!result?.success) throw new Error(result?.error || "Sign-in failed.");
        accountEmail.value = result.user?.email || email;
        await refreshAccountStatus();
    } catch (error) {
        accountStatus.textContent = error.message || "Sign-in failed.";
    } finally {
        accountPassword.value = "";
        accountLogin.disabled = !accountSignInAvailable;
    }
});

accountLogout.addEventListener("click", async () => {
    accountLogout.disabled = true;
    try {
        const result = await chrome.runtime.sendMessage({ type: "AUTH_LOGOUT" });
        if (!result?.success) throw new Error(result?.error || "Could not disconnect account.");
        accountStatus.textContent = result.serverRevoked ? "Account disconnected and session revoked." : "Disconnected on this browser. The backend could not be reached to confirm revocation.";
        await refreshAccountStatus();
    } catch (error) {
        accountStatus.textContent = error.message || "Could not disconnect account.";
    } finally { accountLogout.disabled = false; }
});

refreshAccountStatus();

chrome.storage.sync.get(["spotFakeApiUrl", "spotFakeApiUrlCustom", "spotFakeExcludePrivateNetworks"]).then((stored) => {
    const migrateOldDefault = stored.spotFakeApiUrl === LEGACY_DEFAULT_API_URL && stored.spotFakeApiUrlCustom !== true;
    apiUrlInput.value = !stored.spotFakeApiUrl || migrateOldDefault
        ? DEFAULT_API_URL
        : stored.spotFakeApiUrl;
    if (migrateOldDefault) {
        chrome.storage.sync.set({ spotFakeApiUrl: DEFAULT_API_URL, spotFakeApiUrlCustom: false });
    }
    excludePrivateNetworksInput.checked = stored.spotFakeExcludePrivateNetworks === true;
});

const developerTest = document.getElementById("developerTest");
const developerTestStatus = document.getElementById("developerTestStatus");
chrome.management?.getSelf?.(self => {
    if (chrome.runtime.lastError || self?.installType !== "development") return;
    developerTest.hidden = false;
});
document.getElementById("runDeveloperTest").addEventListener("click", async event => {
    const button = event.currentTarget;
    button.disabled = true;
    developerTestStatus.textContent = "Checking the local backend and starting the isolated test tab…";
    try {
        const result = await chrome.runtime.sendMessage({ type: "RUN_DNR_INTEGRATION_TEST" });
        if (!result?.success) throw new Error(result?.error || "The integration test could not start.");
        developerTestStatus.textContent = "Test tab opened. It should display a pass result after Chrome redirects the reserved .invalid navigation.";
    } catch (error) {
        developerTestStatus.textContent = error.message || "The integration test could not start.";
    } finally {
        button.disabled = false;
    }
});

document.getElementById("settingsForm").addEventListener("submit", async (event) => {
    event.preventDefault();
    try {
        const parsed = new URL(apiUrlInput.value.trim());
        const localHost = ["localhost", "127.0.0.1", "[::1]"].includes(parsed.hostname);
        if (!["http:", "https:"].includes(parsed.protocol) ||
            (parsed.protocol !== "https:" && !localHost)) {
            throw new Error("Use HTTPS, or HTTP for a local development backend.");
        }
        await chrome.storage.sync.set({
            spotFakeApiUrl: parsed.origin,
            spotFakeApiUrlCustom: parsed.origin !== DEFAULT_API_URL,
            spotFakeExcludePrivateNetworks: excludePrivateNetworksInput.checked
        });
        apiUrlInput.value = parsed.origin;
        status.textContent = "Settings saved.";
    } catch {
        status.textContent = "Enter a valid HTTP or HTTPS backend URL.";
    }
});
