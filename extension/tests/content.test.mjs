import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { JSDOM } from "jsdom";

const script = await readFile(new URL("../content.js", import.meta.url), "utf8");

function createPage() {
    const dom = new JSDOM(`<!doctype html><title>PayPal Account Sign In</title><body>
      <h1>PayPal</h1><p>Verify your account immediately.</p>
      <form id="login" action="https://collector.attacker.test/post">
        <label>Email <input type="email" value="private@example.test"></label>
        <label>Password <input type="password" value="super-secret-password"></label>
      </form>
    </body>`, { url: "https://brand-check.example/login?session=private-session", runScripts: "outside-only" });
    const messages = [];
    const listeners = [];
    dom.window.chrome = { runtime: {
        sendMessage: message => messages.push(structuredClone(message)),
        onMessage: { addListener: listener => listeners.push(listener) }
    } };
    dom.window.eval(script);
    return { dom, messages, listeners };
}

test("page analysis emits only bounded aggregate signals and allowlisted brand claims", () => {
    const { dom, messages } = createPage();
    assert.equal(messages.length, 1);
    const message = messages[0];
    assert.equal(Object.hasOwn(message, "url"), false);
    assert.deepEqual(Object.keys(message.signals).sort(), [
        "brand_claims", "external_form_count", "iframe_count", "login_form_count", "password_field_count",
        "payment_signal", "suspicious_text_count", "urgency_signal"
    ].sort());
    assert.equal(message.signals.password_field_count, 1);
    assert.equal(message.signals.login_form_count, 1);
    assert.equal(message.signals.external_form_count, 1);
    assert.equal(message.signals.brand_claims.includes("paypal"), true);
    const serialized = JSON.stringify(message);
    assert.equal(serialized.includes("super-secret-password"), false);
    assert.equal(serialized.includes("private@example.test"), false);
    assert.equal(serialized.includes("private-session"), false);
    dom.window.close();
});

test("dynamically inserted login forms trigger a debounced rescan without reading values", async () => {
    const { dom, messages } = createPage();
    const input = dom.window.document.createElement("input");
    input.type = "password";
    let valueReads = 0;
    Object.defineProperty(input, "value", { configurable: true, get: () => { valueReads += 1; return "must-not-read"; } });
    const form = dom.window.document.createElement("form");
    form.id = "dynamic-sign-in";
    form.appendChild(input);
    dom.window.document.body.appendChild(form);
    await new Promise(resolve => setTimeout(resolve, 400));
    assert.equal(messages.length, 2);
    assert.equal(messages[1].signals.password_field_count, 2);
    assert.equal(messages[1].signals.login_form_count, 2);
    assert.equal(valueReads, 0);
    assert.equal(JSON.stringify(messages).includes("must-not-read"), false);
    dom.window.close();
});

test("text-only phishing prompts added after page load are detected", async () => {
    const { dom, messages } = createPage();
    const prompt = dom.window.document.querySelector("p");
    prompt.firstChild.nodeValue = "Your profile has been suspended.";
    await new Promise(resolve => setTimeout(resolve, 400));
    assert.equal(messages.length, 2);
    assert.equal(messages[1].signals.suspicious_text_count, 1);
    assert.equal(messages[1].signals.urgency_signal, false);
    dom.window.close();
});

test("SPA route-change rescan is sent even when aggregate signals do not change", () => {
    const { dom, messages, listeners } = createPage();
    assert.equal(messages.length, 1);
    listeners[0]({ type: "RESCAN_PAGE_SIGNALS" });
    assert.equal(messages.length, 2);
    assert.deepEqual(messages[1].signals, messages[0].signals);
    dom.window.close();
});

function createSearchPage(url, body) {
    const dom = new JSDOM(`<!doctype html><title>Search results</title><body>${body}</body>`, { url, runScripts: "outside-only" });
    const messages = [];
    dom.window.chrome = { runtime: {
        sendMessage: message => messages.push(structuredClone(message)),
        onMessage: { addListener: () => {} }
    } };
    dom.window.eval(script);
    return { dom, messages };
}

test("search-query wording echoed on an exact search results page is not counted as page wording", () => {
    const { dom, messages } = createSearchPage(
        "https://www.google.com/search?q=secure%20login%20verify%20account%20security%20update%20password",
        "<h1>Results for secure login verify account security update password</h1>"
    );
    assert.equal(messages[0].signals.suspicious_text_count, 0);
    assert.equal(messages[0].signals.urgency_signal, false);
    dom.window.close();
});

test("security-related search snippets are reduced to bounded counts without transmitting their text", () => {
    const { dom, messages } = createSearchPage(
        "https://www.google.com/search?q=weather+in+Delhi",
        `<h1>Google Search</h1>
         <p>Your account has been suspended. Verify your identity immediately.</p>
         <p>Security alert: unusual activity detected.</p>
         <iframe></iframe><iframe></iframe><iframe></iframe>`
    );
    const signals = messages[0].signals;
    assert.equal(signals.suspicious_text_count, 3);
    assert.equal(signals.urgency_signal, true);
    assert.equal(signals.iframe_count, 3);
    const serialized = JSON.stringify(messages);
    assert.equal(serialized.includes("Your account has been suspended"), false);
    assert.equal(serialized.includes("Security alert: unusual activity detected"), false);
    dom.window.close();
});

test("independent suspicious page wording and form signals remain on search pages", () => {
    const { dom, messages } = createSearchPage(
        "https://www.google.com/search?q=secure+login+verify+account+security+update+password",
        `<h1>Results for secure login verify account security update password</h1>
         <p>Your profile is suspended. Verify your identity immediately. Payment failed.</p>
         <form id="login" action="https://collector.attacker.test/post"><input type="password"></form>`
    );
    assert.equal(messages[0].signals.suspicious_text_count, 2);
    assert.equal(messages[0].signals.urgency_signal, true);
    assert.equal(messages[0].signals.payment_signal, true);
    assert.equal(messages[0].signals.password_field_count, 1);
    assert.equal(messages[0].signals.external_form_count, 1);
    dom.window.close();
});

test("query-echo urgency and payment phrases are not counted as independent page signals", () => {
    const { dom, messages } = createSearchPage(
        "https://www.google.com/search?q=urgent+payment+failed",
        "<h1>Results for urgent payment failed</h1>"
    );
    assert.equal(messages[0].signals.urgency_signal, false);
    assert.equal(messages[0].signals.payment_signal, false);
    dom.window.close();
});

test("lookalike search hostnames do not receive query-echo suppression", () => {
    const { dom, messages } = createSearchPage(
        "https://google.com.attacker.test/search?q=verify+account",
        "<h1>Results for verify account</h1>"
    );
    assert.equal(messages[0].signals.suspicious_text_count, 1);
    dom.window.close();
});
