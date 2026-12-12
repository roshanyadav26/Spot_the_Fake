(() => {
    "use strict";

    if (!["http:", "https:"].includes(window.location.protocol)) return;

    const MAX_FORMS = 100;
    const MAX_TEXT_CHARS = 20000;
    const MAX_FORM_METADATA_CHARS = 256;
    const MAX_SCANS = 50;
    const MUTATION_DEBOUNCE_MS = 300;
    const BRANDS = ["paypal", "amazon", "microsoft", "apple", "google", "facebook", "instagram", "linkedin", "netflix"];
    const SEARCH_ENGINES = {
        "google.com": { paths: ["/search"], keys: ["q"] },
        "www.google.com": { paths: ["/search"], keys: ["q"] },
        "bing.com": { paths: ["/search"], keys: ["q"] },
        "www.bing.com": { paths: ["/search"], keys: ["q"] },
        "duckduckgo.com": { paths: ["/", "/html/"], keys: ["q"] },
        "www.duckduckgo.com": { paths: ["/", "/html/"], keys: ["q"] },
        "search.yahoo.com": { paths: ["/search"], keys: ["p"] },
        "search.brave.com": { paths: ["/search"], keys: ["q"] },
        "ecosia.org": { paths: ["/search"], keys: ["q"] },
        "www.ecosia.org": { paths: ["/search"], keys: ["q"] }
    };
    const QUERY_ECHO_STOP_WORDS = new Set(["a", "an", "and", "are", "as", "at", "be", "for", "from", "in", "is", "it", "of", "on", "or", "the", "to", "was", "were", "your"]);
    const pageHost = window.location.hostname.toLowerCase().replace(/\.$/, "");
    let scanCount = 0;
    let debounceTimer = null;
    let lastSent = "";

    function getHostname(value) {
        try { return new URL(value, window.location.href).hostname.toLowerCase().replace(/\.$/, ""); }
        catch { return ""; }
    }

    function isSameSite(hostA, hostB) {
        if (!hostA || !hostB) return false;
        return hostA === hostB || hostA.endsWith(`.${hostB}`) || hostB.endsWith(`.${hostA}`);
    }

    function boundedTextOutsideForms() {
        if (!document.body) return "";
        const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT, {
            acceptNode(node) {
                const parent = node.parentElement;
                if (!parent || parent.closest("form, script, style, noscript, textarea, input, select, option, [contenteditable='true']")) {
                    return NodeFilter.FILTER_REJECT;
                }
                return NodeFilter.FILTER_ACCEPT;
            }
        });
        let text = "";
        while (text.length < MAX_TEXT_CHARS && walker.nextNode()) {
            const remaining = MAX_TEXT_CHARS - text.length;
            text += `${walker.currentNode.nodeValue || ""} `.slice(0, remaining);
        }
        return text.toLowerCase();
    }

    function getSearchQueryWords() {
        const current = new URL(window.location.href);
        const host = current.hostname.toLowerCase().replace(/\.$/, "");
        const policy = SEARCH_ENGINES[host];
        if (!policy || !policy.paths.includes(current.pathname)) return null;
        const words = new Set();
        let foundQuery = false;
        for (const [key, value] of current.searchParams.entries()) {
            if (!policy.keys.includes(key.toLowerCase()) || !value.trim()) continue;
            foundQuery = true;
            for (const word of value.toLowerCase().match(/[a-z0-9]+/g) || []) words.add(word);
        }
        return foundQuery ? words : null;
    }

    function matchIsExplainedBySearchQuery(match, queryWords) {
        if (!queryWords) return false;
        const evidenceWords = (match.toLowerCase().match(/[a-z0-9]+/g) || [])
            .filter(word => !QUERY_ECHO_STOP_WORDS.has(word));
        return evidenceWords.length > 0 && evidenceWords.every(word => queryWords.has(word));
    }

    function hasIndependentMatch(pattern, text, queryWords) {
        const expression = new RegExp(pattern.source, `${pattern.flags.replaceAll("g", "")}g`);
        for (const match of text.matchAll(expression)) {
            if (!matchIsExplainedBySearchQuery(match[0], queryWords)) return true;
        }
        return false;
    }

    function getBrandClaims() {
        const title = (document.title || "").slice(0, MAX_FORM_METADATA_CHARS);
        const heading = (document.querySelector("h1")?.textContent || "").slice(0, MAX_FORM_METADATA_CHARS);
        const siteName = (document.querySelector('meta[property="og:site_name"]')?.getAttribute("content") || "").slice(0, MAX_FORM_METADATA_CHARS);
        const claims = `${title} ${heading} ${siteName}`.toLowerCase();
        return BRANDS.filter(brand => new RegExp(`(^|[^a-z0-9])${brand.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}([^a-z0-9]|$)`, "i").test(claims));
    }

    function getPageSignals() {
        const forms = Array.from(document.forms).slice(0, MAX_FORMS);
        let passwordFieldCount = 0;
        let loginFormCount = 0;
        let externalFormCount = 0;

        for (const form of forms) {
            const passwordFields = form.querySelectorAll('input[type="password"]').length;
            passwordFieldCount += passwordFields;
            const metadata = [form.getAttribute("id") || "", form.getAttribute("name") || "", form.getAttribute("action") || ""]
                .join(" ").slice(0, MAX_FORM_METADATA_CHARS).toLowerCase();
            const looksLikeLogin = passwordFields > 0 || /\b(log[\s-]?in|sign[\s-]?in|password|username)\b/i.test(metadata);
            if (looksLikeLogin) loginFormCount += 1;

            const action = form.getAttribute("action");
            if (action) {
                const actionHost = getHostname(action);
                if (actionHost && !isSameSite(actionHost, pageHost)) externalFormCount += 1;
            }
        }

        const visibleText = boundedTextOutsideForms();
        const searchQueryWords = getSearchQueryWords();
        const suspiciousCategories = [
            /\b(verify|confirm|validate)\b.{0,50}\b(account|identity|details)\b/i,
            /\b(account|profile|access)\b.{0,50}\b(suspended|locked|disabled)\b/i,
            /\b(password|credentials|login details)\b/i,
            /\b(security alert|unusual activity|unauthorized access)\b/i
        ];
        const suspiciousTextCount = suspiciousCategories.filter(pattern => hasIndependentMatch(pattern, visibleText, searchQueryWords)).length;
        const urgencySignal = hasIndependentMatch(/\b(immediately|urgent|act now|within 24 hours|expires today|final warning)\b/i, visibleText, searchQueryWords);
        const paymentSignal = hasIndependentMatch(/\b(payment failed|billing problem|update payment|payment required|card declined)\b/i, visibleText, searchQueryWords);

        return {
            password_field_count: Math.min(passwordFieldCount, MAX_FORMS),
            login_form_count: Math.min(loginFormCount, MAX_FORMS),
            external_form_count: Math.min(externalFormCount, MAX_FORMS),
            suspicious_text_count: suspiciousTextCount,
            urgency_signal: urgencySignal,
            payment_signal: paymentSignal,
            iframe_count: Math.min(document.querySelectorAll("iframe").length, 100),
            brand_claims: getBrandClaims()
        };
    }

    function scanAndSend(force = false) {
        if (scanCount >= MAX_SCANS) return;
        const signals = getPageSignals();
        const signature = JSON.stringify(signals);
        if (!force && signature === lastSent) return;
        scanCount += 1;
        lastSent = signature;
        chrome.runtime.sendMessage({ type: "PAGE_ANALYSIS", signals });
    }

    scanAndSend();
    if (!document.documentElement || scanCount >= MAX_SCANS) return;

    const observer = new MutationObserver(mutations => {
        const relevantChange = mutations.some(mutation => {
            const target = mutation.target.nodeType === Node.ELEMENT_NODE
                ? mutation.target
                : mutation.target.parentElement;
            if (target?.closest?.("form")) return true;
            if (mutation.type === "attributes") return Boolean(target?.matches?.("input, form, iframe"));
            if (mutation.type === "characterData") return true;
            return [...mutation.addedNodes, ...mutation.removedNodes].some(node => {
                if (node.nodeType === Node.TEXT_NODE) {
                    return Boolean(node.textContent?.trim()) && !target?.closest?.("form");
                }
                if (node.nodeType !== Node.ELEMENT_NODE) return false;
                if (node.matches?.("form, input[type='password'], iframe")) return true;
                if (node.closest?.("form")) return false;
                return Boolean(node.querySelector?.("form, input[type='password'], iframe") || node.textContent?.trim());
            });
        });
        if (!relevantChange || scanCount >= MAX_SCANS) return;
        clearTimeout(debounceTimer);
        debounceTimer = setTimeout(scanAndSend, MUTATION_DEBOUNCE_MS);
    });
    observer.observe(document.documentElement, {
        subtree: true,
        childList: true,
        characterData: true,
        attributes: true,
        attributeFilter: ["action", "type", "id", "name"]
    });

    chrome.runtime.onMessage.addListener(message => {
        if (message?.type === "RESCAN_PAGE_SIGNALS") scanAndSend(true);
    });
})();
