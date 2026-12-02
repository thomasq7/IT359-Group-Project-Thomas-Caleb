/*
 * content.js - runs inside every web page the user visits.
 *
 * 1. Calls analyzePage() (analyzer.js) to score the page.
 * 2. If the score is above 0, shows a colored warning banner at the top
 *    of the page listing what was found.
 * 3. Re-runs the scan when the page changes (needed for Gmail/Outlook,
 *    which load emails without reloading the page).
 * 4. Answers requests from the toolbar popup (popup.js) with the latest result.
 */

// Fingerprint of the result the user closed, so the same banner
// doesn't immediately reappear after they dismiss it.
let dismissedEmail = "";

// Escapes HTML special characters. Findings can contain text copied from
// the page (link text, URLs, hostnames). In a webmail client that text comes
// from the attacker's email, so it must never be inserted as raw HTML.
function escapeHTML(text) {
    return String(text)
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#39;");
}

// Scans the page and shows/updates the warning banner.
function runAnalysis() {
    const result = analyzePage();

    // Save the latest result so the popup can request it.
    window.phishGuardResult = result;

    // Identifies "this exact set of findings" for the dismiss feature.
    const emailFingerprint = result.findings.join("|") + result.score;

    // Remove the old banner before drawing a new one.
    const existingBanner = document.getElementById("phishguard-banner");
    if (existingBanner) {
        existingBanner.remove();
    }

    // Nothing suspicious, or the user already dismissed this result.
    if (result.score <= 0 || dismissedEmail === emailFingerprint) {
        return;
    }

    const banner = document.createElement("div");
    banner.id = "phishguard-banner";

    // Banner color matches the risk level.
    let color = "#28a745";                              // LOW - green
    if (result.risk === "MEDIUM")   color = "#ffc107";  // yellow
    if (result.risk === "HIGH")     color = "#fd7e14";  // orange
    if (result.risk === "CRITICAL") color = "#dc3545";  // red

    banner.innerHTML = `
        <div>
            <strong>🛡️ PhishGuard</strong>
            | Score: ${result.score}
            | Risk: ${result.risk}

            <button id="pgClose"
                style="margin-left:10px; cursor:pointer; border:none; padding:4px 8px;">
                ✕
            </button>

            <div style="margin-top:8px; font-size:12px;">
                ${result.findings.map(finding => `• ${escapeHTML(finding)}`).join("<br>")}
            </div>
        </div>
    `;

    banner.style.cssText = `
        position:fixed;
        top:0;
        left:0;
        right:0;
        background:${color};
        color:white;
        z-index:999999;
        padding:10px;
        font-family:Arial,sans-serif;
        font-size:14px;
        text-align:center;
    `;

    document.body.appendChild(banner);

    // Close button: hide the banner and remember that the user dismissed it.
    const closeButton = document.getElementById("pgClose");
    closeButton.addEventListener("click", () => {
        dismissedEmail = emailFingerprint;
        banner.remove();
    });
}

// Scan once when the page first loads.
runAnalysis();

// Re-scan when the page content changes. The 1.5 second delay ("debounce")
// waits for the page to stop changing so we don't scan hundreds of times.
let analysisTimer;

const observer = new MutationObserver(() => {
    clearTimeout(analysisTimer);
    analysisTimer = setTimeout(runAnalysis, 1500);
});

observer.observe(document.body, {
    childList: true,
    subtree: true
});

// When the toolbar popup opens, it asks this script for the latest result.
chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
    if (request.action === "getResults") {
        sendResponse(window.phishGuardResult);
    }
});
