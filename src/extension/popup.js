/*
 * popup.js - runs when the user clicks the PhishGuard toolbar icon.
 *
 * Asks the content script (content.js) in the active tab for its latest
 * scan result, then shows the score, risk level and findings in popup.html.
 */

// Find the tab the user is currently looking at.
chrome.tabs.query({ active: true, currentWindow: true }, tabs => {

    // Ask that tab's content script for the result.
    chrome.tabs.sendMessage(tabs[0].id, { action: "getResults" }, response => {

        // No response (e.g. chrome:// pages, where content scripts can't run).
        if (!response) return;

        // Show score and risk level.
        document.getElementById("score").innerHTML = `
            Score: ${response.score}<br>
            Risk: ${response.risk}
        `;

        // List each finding. textContent is used so page text can't inject HTML.
        const findings = document.getElementById("findings");

        response.findings.forEach(finding => {
            const li = document.createElement("li");
            li.textContent = finding;
            findings.appendChild(li);
        });
    });
});
