/*
 * analyzer.js - PhishGuard detection engine
 *
 * Each analyze*() function looks at one kind of phishing indicator on the
 * current page (domain, links, forms, wording, images, attachments, ...).
 * When an indicator is found, the function adds points to result.score and
 * pushes a human-readable explanation onto result.findings.
 *
 * analyzePage() (bottom of this file) runs every check and returns:
 *     { score: Number, findings: [String], risk: "LOW"|"MEDIUM"|"HIGH"|"CRITICAL" }
 *
 * The lists these checks rely on (BRANDS, BAD_TLDS, SHORTENERS, KEYWORDS,
 * BAD_FILES, MACRO_FILES, ARCHIVE_FILES) live in rules.js, which the
 * manifest loads before this file.
 */


/* ------------------------------------------------------------------ */
/* Scoring                                                             */
/* ------------------------------------------------------------------ */

// Converts the total point score into a risk label shown to the user.
function getRiskLevel(score) {
    if (score >= 75) return "CRITICAL";
    if (score >= 50) return "HIGH";
    if (score >= 25) return "MEDIUM";
    return "LOW";
}


/* ------------------------------------------------------------------ */
/* Website / URL checks                                                */
/* ------------------------------------------------------------------ */

// Flags the current site if its top-level domain is one commonly used
// by scam sites (e.g. .xyz, .top, .click, .loan).
function analyzeDomain(result) {
    const host = location.hostname;
    const tld = host.split(".").pop();

    if (BAD_TLDS.includes(tld)) {
        result.score += 15;
        result.findings.push(`Suspicious domain ending (.${tld})`);
    }
}

// Flags links that go through a URL shortener (bit.ly, tinyurl, ...),
// since shorteners hide the real destination.
function analyzeLinks(result) {
    const links = document.querySelectorAll("a");

    links.forEach(link => {
        try {
            const url = new URL(link.href);

            if (SHORTENERS.includes(url.hostname)) {
                result.score += 10;
                result.findings.push("Shortened URL detected");
            }
        } catch (error) {
            // Not a valid URL (e.g. "javascript:" or empty href) - skip it.
        }
    });
}

// Flags links that point to a raw IP address instead of a domain name,
// e.g. http://192.168.44.12/login.php. Real companies almost never do this.
function analyzeIPLinks(result) {
    const ipRegex = /^\d{1,3}(\.\d{1,3}){3}$/;

    document.querySelectorAll("a").forEach(link => {
        try {
            const host = new URL(link.href).hostname;

            if (ipRegex.test(host)) {
                result.score += 15;
                result.findings.push(`IP address link: ${host}`);
            }
        } catch {
            // Invalid URL - ignore.
        }
    });
}

// Flags links whose visible text is a generic call to action
// ("click here", "verify now", ...) which hides where the link goes.
function analyzeHiddenLinks(result) {
    document.querySelectorAll("a").forEach(link => {
        const text = link.innerText.toLowerCase().trim();

        if (
            text === "click here" ||
            text === "sign in" ||
            text === "verify now" ||
            text === "update account"
        ) {
            result.score += 10;
            result.findings.push(`Generic phishing phrase link (${text})`);
        }
    });
}

// Flags a site whose hostname contains a brand name (e.g. "paypal" in
// paypal-secure.xyz) but is NOT one of that brand's real domains.
function analyzeBrand(result) {
    const host = location.hostname.toLowerCase();
    const hostParts = host.split(/[.-]/);

    for (const brand in BRANDS) {
        if (hostParts.includes(brand) && !isLegitimateBrandDomain(host, brand)) {
            result.score += 25;
            result.findings.push(`Website may be impersonating ${brand}`);
        }
    }
}

// Flags links whose visible text mentions a brand (e.g. "PayPal login")
// but whose real destination is not that brand's domain.
function analyzeMismatchedLinks(result) {
    document.querySelectorAll("a").forEach(link => {
        // Everything the user can "see" about the link.
        const visible = (
            link.innerText + " " +
            (link.title || "") + " " +
            (link.getAttribute("aria-label") || "")
        ).toLowerCase();

        // Where the link actually goes.
        let actual = "";
        try {
            actual = new URL(link.href).hostname.toLowerCase();
        } catch {
            return;
        }

        for (const brand in BRANDS) {
            const brandMatch = BRANDS[brand].keywords.some(
                keyword => visible.includes(keyword.toLowerCase())
            );

            if (brandMatch && !isLegitimateBrandDomain(actual, brand)) {
                result.score += 20;
                result.findings.push(`${brand} link points to ${actual}`);
            }
        }
    });
}


/* ------------------------------------------------------------------ */
/* Login form / credential checks                                      */
/* ------------------------------------------------------------------ */

// Flags any page with a password field that is not on a known brand domain.
function analyzeForms(result) {
    const passwordFields = document.querySelectorAll('input[type="password"]');
    if (!passwordFields.length) {
        return;
    }

    const host = location.hostname.toLowerCase();

    // Is this page on ANY trusted brand's real domain?
    let trusted = false;
    for (const brand in BRANDS) {
        if (isLegitimateBrandDomain(host, brand)) {
            trusted = true;
            break;
        }
    }

    if (!trusted) {
        result.score += 15;
        result.findings.push("Login form requests credentials");
    }
}

// Combines two signals: the page asks for a password AND mentions a brand,
// but the page is not hosted on that brand's real domain.
// Example: a "PayPal" login form on paypal-secure.xyz -> +30.
function analyzeCredentialHarvesting(result) {
    const pageText = document.body.innerText.toLowerCase();
    const hasPasswordField =
        document.querySelectorAll('input[type="password"]').length > 0;
    const host = location.hostname.toLowerCase();

    if (!hasPasswordField) return;

    for (const brand in BRANDS) {
        const brandMatch = BRANDS[brand].keywords.some(
            keyword => pageText.includes(keyword.toLowerCase())
        );

        if (brandMatch && !isLegitimateBrandDomain(host, brand)) {
            result.score += 30;
            result.findings.push(`Credential request using ${brand} branding`);
        }
    }
}


/* ------------------------------------------------------------------ */
/* Page text checks                                                    */
/* ------------------------------------------------------------------ */

// Small bump for every urgency phrase ("urgent", "act now", ...).
function analyzeContent(result) {
    const text = document.body.innerText.toLowerCase();

    KEYWORDS.urgency.forEach(word => {
        if (text.includes(word)) {
            result.score += 2;
            result.findings.push("Urgency phrase: " + word);
        }
    });
}

// Larger bump for phrases that are strongly tied to phishing.
function analyzePhishingLanguage(result) {
    const text = document.body.innerText.toLowerCase();

    const phrases = [
        "verify your account",
        "account suspended",
        "unusual activity",
        "confirm your identity",
        "update your payment",
        "your account has been locked",
        "immediate action required",
        "click below",
        "verify now"
    ];

    phrases.forEach(phrase => {
        if (text.includes(phrase)) {
            result.score += 10;
            result.findings.push(`Phishing phrase: ${phrase}`);
        }
    });
}

// Flags "<brand> security" wording (e.g. "PayPal Security"), a common
// sender display name in spoofed emails.
function analyzeSenderDisplay(result) {
    const pageText = document.body.innerText.toLowerCase();

    for (const brand in BRANDS) {
        if (pageText.includes(`${brand} security`)) {
            result.score += 5;
            result.findings.push(`Uses ${brand} security wording`);
        }
    }
}


/* ------------------------------------------------------------------ */
/* Download / attachment checks                                        */
/* ------------------------------------------------------------------ */

// Flags direct links to Windows executables.
function analyzeDownloads(result) {
    document.querySelectorAll("a").forEach(link => {
        const href = link.href.toLowerCase();

        if (href.endsWith(".exe")) {
            result.score += 25;
            result.findings.push("Executable download");
        }
    });
}

// Looks at each link's URL and text for risky file types:
// executables/scripts (+25), macro-enabled Office files (+15), archives (+8).
function analyzeAttachments(result) {
    const links = document.querySelectorAll("a");

    links.forEach(link => {
        const content = (link.href + " " + link.innerText).toLowerCase();

        BAD_FILES.forEach(ext => {
            if (content.includes(ext)) {
                result.score += 25;
                result.findings.push(`Dangerous attachment (${ext})`);
            }
        });

        MACRO_FILES.forEach(ext => {
            if (content.includes(ext)) {
                result.score += 15;
                result.findings.push(`Macro-enabled document (${ext})`);
            }
        });

        ARCHIVE_FILES.forEach(ext => {
            if (content.includes(ext)) {
                result.score += 8;
                result.findings.push(`Archive attachment (${ext})`);
            }
        });
    });
}


/* ------------------------------------------------------------------ */
/* Image checks                                                        */
/* ------------------------------------------------------------------ */

// Flags images loaded from suspicious TLDs, and brand logos/images that
// are not hosted on the brand's real domain.
function analyzeImages(result) {
    document.querySelectorAll("img").forEach(img => {
        try {
            const url = new URL(img.src);
            const host = url.hostname.toLowerCase();

            if (BAD_TLDS.some(tld => host.endsWith("." + tld))) {
                result.score += 10;
                result.findings.push(`Image hosted on suspicious domain (${host})`);
            }

            for (const brand in BRANDS) {
                const imageText = img.src.toLowerCase();
                const brandMatch = BRANDS[brand].keywords.some(
                    keyword => imageText.includes(keyword.toLowerCase())
                );

                if (brandMatch && !isLegitimateBrandDomain(host, brand)) {
                    result.score += 15;
                    result.findings.push(`Possible fake ${brand} image`);
                }
            }
        } catch {
            // Image with no valid src - ignore.
        }
    });
}

// Flags images whose URL suggests a QR code ("quishing" - phishing via
// QR codes that users scan on their phone, bypassing link checks).
function analyzeQRCodeImages(result) {
    document.querySelectorAll("img").forEach(img => {
        const src = img.src.toLowerCase();

        if (src.includes("qr") || src.includes("qrcode")) {
            result.score += 10;
            result.findings.push("Possible QR code detected");
        }
    });
}


/* ------------------------------------------------------------------ */
/* Webmail-specific checks (Gmail, Outlook, Yahoo)                     */
/* ------------------------------------------------------------------ */

// Notes when the user is viewing a webmail client (informational, 0 points).
function analyzeEmailPage(result) {
    const host = location.hostname.toLowerCase();

    const emailProviders = [
        "mail.google.com",
        "outlook.office.com",
        "outlook.live.com",
        "mail.yahoo.com"
    ];

    if (emailProviders.some(provider => host.includes(provider))) {
        result.findings.push("Email message detected");
    }
}

// Flags links/buttons with wording typical of malicious email buttons.
function analyzeEmailButtons(result) {
    document.querySelectorAll("a, button").forEach(element => {
        const text = element.innerText.toLowerCase().trim();

        if (
            text.includes("sign in") ||
            text.includes("open document") ||
            text.includes("view document") ||
            text.includes("verify account") ||
            text.includes("review message")
        ) {
            result.score += 15;
            result.findings.push(`Suspicious email button (${text})`);
        }
    });
}

// Lists every link's visible text and its real destination so the user
// can compare them (informational, 0 points).
function analyzeEmailLinks(result) {
    document.querySelectorAll("a").forEach(link => {
        const text = link.innerText.trim();
        const url = link.href;

        if (text.length > 0) {
            result.findings.push(`Email link: "${text}" → ${url}`);
        }
    });
}


/* ------------------------------------------------------------------ */
/* Helpers                                                             */
/* ------------------------------------------------------------------ */

// Returns true if `host` really belongs to `brand`.
//   isLegitimateBrandDomain("mail.paypal.com", "paypal")       -> true
//   isLegitimateBrandDomain("paypal.com.verify.xyz", "paypal") -> false
function isLegitimateBrandDomain(host, brand) {
    host = host.toLowerCase();

    if (host === brand || host.endsWith("." + brand)) {
        return true;
    }

    // Exact match or a subdomain of one of the brand's real domains.
    return BRANDS[brand].domains.some(domain =>
        host === domain ||
        host.endsWith("." + domain)
    );
}


/* ------------------------------------------------------------------ */
/* Main entry point                                                    */
/* ------------------------------------------------------------------ */

// Runs every check on the current page and returns the combined result.
// Called by content.js.
function analyzePage() {
    const result = {
        score: 0,
        findings: []
    };

    analyzeDomain(result);
    analyzeLinks(result);
    analyzeIPLinks(result);
    analyzeHiddenLinks(result);
    analyzeForms(result);
    analyzeCredentialHarvesting(result);
    analyzeContent(result);
    analyzePhishingLanguage(result);
    analyzeEmailButtons(result);
    analyzeDownloads(result);
    analyzeAttachments(result);
    analyzeImages(result);
    analyzeQRCodeImages(result);
    analyzeBrand(result);
    analyzeSenderDisplay(result);
    analyzeMismatchedLinks(result);
    analyzeEmailPage(result);
    analyzeEmailLinks(result);

    result.risk = getRiskLevel(result.score);

    return result;
}
