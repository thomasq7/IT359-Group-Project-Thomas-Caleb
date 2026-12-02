/*
 * run_tests.js - quick automated tests for the PhishGuard detection logic.
 *
 * Runs rules.js + analyzer.js inside Node with a tiny fake "page"
 * (no browser and no npm packages needed).
 *
 *     node tests/run_tests.js
 */

const fs = require("fs");
const path = require("path");
const vm = require("vm");

const EXT = path.join(__dirname, "..", "src", "extension");

// Builds a fake browser page: a hostname, some visible text, links,
// images and (optionally) a password field.
function fakePage({ host, text = "", links = [], images = [], password = false }) {
    const anchors = links.map(l => ({
        href: l.href,
        innerText: l.text || "",
        title: "",
        getAttribute: () => null
    }));
    const imgs = images.map(src => ({ src }));

    return {
        location: { hostname: host },
        URL,
        document: {
            body: { innerText: text },
            querySelectorAll(selector) {
                if (selector === "a" || selector === "a, button") return anchors;
                if (selector === "img") return imgs;
                if (selector.includes("password")) return password ? [{}] : [];
                return [];
            }
        }
    };
}

// Loads the extension's code into the fake page and runs analyzePage().
function analyze(page) {
    const context = vm.createContext(fakePage(page));
    for (const file of ["rules.js", "analyzer.js"]) {
        vm.runInContext(fs.readFileSync(path.join(EXT, file), "utf8"), context);
    }
    return { result: vm.runInContext("analyzePage()", context), context };
}

let passed = 0;
let failed = 0;

function check(name, condition, detail = "") {
    if (condition) {
        passed++;
        console.log("  PASS  " + name);
    } else {
        failed++;
        console.log("  FAIL  " + name + (detail ? "  -> " + detail : ""));
    }
}

console.log("\nPhishGuard tests\n");

// 1. Risk level thresholds
{
    const { context } = analyze({ host: "example.com" });
    const level = s => vm.runInContext(`getRiskLevel(${s})`, context);
    check("score 0 is LOW", level(0) === "LOW");
    check("score 25 is MEDIUM", level(25) === "MEDIUM");
    check("score 50 is HIGH", level(50) === "HIGH");
    check("score 75 is CRITICAL", level(75) === "CRITICAL");
}

// 2. Brand domain validation
{
    const { context } = analyze({ host: "example.com" });
    const legit = (h, b) => vm.runInContext(`isLegitimateBrandDomain("${h}", "${b}")`, context);
    check("mail.paypal.com is real PayPal", legit("mail.paypal.com", "paypal") === true);
    check("paypal.com.verify.xyz is NOT PayPal", legit("paypal.com.verify.xyz", "paypal") === false);
    check("paypal-secure.xyz is NOT PayPal", legit("paypal-secure.xyz", "paypal") === false);
}

// 3. A clean, legitimate page should score 0
{
    const { result } = analyze({
        host: "github.com",
        text: "Welcome to the project page.",
        links: [{ href: "https://github.com/about", text: "About" }]
    });
    check("legitimate page scores 0", result.score === 0, `score=${result.score}`);
}

// 4. Fake login page: brand name in a .xyz domain + password field + urgent wording
{
    const { result } = analyze({
        host: "paypal-secure.xyz",
        text: "PayPal login. Unusual activity detected. Verify your account immediately.",
        password: true
    });
    check("fake brand login page is HIGH or CRITICAL",
        result.risk === "HIGH" || result.risk === "CRITICAL",
        `score=${result.score} risk=${result.risk}`);
    check("reports suspicious .xyz ending",
        result.findings.some(f => f.includes(".xyz")));
    check("reports brand impersonation",
        result.findings.some(f => f.includes("impersonating paypal")));
}

// 5. Email-style page with an IP link, shortener and executable attachment
{
    const { result } = analyze({
        host: "example.com",
        links: [
            { href: "http://192.168.44.12/login.php", text: "Login" },
            { href: "https://bit.ly/abc123", text: "Track package" },
            { href: "https://example.com/Invoice_8841.pdf.exe", text: "Invoice" }
        ]
    });
    check("detects IP address link", result.findings.some(f => f.startsWith("IP address link")));
    check("detects URL shortener", result.findings.includes("Shortened URL detected"));
    check("detects executable download", result.findings.includes("Executable download"));
}

console.log(`\n${passed} passed, ${failed} failed\n`);
process.exit(failed ? 1 : 0);
