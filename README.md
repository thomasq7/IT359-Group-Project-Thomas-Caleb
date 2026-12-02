# PhishGuard: Phishing Detection Browser Extension

**IT 359 Group Project**, Thomas Quintas & Caleb Sauer

PhishGuard is a Google Chrome extension that scans the websites and webmail messages you open, looks for common signs of phishing, and warns you with a color-coded risk banner before you click, log in, or download anything.

📘 **Project report:** [`report/PhishGuard-Report.pdf`](report/PhishGuard-Report.pdf)
📄 **Presentation slides:** [`docs/IT359-Presentation.pdf`](docs/IT359-Presentation.pdf)
📋 **Project plan:** [`docs/project-plan.md`](docs/project-plan.md)

---

## Table of Contents

1. [Purpose](#purpose)
2. [Features](#features)
3. [How It Works](#how-it-works)
4. [Repository Structure](#repository-structure)
5. [Dependencies](#dependencies)
6. [Setup and Installation](#setup-and-installation)
7. [Usage Guide](#usage-guide)
8. [Running the Tests](#running-the-tests)
9. [Scoring Reference](#scoring-reference)
10. [Limitations and Future Work](#limitations-and-future-work)

---

## Purpose

The FBI's IC3 Internet Crime Report ranked phishing as the most-reported internet crime. Attackers pose as trusted companies like Microsoft, PayPal, Amazon, and banks to steal passwords, install malware, and commit financial fraud. Because many phishing pages look legitimate, users often can't tell they're being targeted until it's too late.

PhishGuard gives users an immediate second opinion. It:

- checks pages **automatically** as they load, including emails opened in Gmail or Outlook on the web,
- assigns a **risk score (0–100+) and level** (Low / Medium / High / Critical),
- **explains why** the page was flagged so users learn the warning signs themselves,
- runs **entirely on your machine**, so no browsing data is sent anywhere.

---

## Features

| Website analysis | Email analysis | Content analysis |
|---|---|---|
| Suspicious domain endings (`.xyz`, `.top`, `.click`, `.loan`) | Urgent / threatening language | Trusted-brand verification (~80 brands) |
| URL shorteners (`bit.ly`, `tinyurl.com`) | Credential-harvesting login forms | Fake branding detection (logos/images) |
| Brand impersonation in the domain | Dangerous attachments (`.exe`, `.js`, `.ps1`, …) | Real-time risk scoring |
| Mismatched links (text says PayPal, link goes elsewhere) | Macro-enabled Office documents | Re-scans when the page changes |
| Links to raw IP addresses | QR-code phishing ("quishing") | |
| | Malicious email buttons ("View document", "Sign in") | |

---

## How It Works

```
 Website / Email  →  content.js  →  analyzer.js + rules.js  →  Risk scoring  →  User alert
 (user opens a      (reads the     (run each detection        (points are      (banner on the
  page or email)     page)          check)                     added up)        page + popup)
```

1. **`content.js`** is injected into every page. It calls `analyzePage()` when the page loads and again whenever the page changes (debounced 1.5 s, so Gmail/Outlook emails are re-checked as you open them).
2. **`analyzer.js`** runs ~18 independent checks. Each check adds points and a plain-English finding when it detects an indicator.
3. **`rules.js`** holds the data the checks use: brand → real-domain list, suspicious TLDs, shorteners, keywords, and risky file extensions. New rules can be added here without touching the logic.
4. The total score is converted to a risk level, and a **banner** is drawn at the top of the page. Clicking the **toolbar icon** opens **`popup.html`/`popup.js`**, which shows the same result.

**Key idea (brand verification):** a page or link that *mentions* a brand is only trusted if its hostname actually belongs to that brand:

```js
isLegitimateBrandDomain("mail.paypal.com", "paypal")        // true  ✓
isLegitimateBrandDomain("paypal.com.verify-login.xyz", "paypal") // false ✗
```

---

## Repository Structure

```
IT359-Group-Project-Thomas-Caleb/
├── src/
│   ├── extension/              ← the Chrome extension (load this folder in Chrome)
│   │   ├── manifest.json       ← extension config (Manifest V3, permissions, scripts)
│   │   ├── rules.js            ← detection data: brands, TLDs, keywords, file types
│   │   ├── analyzer.js         ← detection engine: all analyze*() checks + scoring
│   │   ├── content.js          ← runs on each page, shows the warning banner
│   │   ├── popup.html          ← toolbar popup layout
│   │   └── popup.js            ← fills the popup with the current page's result
│   └── python-prototype/
│       └── phishing_analyzer.py ← early Python version of the rule set (see note below)
├── tests/
│   └── run_tests.js            ← automated tests for the detection logic (Node.js)
├── examples/
│   ├── phishing_emails.py      ← sample phishing emails (fake, safe)
│   └── real_emails.py          ← sample legitimate emails (false-positive checks)
├── report/
│   └── PhishGuard-Report.pdf   ← project report (PDF)
├── docs/
│   ├── IT359-Presentation.pdf  ← presentation slides
│   └── project-plan.md         ← original project plan
├── requirements.txt            ← dependency notes (none required)
├── .gitignore
└── README.md
```

> **About the Python prototype:** we first planned PhishGuard as a Python command-line email analyzer (see the project plan). We moved to a browser extension so users get warnings in real time instead of having to copy emails into a separate tool. The Python rule set was ported to JavaScript in `rules.js`. The prototype file is kept to show the project's history, and its helper functions can still be imported and run.

---

## Dependencies

PhishGuard has **no third-party libraries**.

| Component | Requirement |
|---|---|
| Chrome extension | Google Chrome 88+ (or another Chromium browser: Edge, Brave, Opera) with Manifest V3 |
| Tests | [Node.js](https://nodejs.org/) 16+ (built-in `fs`, `path`, `vm` modules only) |
| Python prototype (optional) | Python 3.8+ (standard library only: `re`, `email`, `html.parser`, `urllib.parse`) |

Browser APIs used: `chrome.tabs`, `chrome.runtime` messaging, `MutationObserver`, `URL`.
Extension permissions: `activeTab`, `tabs`, and host access to `<all_urls>` (so the content script can scan any page).

---

## Setup and Installation

### 1. Download the code

```bash
git clone https://github.com/thomasq7/IT359-Group-Project-Thomas-Caleb.git
cd IT359-Group-Project-Thomas-Caleb
```

Or on GitHub, click **Code → Download ZIP** and extract it.

### 2. Load the extension in Chrome

1. Open Chrome and go to **`chrome://extensions`**.
2. Turn on **Developer mode** (toggle in the top-right corner).
3. Click **Load unpacked**.
4. Select the **`src/extension`** folder (the folder that contains `manifest.json`).
5. PhishGuard now appears in your extensions list. Click the puzzle-piece icon in the toolbar and **pin** PhishGuard so its icon is always visible.

### 3. (Optional) Allow scanning of local files

To test PhishGuard on HTML files saved on your computer, open the PhishGuard **Details** page in `chrome://extensions` and turn on **Allow access to file URLs**.

### 4. After editing the code

On `chrome://extensions`, click the **↻ reload** button on the PhishGuard card, then refresh the page you're testing.

---

## Usage Guide

PhishGuard runs on its own once it's installed.

### Browsing websites

Open any website. If PhishGuard finds anything suspicious (score > 0), a banner appears across the top of the page:

| Banner color | Risk level | Score |
|---|---|---|
| 🟢 Green | LOW | 1 – 24 |
| 🟡 Yellow | MEDIUM | 25 – 49 |
| 🟠 Orange | HIGH | 50 – 74 |
| 🔴 Red | CRITICAL | 75+ |

The banner lists every finding, for example:

```
🛡️ PhishGuard | Score: 95 | Risk: CRITICAL
• Suspicious domain ending (.xyz)
• Login form requests credentials
• Credential request using paypal branding
• Phishing phrase: unusual activity
• Website may be impersonating paypal
```

Click **✕** to dismiss the banner. It stays hidden until the findings change.

If the page is clean (score 0), no banner is shown.

### Checking an email

1. Open Gmail (`mail.google.com`), Outlook (`outlook.live.com` / `outlook.office.com`) or Yahoo Mail in Chrome.
2. Open an email. PhishGuard re-scans about 1.5 seconds after the email loads.
3. Look at the banner. For emails it also lists each link's visible text next to its **real destination**, e.g.
   `Email link: "www.paypal.com/verify" → http://paypa1-secure.com.verify-login.xyz/signin`,
   which makes disguised links easy to spot.

### Using the toolbar popup

Click the **PhishGuard icon** in the Chrome toolbar at any time to see the current tab's **score, risk level and full list of findings**, even if you dismissed the banner.

### Example results (from our testing)

| Site | Score | Risk |
|---|---|---|
| Instagram | 0 | Low |
| Facebook | 0 | Low |
| GitHub | 0–25 | Low–High |
| Outlook (inbox with emails) | 40–90 | Medium–High |

Higher scores on GitHub and Outlook are partly **false positives**: those pages contain "Sign in" buttons and many links. See [Limitations](#limitations-and-future-work).

### Trying it with sample emails

`examples/phishing_emails.py` and `examples/real_emails.py` contain safe, fake sample emails (a PayPal spoof, a Microsoft password scam with an IP-address link, a CEO gift-card scam, and an invoice with a `.pdf.exe` attachment, plus four legitimate emails). To try them, paste one into an email draft to yourself, or into a local HTML file with file-URL access enabled (Setup step 3), and compare PhishGuard's findings for the phishing versus the legitimate samples.

### Adding your own rules

Open `src/extension/rules.js`:

- **New brand:** add `brandname: ["realdomain.com"]` to `BRAND_DOMAINS`
- **New suspicious TLD:** add it to `BAD_TLDS`
- **New URL shortener:** add it to `SHORTENERS`
- **New risky file type:** add it to `BAD_FILES`, `MACRO_FILES` or `ARCHIVE_FILES`

Then reload the extension (Setup step 4).

---

## Running the Tests

The test script loads `rules.js` and `analyzer.js` into Node.js with a small simulated web page, so you don't need a browser or any packages:

```bash
node tests/run_tests.js
```

Expected output:

```
PhishGuard tests

  PASS  score 0 is LOW
  PASS  score 25 is MEDIUM
  PASS  score 50 is HIGH
  PASS  score 75 is CRITICAL
  PASS  mail.paypal.com is real PayPal
  PASS  paypal.com.verify.xyz is NOT PayPal
  PASS  paypal-secure.xyz is NOT PayPal
  PASS  legitimate page scores 0
  PASS  fake brand login page is HIGH or CRITICAL
  PASS  reports suspicious .xyz ending
  PASS  reports brand impersonation
  PASS  detects IP address link
  PASS  detects URL shortener
  PASS  detects executable download

14 passed, 0 failed
```

**Python prototype (optional):**

```bash
cd src/python-prototype
python3 -c "import phishing_analyzer as p; print(p.fake_brand('paypa1-secure.com'))"
# → paypal   (the look-alike "paypa1" is recognized as PayPal impersonation)
```

---

## Scoring Reference

| Check | Points | Triggered by |
|---|---|---|
| Credential harvesting | +30 | Password field + brand mentioned + not on brand's real domain |
| Brand impersonation | +25 | Site hostname contains a brand name but isn't that brand's domain |
| Dangerous attachment / executable | +25 | Link to `.exe`, `.scr`, `.js`, `.vbs`, `.bat`, `.ps1`, `.hta`, … |
| Mismatched brand link | +20 | Link text mentions a brand, URL goes elsewhere |
| Suspicious TLD | +15 | Site ends in `.xyz`, `.top`, `.click`, `.loan` |
| IP-address link | +15 | Link points to e.g. `http://192.168.44.12/` |
| Login form on untrusted site | +15 | Password field on a domain not in the brand list |
| Macro-enabled document | +15 | `.docm`, `.xlsm`, `.pptm` |
| Suspicious email button | +15 | "Sign in", "View document", "Verify account", … |
| Fake brand image | +15 | Brand logo/image hosted off the brand's domain |
| Phishing phrase | +10 each | "verify your account", "unusual activity", … |
| URL shortener | +10 | `bit.ly`, `tinyurl.com` |
| Generic link text | +10 | Link text is exactly "click here", "verify now", … |
| Image on suspicious domain | +10 | Image loaded from a bad TLD |
| QR code | +10 | Image URL contains "qr" |
| Archive attachment | +8 | `.zip`, `.rar`, `.7z`, `.iso` |
| Brand "security" wording | +5 | e.g. "PayPal Security" |
| Urgency phrase | +2 each | "urgent", "act now", "immediately" |

---

## Limitations and Future Work

**Current limitations**

- **False positives** on legitimate sites with many login buttons/links (notably GitHub and Outlook).
- Rule-based detection only works for the brands, TLDs and phrases in `rules.js`. New attack patterns need new rules.
- Dynamic webmail clients (Gmail, Outlook) change their page layout often, which makes scanning them harder.
- QR-code detection only looks at the image URL. It does not decode the QR code.
- PhishGuard is a **warning tool, not a guarantee**. Always verify suspicious messages with the sender through another channel.

**Future enhancements**

- Use threat-intelligence feeds and known-good/known-bad domain databases instead of hand-maintained lists.
- Add machine-learning / AI-assisted scoring to improve accuracy.
- Validate organizations and their legitimate websites automatically to cut down on manual rule upkeep.
- Reduce false alarms on trusted sites like GitHub and Outlook.

---

*Built for IT 359 at Illinois State University. For educational purposes. All phishing samples in this repository are fake and harmless.*
