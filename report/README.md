Thomas Quintas & Caleb Sauer 

IT 359-001 

Professor Sanders 

12-3-26 

PhishGuard 

1. Introduction & Purpose 

1.1 The Problem 

	Phishing remains to be the most common way attackers attempt to exploit people and their personal data. In the FBI Internet Crime Complain Center (IC3) 2025 Internet Crime Report, phishing and spoofing were tied for the most frequently reported crime type with a total of 191,561 complaints in 2025. Attackers are likely to impersonate well-known brands and organizations like Microsoft, PayPal, Amazon, banks, and more. The way of reaching these victims comes from fake websites, emails, and malicious links and photo attachments. On the unlikely end a person fails victim to this attack; it usually leads to stolen account information like usernames and passwords as well as malware infection, fraud, and unauthorized access to an account. The reason why this attack is so common is because “professional” attackers can reconstruct an email or webpage that looks almost identical to a real one used by that trusted organization. At first glance, the phishing page looks legitimate, but looking closely, there are small clues that can let a user know it’s fake. A domain name ending in .xyz or.click instead of .com or .org is a red flag. Another thing to look for is messages that tell users to act urgently to fix a problem that doesn’t even exist. These are just a few examples of what a phishing attack can look like, and if these examples are in a phishing page or email, you should think twice before making any decisions.  

1.2 What Is PhishGuard 

	PhishGuard is a Google Chrome browser extension designed to help users identify phishing websites and suspicious email content while browsing the internet. Rather than relying solely on user judgment, the extension provides automated analysis of websites and web-based email content. The extension operates directly within the user's browser and evaluates multiple phishing indicators in real time. When suspicious characteristics are detected, a risk score is calculated and displayed to the user through warning banners or popup notifications. The goal of PhishGuard is to provide users with immediate feedback regarding potential phishing threats before sensitive information is entered. The project focuses on identifying common phishing indicators using rule-based detection methods, helping users recognize threats without transmitting browsing data to external servers. 

 

1.3 Our Scope 

The scope of PhishGuard includes the detection of common phishing indicators found in websites and webmail environments. The extension performs analysis in three primary areas: Website analysis, Email content analysis, and Brand verification analysis. The extension evaluates suspicious domains, shortened URLs, impersonated brands, mismatched hyperlinks, credential harvesting attempts, suspicious language, dangerous attachments, and QR-code phishing techniques. While the system provides real-time detection and alerts, it does not currently replace enterprise security solutions or perform external threat intelligence lookups. The project prioritizes privacy, ease of deployment, and local browser-based protection. 

2. Technical Implementation 

2.1 Architecture 

PhishGuard utilizes a browser extension architecture composed of multiple JavaScript files that work together to analyze webpages and email content. The extension operates entirely within Google Chrome and performs all analysis locally. The workflow follows several stages: a user opens a webpage or email, then the content script reads visible page content, after that detection modules perform phishing-related checks, then risk scores are calculated, finally a warning is displayed when suspicious activity is identified. The architecture consists primarily of: content.js for webpage inspection, analyzer.js for content analysis, rules.js for phishing detection logic, and user interface components for notifications. This design allows the extension to function automatically without requiring user interaction. Based on the project architecture presented in the system design, webpages and emails pass through a detection engine where multiple checks contribute to an overall risk score. The final score is categorized into risk levels ranging from Low to Critical. 

2.2 Detection Checks 

PhishGuard uses multiple rule-based detection checks to identify potential phishing indicators. Rather than relying on a single warning sign, the extension combines multiple signals to improve accuracy. Website analysis includes suspicious top-level domains (.click, .xyz, .loan, .top), URL shortening services, brand impersonation, hyperlink mismatches, and IP-address-based URLs. Email analysis includes suspicious language patterns, credential harvesting attempts, malicious attachments, macro-enabled documents, QR-code phishing attempts, and malicious action buttons. Each detected indicator contributes points toward an overall phishing score that determines the final risk of classification. 

2.3 Brand Verification 

Brand impersonation is one of the primary techniques used in phishing attacks. To combat this, PhishGuard contains a database of trusted organizations and their legitimate domains. When webpage content references a recognizable organization, the extension compares the current website domain against known legitimate domains associated with that brand. If branding exists but the domain does not match authorized domains, additional risk points are assigned. For example: Legitimate: mail.paypal.com, Suspicious: paypal.verify-secure.xyz. This verification process helps identify fraudulent websites that attempt to imitate trusted companies while operating from unrelated domains. The extension code checks whether the current host exactly matches or ends with a legitimate brand domain before marking it as trusted. 

2.4 Real-Time Scanning in Webmail 

A unique feature of PhishGuard is its ability to scan webmail platforms while users read messages. Many users interact with email through browser-based clients such as Gmail and Outlook, making browser-level protection especially valuable. The extension monitors page content and evaluates email messages for common phishing characteristics. Suspicious language, credential requests, dangerous links, malicious attachments, and QR-code based attacks are examined. When indicators are identified, users receive immediate feedback without leaving their email client. Because the browser is continuously monitored, newly loaded content can also be reanalyzed automatically. 

2.5 User Interface 

The user interface was designed for simplicity and immediate visibility. When a phishing threat is identified, a warning banner and popup notification present the user with the risk level and the reasons behind the detection. Risk levels provide users with a clear understanding of the threat of severity: Low, Medium, High, and Critical. Providing explanations alongside warnings helps educate users while also allowing them to make informed decisions regarding website safety. 

2.6 Testing 

Testing was performed using both legitimate websites and potentially suspicious scenarios. Various platforms were evaluated to verify scoring accuracy and system functionality. Results showed: Instagram had a score of 0 and included a low risk, Facebook had a score of 0 and included a low risk, GitHub had a score from anywhere from 0 to 250 and had a risk anywhere from low to high, and Outlook had a score anywhere from 40 to 90 and had a risk anywhere from medium to high. Testing demonstrated that the extension successfully detects multiple phishing indicators and responds in real time. Results also revealed areas for improvement, particularly involving false positives on some legitimate websites and dynamic email environments. 

3. Justification & Analysis 

3.1 Why a Browser Extension 

A browser extension was selected because it allows phishing detection to occur at the point where users most commonly encounter attacks. Modern phishing campaigns frequently occur through webpages, webmail platforms, and browser-based interactions. Unlike standalone applications, browser extensions can provide immediate analysis without requiring users to manually submit suspicious URLs. This improves both convenience and effectiveness. 

3.2 Why Rule-Based Scoring 

Rule-based scoring was selected because it provides transparency and simplicity. Users and developers can understand exactly why a website was flagged. The scoring system allows multiple indicators to contribute to a threat assessment rather than relying on a single detection method. This approach reduces dependence on any one signal and improves flexibility when identifying phishing attempts. 

3.3 Why Local-Only Analysis 

Privacy was an important design consideration. Performing analysis entirely within the browser ensures browsing data remains on the user's device. Benefits include improved privacy, faster processing, reduced network dependency, and lower infrastructure requirements. Because no information leaves the user system during analysis, users receive protection without sacrificing privacy. The architecture specifically operates locally and processes content directly within the browser. 

3.4 Analysis of Results and False Positives 

Initial testing demonstrated that PhishGuard successfully detects suspicious domains, credential harvesting attempts, and brand impersonation scenarios. Real-time notifications functioned as intended and provided immediate user feedback. However, some false positives occurred on legitimate websites such as GitHub and Outlook. This behavior highlights the challenge of balancing sensitivity with accuracy. Modern websites often contain characteristics that resemble phishing indicators, particularly when authentication forms or external resources are involved. Future improvements should focus on refining validation logic and reducing unnecessary alerts. 

3.5 Security Review of Extension 

Because browser extensions execute within a user's browser environment, security considerations were incorporated into the project design. Security strengths include local processing of data, no collection of user credentials, no external transmission of analyzed content, and use of trusted domain verification. Potential risks include outdated trusted-domain lists, increased false positives, and extension maintenance requirements. Overall, the security benefits outweigh the risks when proper maintenance and updates are performed. 

3.6 Limitations 

Several limitations currently exist within the project. These include rule-based detection may miss sophisticated phishing attacks, dynamic websites can create inconsistent results, new phishing domains require updated detection rules, no integration with external threat intelligence feeds, and no machine learning analysis is currently implemented. These limitations provide opportunities for future enhancement and research. 

4. Conclusion 

PhishGuard was developed to provide browser-based phishing detection through real-time analysis of websites and email content. By combining website analysis, email inspection, brand verification, and risk-based scoring, the extension helps users identify phishing threats before interacting with potentially malicious content. Testing demonstrated that the system can successfully identify multiple phishing indicators while operating entirely within the browser. Although some false positives remain, the project establishes a strong foundation for future development. Future enhancements could include machine learning integration, threat intelligence feeds, automated domain validation, and improved phishing detection accuracy. Overall, PhishGuard demonstrates how browser extensions can provide practical and accessible phishing protection while maintaining user privacy. 

References 

Federal Bureau of Investigation, Internet Crime Complaint Center. (2026). 2025 Internet crime report. https://www.ic3.gov/AnnualReport/Reports/2025_IC3Report.pdf  

Anti-Phishing Working Group. (2026). Phishing activity trends report, 4th quarter 2025. https://docs.apwg.org/reports/apwg_trends_report_q4_2025.pdf  

Google. (n.d.). What is Manifest V3? Chrome for Developers. https://developer.chrome.com/docs/extensions/develop/migrate/what-is-mv3  

Google. (n.d.). Content scripts. Chrome for Developers. https://developer.chrome.com/docs/extensions/develop/concepts/content-scripts  

Zhang, Y., Hong, J. I., & Cranor, L. F. (2007). CANTINA: A content-based approach to detecting phishing web sites. In Proceedings of the 16th International Conference on World Wide Web (pp. 639–648). ACM. https://doi.org/10.1145/1242572.1242659  

Mozilla. (n.d.). MutationObserver. MDN Web Docs. https://developer.mozilla.org/en-US/docs/Web/API/MutationObserver  

Cybersecurity and Infrastructure Security Agency, National Security Agency, Federal Bureau of Investigation, & Multi-State Information Sharing and Analysis Center. (2023). Phishing guidance: Stopping the attack cycle at phase one. https://www.cisa.gov/resources-tools/resources/phishing-guidance-stopping-attack-cycle-phase-one  
