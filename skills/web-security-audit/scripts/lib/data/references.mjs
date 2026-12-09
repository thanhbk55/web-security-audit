// Reference catalogue. Rules cite these by key so that every finding points
// at a primary source (standard, vendor documentation or public guidance).

const rfc = (n, title) => ({ title: `RFC ${n}: ${title}`, url: `https://www.rfc-editor.org/rfc/rfc${n}` });
const mdnHeader = (name) => ({ title: `MDN: ${name}`, url: `https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/${name}` });
const owaspCheat = (file, title) => ({ title: `OWASP Cheat Sheet: ${title}`, url: `https://cheatsheetseries.owasp.org/cheatsheets/${file}.html` });
const wstg = (path, title) => ({ title: `OWASP WSTG: ${title}`, url: `https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/${path}` });

export const REFERENCES = {
  // Standards
  'rfc1912': rfc(1912, 'Common DNS Operational and Configuration Errors'),
  'rfc2182': rfc(2182, 'Selection and Operation of Secondary DNS Servers'),
  'rfc5280': rfc(5280, 'Internet X.509 Public Key Infrastructure Certificate and CRL Profile'),
  'rfc5321': rfc(5321, 'Simple Mail Transfer Protocol'),
  'rfc6376': rfc(6376, 'DomainKeys Identified Mail (DKIM) Signatures'),
  'rfc6797': rfc(6797, 'HTTP Strict Transport Security (HSTS)'),
  'rfc7208': rfc(7208, 'Sender Policy Framework (SPF)'),
  'rfc7505': rfc(7505, 'A "Null MX" No Service Resource Record'),
  'rfc8301': rfc(8301, 'Cryptographic Algorithm and Key Usage Update to DKIM'),
  'rfc8460': rfc(8460, 'SMTP TLS Reporting'),
  'rfc8461': rfc(8461, 'SMTP MTA Strict Transport Security (MTA-STS)'),
  'rfc8659': rfc(8659, 'DNS Certification Authority Authorization (CAA) Resource Record'),
  'rfc8996': rfc(8996, 'Deprecating TLS 1.0 and TLS 1.1'),
  'rfc9116': rfc(9116, 'A File Format to Aid in Security Vulnerability Disclosure (security.txt)'),
  'rfc9364': rfc(9364, 'DNS Security Extensions (DNSSEC)'),
  'rfc9525': rfc(9525, 'Service Identity in TLS'),
  'rfc9846': rfc(9846, 'The Transport Layer Security (TLS) Protocol Version 1.3'),
  'rfc9905': rfc(9905, 'Deprecating the Use of SHA-1 in DNSSEC Signature Algorithms'),
  'rfc9989': rfc(9989, 'Domain-Based Message Authentication, Reporting, and Conformance (DMARC)'),
  'cabf-br': { title: 'CA/Browser Forum: Baseline Requirements for TLS Server Certificates', url: 'https://github.com/cabforum/servercert/blob/main/docs/BR.md' },
  'w3c-csp3': { title: 'W3C: Content Security Policy Level 3', url: 'https://www.w3.org/TR/CSP3/' },
  'w3c-mixed-content': { title: 'W3C: Mixed Content', url: 'https://www.w3.org/TR/mixed-content/' },
  'w3c-sri': { title: 'W3C: Subresource Integrity', url: 'https://www.w3.org/TR/SRI/' },

  // MDN
  'mdn-tls': { title: 'MDN: Transport Layer Security', url: 'https://developer.mozilla.org/en-US/docs/Web/Security/Transport_Layer_Security' },
  'mdn-tls-guide': { title: 'MDN: TLS configuration guide (HTTP redirection)', url: 'https://developer.mozilla.org/en-US/docs/Web/Security/Practical_implementation_guides/TLS' },
  'mdn-hsts': mdnHeader('Strict-Transport-Security'),
  'mdn-mixed-content': { title: 'MDN: Mixed content', url: 'https://developer.mozilla.org/en-US/docs/Web/Security/Mixed_content' },
  'mdn-csp': { title: 'MDN: Content Security Policy (CSP)', url: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP' },
  'mdn-xcto': mdnHeader('X-Content-Type-Options'),
  'mdn-xfo': mdnHeader('X-Frame-Options'),
  'mdn-frame-ancestors': { title: 'MDN: CSP frame-ancestors', url: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy/frame-ancestors' },
  'mdn-referrer-policy': mdnHeader('Referrer-Policy'),
  'mdn-permissions-policy': mdnHeader('Permissions-Policy'),
  'mdn-coop': mdnHeader('Cross-Origin-Opener-Policy'),
  'mdn-corp': mdnHeader('Cross-Origin-Resource-Policy'),
  'mdn-cors': { title: 'MDN: Cross-Origin Resource Sharing (CORS)', url: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS' },
  'mdn-set-cookie': mdnHeader('Set-Cookie'),
  'mdn-samesite': { title: 'MDN: Set-Cookie SameSite attribute', url: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie#samesitesamesite-value' },
  'mdn-x-xss-protection': mdnHeader('X-XSS-Protection'),
  'mdn-sri': { title: 'MDN: Subresource Integrity', url: 'https://developer.mozilla.org/en-US/docs/Web/Security/Subresource_Integrity' },
  'mdn-subdomain-takeover': { title: 'MDN: Subdomain takeovers', url: 'https://developer.mozilla.org/en-US/docs/Web/Security/Subdomain_takeovers' },

  // OWASP
  'owasp-headers': { title: 'OWASP Secure Headers Project', url: 'https://owasp.org/www-project-secure-headers/' },
  'owasp-csp': owaspCheat('Content_Security_Policy_Cheat_Sheet', 'Content Security Policy'),
  'owasp-session': owaspCheat('Session_Management_Cheat_Sheet', 'Session Management'),
  'owasp-csrf': owaspCheat('Cross-Site_Request_Forgery_Prevention_Cheat_Sheet', 'Cross-Site Request Forgery Prevention'),
  'owasp-secrets': owaspCheat('Secrets_Management_Cheat_Sheet', 'Secrets Management'),
  'owasp-error-handling': owaspCheat('Error_Handling_Cheat_Sheet', 'Error Handling'),
  'owasp-third-party-js': owaspCheat('Third_Party_Javascript_Management_Cheat_Sheet', 'Third Party JavaScript Management'),
  'owasp-cors': wstg('11-Client-side_Testing/07-Testing_Cross_Origin_Resource_Sharing', 'Testing Cross Origin Resource Sharing'),
  'owasp-fingerprint': wstg('01-Information_Gathering/02-Fingerprint_Web_Server', 'Fingerprint Web Server'),
  'owasp-subdomain-takeover': wstg('02-Configuration_and_Deployment_Management_Testing/10-Test_for_Subdomain_Takeover', 'Test for Subdomain Takeover'),
  'owasp-a06': { title: 'OWASP Top 10 (2021) A06: Vulnerable and Outdated Components', url: 'https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/' },
  'cwe-209': { title: 'CWE-209: Generation of Error Message Containing Sensitive Information', url: 'https://cwe.mitre.org/data/definitions/209.html' },
  'cwe-798': { title: 'CWE-798: Use of Hard-coded Credentials', url: 'https://cwe.mitre.org/data/definitions/798.html' },
  'portswigger-cors': { title: 'PortSwigger Web Security Academy: CORS', url: 'https://portswigger.net/web-security/cors' },

  // Japan
  'ipa-secure-website': { title: 'IPA「安全なウェブサイトの作り方」', url: 'https://www.ipa.go.jp/security/vuln/websecurity/about.html' },
  'ipa-tls': { title: 'IPA / CRYPTREC「TLS暗号設定ガイドライン」', url: 'https://www.ipa.go.jp/security/crypto/guideline/ssl_crypt_config.html' },
  'jp-dmarc-request': { title: '総務省・警察庁・経済産業省「フィッシング対策の強化について（DMARC導入の要請）」', url: 'https://www.soumu.go.jp/menu_news/s-news/01kiban18_01000184.html' },
  'jprs-dnssec': { title: 'JPRS: DNSSEC 関連情報', url: 'https://jprs.jp/dnssec/' },
  'jprs-whois': { title: 'JPRS WHOIS の表示項目', url: 'https://jprs.jp/about/dom-search/jprs-whois/whois-guide-view.html' },

  // Operators and vendors
  'hsts-preload': { title: 'HSTS Preload List submission requirements', url: 'https://hstspreload.org/' },
  'google-sender': { title: 'Google: Email sender guidelines', url: 'https://support.google.com/a/answer/81126' },
  'yahoo-sender': { title: 'Yahoo: Sender best practices', url: 'https://senders.yahooinc.com/best-practices/' },
  'securitytxt-org': { title: 'security.txt project', url: 'https://securitytxt.org/' },
  'icann-dnssec': { title: 'ICANN: DNSSEC – What Is It and Why Is It Important?', url: 'https://www.icann.org/resources/pages/dnssec-what-is-it-why-important-2019-03-05-en' },
  'icann-rdap': { title: 'ICANN: Registration Data Access Protocol (RDAP)', url: 'https://www.icann.org/rdap' },
  'icann-epp-status': { title: 'ICANN: EPP Status Codes', url: 'https://www.icann.org/resources/pages/epp-status-codes-2014-06-16-en' },
  'sansec-polyfill': { title: 'Sansec: Polyfill supply chain attack', url: 'https://sansec.io/research/polyfill-supply-chain-attack' },
  'endoflife': { title: 'endoflife.date', url: 'https://endoflife.date/' },
  'php-supported': { title: 'PHP: Supported Versions', url: 'https://www.php.net/supported-versions.php' },
  'apache-httpd': { title: 'Apache HTTP Server Project', url: 'https://httpd.apache.org/' },
  'ms-iis-lifecycle': { title: 'Microsoft Lifecycle: Internet Information Services (IIS)', url: 'https://learn.microsoft.com/en-us/lifecycle/products/internet-information-services-iis' },
  'openssl-policy': { title: 'endoflife.date: OpenSSL', url: 'https://endoflife.date/openssl' },
  'drupal7-eol': { title: 'Drupal 7 End of Life (PSA-2023-06-07)', url: 'https://www.drupal.org/psa-2023-06-07' },
  'wordpress-supported': { title: 'WordPress: Supported Versions', url: 'https://wordpress.org/documentation/article/supported-versions/' },
  'jquery-support': { title: 'jQuery: Support', url: 'https://jquery.com/support/' },
  'jqueryui-advisory': { title: 'GitHub Advisory GHSA-9gj3-hwp5-pmwc (jQuery UI)', url: 'https://github.com/advisories/GHSA-9gj3-hwp5-pmwc' },
  'angularjs-eol': { title: 'AngularJS: Version Support Status', url: 'https://docs.angularjs.org/misc/version-support-status' },
  'bootstrap-release': { title: 'Bootstrap release and support status', url: 'https://github.com/twbs/release' },
  'vue2-eol': { title: 'Vue 2 End of Life', url: 'https://v2.vuejs.org/eol/' },
};

export function resolveReferences(keys) {
  return [...new Set(keys)].map((key) => (REFERENCES[key] ? { key, ...REFERENCES[key] } : null)).filter(Boolean);
}
