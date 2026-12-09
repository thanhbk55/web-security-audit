# Website Security Remediation Checklist: www.example.co.jp

**Corporate website**  
**Website:** `https://www.example.co.jp/`  
**Checked on:** 2026-12-08 01:30 UTC  
**Prepared for:** Sample Trading Co., Ltd.  
**Prepared by:** Sample Web Studio Inc.

Work through the items in priority order. Each one states what was observed and what to change. After making changes, run the check again to confirm the result.

**P1** Act now: 0 · **P2** Plan soon: 5 · **P3** When convenient: 11

## P2 · Plan soon (5)

_Schedule within the next few weeks._

- [ ] **Cookie Secure attribute** (`cookies.secure`) · Confirmed issue · Medium

  Cookie(s) that appear to hold a session lack the Secure attribute: PHPSESSID.

  **Recommended action** Add the Secure attribute to every cookie, starting with session and login cookies.

  Example for PHP:

  ```
  ; php.ini
  session.cookie_secure = 1
  session.cookie_httponly = 1
  session.cookie_samesite = "Lax"
  ```

  Example for Apache:

  ```
  # when the application cannot be changed (mod_headers)
  Header always edit Set-Cookie ^(.*)$ "$1; Secure; HttpOnly; SameSite=Lax"
  ```

  **What was observed**

  - Cookie PHPSESSID: `no Secure; HttpOnly; no SameSite`
  - Observed at: 2026-12-08 01:30 UTC

  References: [MDN: Set-Cookie](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie) · [IPA「安全なウェブサイトの作り方」](https://www.ipa.go.jp/security/vuln/websecurity/about.html) · [OWASP Cheat Sheet: Session Management](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)

- [ ] **Outdated components** (`web.outdated-components`) · Potential risk · Medium

  Version numbers announced by the site indicate outdated component(s): PHP 7.4.33, Bootstrap 3.3.7. Vendors sometimes back-port fixes without changing the version, so please confirm.

  **Recommended action** Update the listed components to a supported version. If your platform vendor maintains the software with back-ported fixes, confirm that with the vendor and consider hiding the version number.

  **What was observed**

  - PHP 7.4.33 (x-powered-by header): `PHP 7.4 no longer receives security fixes`
  - Bootstrap 3.3.7 (asset URL): `Bootstrap 3 and earlier are end of life`
  - Observed at: 2026-12-08 01:30 UTC

  References: [OWASP Top 10 (2021) A06: Vulnerable and Outdated Components](https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/) · [endoflife.date](https://endoflife.date/) · [PHP: Supported Versions](https://www.php.net/supported-versions.php) · [Bootstrap release and support status](https://github.com/twbs/release)

- [ ] **DMARC (handling of forged mail)** (`email.dmarc`) · Recommendation · Medium

  DMARC is in monitoring mode (p=none): forged mail is reported but still delivered.

  **Recommended action** Review the DMARC reports until every legitimate source of mail passes SPF or DKIM, then raise the policy to p=quarantine and later to p=reject.

  Example for DNS:

  ```
  _dmarc.example.co.jp.  IN TXT  "v=DMARC1; p=quarantine; rua=mailto:dmarc-reports@example.co.jp"
  ```

  **What was observed**

  - TXT \_dmarc.example.co.jp: `v=DMARC1; p=none; rua=mailto:dmarc-reports@example.co.jp`
  - Observed at: 2026-12-08 01:30 UTC

  References: [RFC 9989: Domain-Based Message Authentication, Reporting, and Conformance (DMARC)](https://www.rfc-editor.org/rfc/rfc9989) · [Google: Email sender guidelines](https://support.google.com/a/answer/81126) · [総務省・警察庁・経済産業省「フィッシング対策の強化について（DMARC導入の要請）」](https://www.soumu.go.jp/menu_news/s-news/01kiban18_01000184.html)

- [ ] **Content Security Policy (CSP)** (`headers.csp`) · Recommendation · Medium

  The site does not send a Content-Security-Policy.

  **Recommended action** Define a Content-Security-Policy that only allows the script sources the site needs. Introduce it in Report-Only mode first, review the reports, then enforce it. Prefer nonces or hashes over 'unsafe-inline'.

  Example for Apache:

  ```
  Header always set Content-Security-Policy-Report-Only "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'"
  ```

  **What was observed**

  - Response from https://www.example.co.jp/: `no Content-Security-Policy header`
  - Observed at: 2026-12-08 01:30 UTC

  References: [MDN: Content Security Policy (CSP)](https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP) · [OWASP Cheat Sheet: Content Security Policy](https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html) · [W3C: Content Security Policy Level 3](https://www.w3.org/TR/CSP3/)

- [ ] **HTTP Strict Transport Security (HSTS)** (`https.hsts`) · Recommendation · Medium

  The site does not send a Strict-Transport-Security header.

  **Recommended action** Send the Strict-Transport-Security header on all HTTPS responses, starting with a short max-age and raising it to at least six months (one year is common) once everything works over HTTPS. Add includeSubDomains only when every subdomain supports HTTPS.

  Example for Apache:

  ```
  Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"
  ```

  **What was observed**

  - Response from https://www.example.co.jp/: `no Strict-Transport-Security header`
  - Observed at: 2026-12-08 01:30 UTC

  References: [RFC 6797: HTTP Strict Transport Security (HSTS)](https://www.rfc-editor.org/rfc/rfc6797) · [MDN: Strict-Transport-Security](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security) · [OWASP Secure Headers Project](https://owasp.org/www-project-secure-headers/) · [HSTS Preload List submission requirements](https://hstspreload.org/)

## P3 · When convenient (11)

_Improve at the next maintenance opportunity._

- [ ] **Obsolete TLS versions (1.0 / 1.1)** (`tls.legacy-versions`) · Confirmed issue · Low

  The server still accepts TLS 1.0, TLS 1.1.

  **Recommended action** Set the minimum protocol version to TLS 1.2 on the web server, load balancer or CDN.

  Example for Apache:

  ```
  SSLProtocol -all +TLSv1.2 +TLSv1.3
  ```

  **What was observed**

  - TLS 1.0: `supported`
  - TLS 1.1: `supported`
  - Observed at: 2026-12-08 01:30 UTC

  References: [RFC 8996: Deprecating TLS 1.0 and TLS 1.1](https://www.rfc-editor.org/rfc/rfc8996) · [IPA / CRYPTREC「TLS暗号設定ガイドライン」](https://www.ipa.go.jp/security/crypto/guideline/ssl_crypt_config.html) · [MDN: Transport Layer Security](https://developer.mozilla.org/en-US/docs/Web/Security/Transport_Layer_Security)

- [ ] **Cookie SameSite attribute** (`cookies.samesite`) · Recommendation · Low

  Cookie(s) that appear to hold a session do not declare SameSite: PHPSESSID.

  **Recommended action** Set SameSite=Lax (or Strict) on session cookies. Use SameSite=None; Secure only for cookies that must work in a cross-site context.

  Example for PHP:

  ```
  ; php.ini
  session.cookie_secure = 1
  session.cookie_httponly = 1
  session.cookie_samesite = "Lax"
  ```

  Example for Apache:

  ```
  # when the application cannot be changed (mod_headers)
  Header always edit Set-Cookie ^(.*)$ "$1; Secure; HttpOnly; SameSite=Lax"
  ```

  **What was observed**

  - Cookie PHPSESSID: `no Secure; HttpOnly; no SameSite`
  - Observed at: 2026-12-08 01:30 UTC

  References: [MDN: Set-Cookie SameSite attribute](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie#samesitesamesite-value) · [OWASP Cheat Sheet: Cross-Site Request Forgery Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html)

- [ ] **CAA (authorised certificate authorities)** (`dns.caa`) · Recommendation · Low

  example.co.jp has no CAA record, so any certificate authority may issue certificates for it.

  **Recommended action** Publish CAA records naming the certificate authorities in use. Check which authorities your hosting, CDN and other services rely on before adding the record.

  Example for DNS:

  ```
  example.co.jp.  IN CAA  0 issue "letsencrypt.org"
  example.co.jp.  IN CAA  0 iodef "mailto:security@example.co.jp"
  ; letsencrypt.org matches the issuer of the current certificate (Let's Encrypt). Add every other CA your services use.
  ```

  **What was observed**

  - CAA www.example.co.jp … example.co.jp: `no CAA record`
  - Observed at: 2026-12-08 01:30 UTC

  References: [RFC 8659: DNS Certification Authority Authorization (CAA) Resource Record](https://www.rfc-editor.org/rfc/rfc8659) · [CA/Browser Forum: Baseline Requirements for TLS Server Certificates](https://github.com/cabforum/servercert/blob/main/docs/BR.md)

- [ ] **DNSSEC** (`dns.dnssec`) · Recommendation · Low

  example.co.jp is not signed with DNSSEC.

  **Recommended action** Enable DNSSEC at the DNS provider and register the DS record at the domain registrar. If DNSSEC is broken, correct or remove the DS record at the registrar first.

  **What was observed**

  - DS example.co.jp: `nodata`
  - DNSKEY example.co.jp: `nodata`
  - Observed at: 2026-12-08 01:30 UTC

  References: [RFC 9364: DNS Security Extensions (DNSSEC)](https://www.rfc-editor.org/rfc/rfc9364) · [RFC 9905: Deprecating the Use of SHA-1 in DNSSEC Signature Algorithms](https://www.rfc-editor.org/rfc/rfc9905) · [ICANN: DNSSEC – What Is It and Why Is It Important?](https://www.icann.org/resources/pages/dnssec-what-is-it-why-important-2019-03-05-en) · [JPRS: DNSSEC 関連情報](https://jprs.jp/dnssec/)

- [ ] **DKIM (message signing)** (`email.dkim`) · Recommendation · Low

  A 1024-bit DKIM key is published; 2048 bits is the current recommendation.

  **Recommended action** Enable DKIM signing in each service that sends mail for the domain and publish the public keys it provides. Use 2048-bit RSA keys.

  **What was observed**

  - google.\_domainkey.example.co.jp: `RSA 1024 bits`
  - Observed at: 2026-12-08 01:30 UTC

  References: [RFC 6376: DomainKeys Identified Mail (DKIM) Signatures](https://www.rfc-editor.org/rfc/rfc6376) · [RFC 8301: Cryptographic Algorithm and Key Usage Update to DKIM](https://www.rfc-editor.org/rfc/rfc8301) · [Google: Email sender guidelines](https://support.google.com/a/answer/81126)

- [ ] **MTA-STS (encrypted mail delivery)** (`email.mta-sts`) · Recommendation · Low

  example.co.jp receives mail but publishes no MTA-STS policy.

  **Recommended action** Publish an MTA-STS policy (TXT record at \_mta-sts and a policy file at https://mta-sts.\<domain\>/.well-known/mta-sts.txt). Start in testing mode with TLS reporting, then switch to enforce.

  Example for DNS:

  ```
  _mta-sts.example.co.jp.  IN TXT  "v=STSv1; id=20260101000000"

  # https://mta-sts.example.co.jp/.well-known/mta-sts.txt
  version: STSv1
  mode: testing
  mx: aspmx.l.google.com
  max_age: 86400
  ```

  **What was observed**

  - TXT \_mta-sts.example.co.jp: `no record`
  - Observed at: 2026-12-08 01:30 UTC

  References: [RFC 8461: SMTP MTA Strict Transport Security (MTA-STS)](https://www.rfc-editor.org/rfc/rfc8461)

- [ ] **Obsolete security headers** (`headers.deprecated`) · Recommendation · Low

  The site sends obsolete header(s): X-XSS-Protection.

  **Recommended action** Remove the obsolete headers. Replace X-XSS-Protection with a Content-Security-Policy and Feature-Policy with Permissions-Policy.

  **What was observed**

  - X-XSS-Protection: `1; mode=block`
  - Observed at: 2026-12-08 01:30 UTC

  References: [OWASP Secure Headers Project](https://owasp.org/www-project-secure-headers/) · [MDN: X-XSS-Protection](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-XSS-Protection)

- [ ] **Permissions-Policy** (`headers.permissions-policy`) · Recommendation · Low

  No Permissions-Policy is set, and the page loads scripts from 2 third-party host(s).

  **Recommended action** Send a Permissions-Policy that disables unused features, for example "geolocation=(), camera=(), microphone=()".

  Example for Apache:

  ```
  Header always set Permissions-Policy "geolocation=(), camera=(), microphone=()"
  ```

  **What was observed**

  - Response from https://www.example.co.jp/: `no Permissions-Policy header`
  - Observed at: 2026-12-08 01:30 UTC

  References: [MDN: Permissions-Policy](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Permissions-Policy) · [OWASP Secure Headers Project](https://owasp.org/www-project-secure-headers/)

- [ ] **X-Content-Type-Options** (`headers.x-content-type-options`) · Recommendation · Low

  The site does not send an X-Content-Type-Options header.

  **Recommended action** Send "X-Content-Type-Options: nosniff" on all responses.

  Example for Apache:

  ```
  Header always set X-Content-Type-Options "nosniff"
  ```

  **What was observed**

  - Response from https://www.example.co.jp/: `no X-Content-Type-Options header`
  - Observed at: 2026-12-08 01:30 UTC

  References: [MDN: X-Content-Type-Options](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Content-Type-Options) · [OWASP Secure Headers Project](https://owasp.org/www-project-secure-headers/)

- [ ] **Subresource Integrity (SRI)** (`web.sri`) · Recommendation · Low

  2 of 2 resource(s) loaded from public CDNs have no integrity attribute.

  **Recommended action** Add integrity and crossorigin attributes to \<script\> and \<link\> tags that load fixed-version files from public CDNs, or host those files yourself.

  **What was observed**

  - No integrity attribute: `https://maxcdn.bootstrapcdn.com/bootstrap/3.3.7/js/bootstrap.min.js`
  - No integrity attribute: `https://maxcdn.bootstrapcdn.com/bootstrap/3.3.7/css/bootstrap.min.css`
  - Observed at: 2026-12-08 01:30 UTC

  References: [MDN: Subresource Integrity](https://developer.mozilla.org/en-US/docs/Web/Security/Subresource_Integrity) · [W3C: Subresource Integrity](https://www.w3.org/TR/SRI/)

- [ ] **Software version disclosure** (`web.version-disclosure`) · Recommendation · Low

  The site discloses software versions: PHP 7.4.33, WordPress 6.4.3.

  **Recommended action** Configure the server and application not to announce version numbers in headers and page markup.

  Example for WordPress:

  ```
  // functions.php: remove the generator meta tag
  remove_action('wp_head', 'wp_generator');
  ```

  Example for PHP:

  ```
  ; php.ini
  expose_php = Off
  ```

  Example for Apache:

  ```
  ServerTokens Prod
  ServerSignature Off
  ```

  **What was observed**

  - x-powered-by header: `PHP/7.4.33`
  - meta generator: `WordPress 6.4.3`
  - Observed at: 2026-12-08 01:30 UTC

  References: [OWASP Secure Headers Project](https://owasp.org/www-project-secure-headers/) · [OWASP WSTG: Fingerprint Web Server](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/01-Information_Gathering/02-Fingerprint_Web_Server)

## Scope and limitations

This report describes the security-related configuration of the website as it can be observed from the public internet. It was produced by reading DNS records, completing TLS handshakes and making a small number of ordinary web requests. No login was attempted, no vulnerabilities were exploited and nothing on the website was changed.

- It is not a penetration test or a vulnerability assessment. Application flaws such as SQL injection, broken access control or business-logic errors are outside its scope.
- Only the page at the address above (after redirects) was examined, not the whole site.
- Results reflect the moment of the check and the network location it was run from; content delivery networks and firewalls may answer differently elsewhere.
- Software versions are read from what the site announces. Vendors sometimes fix security problems without changing the version number, so version-based findings are marked as potential risks to confirm.
- A result with no findings does not mean the website is secure; it means no issue was found among the items checked.

### Classification of results

- **Confirmed issue**: A misconfiguration confirmed by direct evidence.
- **Potential risk**: Evidence points to a possible problem that cannot be confirmed from outside.
- **Recommendation**: A hardening measure worth adopting; its absence is not a vulnerability in itself.
- **Could not verify**: The check could not reach a conclusion (for example, the data was not available).
- **Information**: A neutral observation, listed for context.
- **Passed**: Checked and found in order.
- **Not applicable**: The check does not apply to this website.

---

This report is provided for information. It is based solely on publicly observable configuration and does not guarantee the security of the website.  
Evidence values are quoted from the audited site and public registries.  
Generated with web-security-audit 0.1.0
