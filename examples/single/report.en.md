# Website Security Configuration Report: www.example.co.jp

**Corporate website**  
**Website:** `https://www.example.co.jp/`  
**Checked on:** 2026-12-08 01:30 UTC  
**Prepared for:** Sample Trading Co., Ltd.  
**Prepared by:** Sample Web Studio Inc.

## Executive summary

**Improvements recommended**

No urgent problem was found, but some items should be scheduled for improvement.

41 checks were run against www.example.co.jp. Confirmed issues: 2. Potential risks: 1. Recommendations: 13. Passed: 17. Could not verify: 0.

| Confirmed issue | Potential risk | Recommendation | Passed | Could not verify |
| ---: | ---: | ---: | ---: | ---: |
| 2 | 1 | 13 | 17 | 0 |

### Analyst comments

The site has improved since last month: HTTP now redirects to HTTPS and DMARC reporting is in place.

- **Next step:** move the session cookie to `Secure` and add HSTS in the same maintenance window, since both depend on the HTTPS-only setup that is now working.
- **PHP 7.4** is the item to plan for: it has been out of security support since November 2022. Please confirm with the hosting provider whether the platform back-ports fixes, and schedule the upgrade to a supported version.

## Recommended actions, in priority order

| Priority | Check | Area | Classification | Severity |
| --- | --- | --- | --- | --- |
| P2 Plan soon | Cookie Secure attribute: Cookie(s) that appear to hold a session lack the Secure attribute: PHPSESSID. | Browser protections | Confirmed issue | Medium |
| P2 Plan soon | Outdated components: Version numbers announced by the site indicate outdated component(s): PHP 7.4.33, Bootstrap 3.3.7. Vendors sometimes back-port fixes without changing the version, so please confirm. | Website software and content | Potential risk | Medium |
| P2 Plan soon | DMARC (handling of forged mail): DMARC is in monitoring mode (p=none): forged mail is reported but still delivered. | E-mail spoofing protection | Recommendation | Medium |
| P2 Plan soon | Content Security Policy (CSP): The site does not send a Content-Security-Policy. | Browser protections | Recommendation | Medium |
| P2 Plan soon | HTTP Strict Transport Security (HSTS): The site does not send a Strict-Transport-Security header. | HTTPS and certificate | Recommendation | Medium |
| P3 When convenient | Obsolete TLS versions (1.0 / 1.1): The server still accepts TLS 1.0, TLS 1.1. | HTTPS and certificate | Confirmed issue | Low |
| P3 When convenient | Cookie SameSite attribute: Cookie(s) that appear to hold a session do not declare SameSite: PHPSESSID. | Browser protections | Recommendation | Low |
| P3 When convenient | CAA (authorised certificate authorities): example.co.jp has no CAA record, so any certificate authority may issue certificates for it. | DNS and domain | Recommendation | Low |
| P3 When convenient | DNSSEC: example.co.jp is not signed with DNSSEC. | DNS and domain | Recommendation | Low |
| P3 When convenient | DKIM (message signing): A 1024-bit DKIM key is published; 2048 bits is the current recommendation. | E-mail spoofing protection | Recommendation | Low |
| P3 When convenient | MTA-STS (encrypted mail delivery): example.co.jp receives mail but publishes no MTA-STS policy. | E-mail spoofing protection | Recommendation | Low |
| P3 When convenient | Obsolete security headers: The site sends obsolete header(s): X-XSS-Protection. | Browser protections | Recommendation | Low |
| P3 When convenient | Permissions-Policy: No Permissions-Policy is set, and the page loads scripts from 2 third-party host(s). | Browser protections | Recommendation | Low |
| P3 When convenient | X-Content-Type-Options: The site does not send an X-Content-Type-Options header. | Browser protections | Recommendation | Low |
| P3 When convenient | Subresource Integrity (SRI): 2 of 2 resource(s) loaded from public CDNs have no integrity attribute. | Website software and content | Recommendation | Low |
| P3 When convenient | Software version disclosure: The site discloses software versions: PHP 7.4.33, WordPress 6.4.3. | Website software and content | Recommendation | Low |

## Changes since the previous check

Compared with the check of 2026-11-10.

**Resolved (2)**

- Certificate validity period: The certificate is valid until 2027-02-16 (69 days remaining).
- HTTP to HTTPS redirect: Plain HTTP requests are redirected to HTTPS.

**New (1)**

- Subresource Integrity (SRI): Recommendation / 2 of 2 resource(s) loaded from public CDNs have no integrity attribute.

**Changed (1)**

- DMARC (handling of forged mail): Potential risk (Medium) → Recommendation (Medium) / DMARC is in monitoring mode (p=none): forged mail is reported but still delivered.

**Configuration changes observed**

| | Before | Now |
| --- | --- | --- |
| `email.dmarc` | – | `v=DMARC1; p=none; rua=mailto:dmarc-reports@example.co.jp` |
| `web.third-party-script-hosts` | `www.googletagmanager.com` | `maxcdn.bootstrapcdn.com, www.googletagmanager.com` |

## Results by area

| Area | Confirmed issue | Potential risk | Recommendation | Passed | Could not verify |
| --- | ---: | ---: | ---: | ---: | ---: |
| HTTPS and certificate | 1 | 0 | 1 | 8 | 0 |
| Browser protections | 1 | 0 | 5 | 3 | 0 |
| E-mail spoofing protection | 0 | 0 | 3 | 1 | 0 |
| DNS and domain | 0 | 0 | 2 | 3 | 0 |
| Website software and content | 0 | 1 | 2 | 2 | 0 |

## Detailed findings

### HTTPS and certificate

#### HTTP Strict Transport Security (HSTS)

**Recommendation · Medium · P2 Plan soon** (`https.hsts`)

The site does not send a Strict-Transport-Security header.

**What was observed**

- Response from https://www.example.co.jp/: `no Strict-Transport-Security header`
- Observed at: 2026-12-08 01:30 UTC

**Why it matters** HSTS tells browsers to always use HTTPS for the site. Without it, an attacker on the same network can intercept a visitor's first, unencrypted request and keep them on a fake HTTP version of the site.

**Recommended action** Send the Strict-Transport-Security header on all HTTPS responses, starting with a short max-age and raising it to at least six months (one year is common) once everything works over HTTPS. Add includeSubDomains only when every subdomain supports HTTPS.

Example for Apache:

```
Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"
```

References: [RFC 6797: HTTP Strict Transport Security (HSTS)](https://www.rfc-editor.org/rfc/rfc6797) · [MDN: Strict-Transport-Security](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security) · [OWASP Secure Headers Project](https://owasp.org/www-project-secure-headers/) · [HSTS Preload List submission requirements](https://hstspreload.org/)

#### Obsolete TLS versions (1.0 / 1.1)

**Confirmed issue · Low · P3 When convenient** (`tls.legacy-versions`)

The server still accepts TLS 1.0, TLS 1.1.

**What was observed**

- TLS 1.0: `supported`
- TLS 1.1: `supported`
- Observed at: 2026-12-08 01:30 UTC

**Why it matters** TLS 1.0 and 1.1 were formally deprecated in 2021 and are no longer used by current browsers. Leaving them enabled keeps known-weak cryptography available and fails compliance baselines such as PCI DSS.

**Recommended action** Set the minimum protocol version to TLS 1.2 on the web server, load balancer or CDN.

Example for Apache:

```
SSLProtocol -all +TLSv1.2 +TLSv1.3
```

References: [RFC 8996: Deprecating TLS 1.0 and TLS 1.1](https://www.rfc-editor.org/rfc/rfc8996) · [IPA / CRYPTREC「TLS暗号設定ガイドライン」](https://www.ipa.go.jp/security/crypto/guideline/ssl_crypt_config.html) · [MDN: Transport Layer Security](https://developer.mozilla.org/en-US/docs/Web/Security/Transport_Layer_Security)

### Browser protections

#### Cookie Secure attribute

**Confirmed issue · Medium · P2 Plan soon** (`cookies.secure`)

Cookie(s) that appear to hold a session lack the Secure attribute: PHPSESSID.

**What was observed**

- Cookie PHPSESSID: `no Secure; HttpOnly; no SameSite`
- Observed at: 2026-12-08 01:30 UTC

**Why it matters** A cookie without the Secure attribute is also sent over unencrypted HTTP, where it can be captured. For a login cookie this means account takeover.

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

References: [MDN: Set-Cookie](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie) · [IPA「安全なウェブサイトの作り方」](https://www.ipa.go.jp/security/vuln/websecurity/about.html) · [OWASP Cheat Sheet: Session Management](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)

#### Content Security Policy (CSP)

**Recommendation · Medium · P2 Plan soon** (`headers.csp`)

The site does not send a Content-Security-Policy.

**What was observed**

- Response from https://www.example.co.jp/: `no Content-Security-Policy header`
- Observed at: 2026-12-08 01:30 UTC

**Why it matters** A Content Security Policy limits which scripts and resources a page may load. It is the main browser-side defence that contains the damage if an attacker manages to inject script into the page (cross-site scripting).

**Recommended action** Define a Content-Security-Policy that only allows the script sources the site needs. Introduce it in Report-Only mode first, review the reports, then enforce it. Prefer nonces or hashes over 'unsafe-inline'.

Example for Apache:

```
Header always set Content-Security-Policy-Report-Only "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'"
```

References: [MDN: Content Security Policy (CSP)](https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP) · [OWASP Cheat Sheet: Content Security Policy](https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html) · [W3C: Content Security Policy Level 3](https://www.w3.org/TR/CSP3/)

#### Cookie SameSite attribute

**Recommendation · Low · P3 When convenient** (`cookies.samesite`)

Cookie(s) that appear to hold a session do not declare SameSite: PHPSESSID.

**What was observed**

- Cookie PHPSESSID: `no Secure; HttpOnly; no SameSite`
- Observed at: 2026-12-08 01:30 UTC

**Why it matters** SameSite stops the browser from attaching a cookie to requests triggered by other websites, which blocks cross-site request forgery. Browsers do not all apply the same default.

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

References: [MDN: Set-Cookie SameSite attribute](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie#samesitesamesite-value) · [OWASP Cheat Sheet: Cross-Site Request Forgery Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html)

#### Obsolete security headers

**Recommendation · Low · P3 When convenient** (`headers.deprecated`)

The site sends obsolete header(s): X-XSS-Protection.

**What was observed**

- X-XSS-Protection: `1; mode=block`
- Observed at: 2026-12-08 01:30 UTC

**Why it matters** Some once-recommended headers are now ignored by browsers or can even introduce problems. Keeping them gives a false sense of protection.

**Recommended action** Remove the obsolete headers. Replace X-XSS-Protection with a Content-Security-Policy and Feature-Policy with Permissions-Policy.

References: [OWASP Secure Headers Project](https://owasp.org/www-project-secure-headers/) · [MDN: X-XSS-Protection](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-XSS-Protection)

#### Permissions-Policy

**Recommendation · Low · P3 When convenient** (`headers.permissions-policy`)

No Permissions-Policy is set, and the page loads scripts from 2 third-party host(s).

**What was observed**

- Response from https://www.example.co.jp/: `no Permissions-Policy header`
- Observed at: 2026-12-08 01:30 UTC

**Why it matters** Permissions-Policy switches off browser features the site does not use (camera, microphone, location and others), so third-party code running on the page cannot request them.

**Recommended action** Send a Permissions-Policy that disables unused features, for example "geolocation=(), camera=(), microphone=()".

Example for Apache:

```
Header always set Permissions-Policy "geolocation=(), camera=(), microphone=()"
```

References: [MDN: Permissions-Policy](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Permissions-Policy) · [OWASP Secure Headers Project](https://owasp.org/www-project-secure-headers/)

#### X-Content-Type-Options

**Recommendation · Low · P3 When convenient** (`headers.x-content-type-options`)

The site does not send an X-Content-Type-Options header.

**What was observed**

- Response from https://www.example.co.jp/: `no X-Content-Type-Options header`
- Observed at: 2026-12-08 01:30 UTC

**Why it matters** Without "nosniff", browsers may guess a file's type from its content, which can cause an uploaded or user-supplied file to run as script.

**Recommended action** Send "X-Content-Type-Options: nosniff" on all responses.

Example for Apache:

```
Header always set X-Content-Type-Options "nosniff"
```

References: [MDN: X-Content-Type-Options](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Content-Type-Options) · [OWASP Secure Headers Project](https://owasp.org/www-project-secure-headers/)

### E-mail spoofing protection

#### DMARC (handling of forged mail)

**Recommendation · Medium · P2 Plan soon** (`email.dmarc`)

DMARC is in monitoring mode (p=none): forged mail is reported but still delivered.

**What was observed**

- TXT \_dmarc.example.co.jp: `v=DMARC1; p=none; rua=mailto:dmarc-reports@example.co.jp`
- Observed at: 2026-12-08 01:30 UTC

**Why it matters** DMARC tells receiving mail servers what to do with messages that fake the domain in the From address, and sends the owner reports about it. Without an enforcing DMARC policy, anyone can send convincing e-mail in the organisation's name. Major mailbox providers require DMARC from bulk senders.

**Recommended action** Review the DMARC reports until every legitimate source of mail passes SPF or DKIM, then raise the policy to p=quarantine and later to p=reject.

Example for DNS:

```
_dmarc.example.co.jp.  IN TXT  "v=DMARC1; p=quarantine; rua=mailto:dmarc-reports@example.co.jp"
```

References: [RFC 9989: Domain-Based Message Authentication, Reporting, and Conformance (DMARC)](https://www.rfc-editor.org/rfc/rfc9989) · [Google: Email sender guidelines](https://support.google.com/a/answer/81126) · [総務省・警察庁・経済産業省「フィッシング対策の強化について（DMARC導入の要請）」](https://www.soumu.go.jp/menu_news/s-news/01kiban18_01000184.html)

#### DKIM (message signing)

**Recommendation · Low · P3 When convenient** (`email.dkim`)

A 1024-bit DKIM key is published; 2048 bits is the current recommendation.

**What was observed**

- google.\_domainkey.example.co.jp: `RSA 1024 bits`
- Observed at: 2026-12-08 01:30 UTC

**Why it matters** DKIM adds a cryptographic signature to outgoing mail so receivers can verify it really comes from the domain and was not altered. DMARC relies on it.

**Recommended action** Enable DKIM signing in each service that sends mail for the domain and publish the public keys it provides. Use 2048-bit RSA keys.

References: [RFC 6376: DomainKeys Identified Mail (DKIM) Signatures](https://www.rfc-editor.org/rfc/rfc6376) · [RFC 8301: Cryptographic Algorithm and Key Usage Update to DKIM](https://www.rfc-editor.org/rfc/rfc8301) · [Google: Email sender guidelines](https://support.google.com/a/answer/81126)

#### MTA-STS (encrypted mail delivery)

**Recommendation · Low · P3 When convenient** (`email.mta-sts`)

example.co.jp receives mail but publishes no MTA-STS policy.

**What was observed**

- TXT \_mta-sts.example.co.jp: `no record`
- Observed at: 2026-12-08 01:30 UTC

**Why it matters** MTA-STS tells other mail servers to deliver mail to the domain only over a verified encrypted connection, preventing interception or downgrade of incoming mail.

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

References: [RFC 8461: SMTP MTA Strict Transport Security (MTA-STS)](https://www.rfc-editor.org/rfc/rfc8461)

### DNS and domain

#### CAA (authorised certificate authorities)

**Recommendation · Low · P3 When convenient** (`dns.caa`)

example.co.jp has no CAA record, so any certificate authority may issue certificates for it.

**What was observed**

- CAA www.example.co.jp … example.co.jp: `no CAA record`
- Observed at: 2026-12-08 01:30 UTC

**Why it matters** A CAA record names the certificate authorities allowed to issue certificates for the domain. It reduces the chance of a certificate being issued by mistake or fraud elsewhere.

**Recommended action** Publish CAA records naming the certificate authorities in use. Check which authorities your hosting, CDN and other services rely on before adding the record.

Example for DNS:

```
example.co.jp.  IN CAA  0 issue "letsencrypt.org"
example.co.jp.  IN CAA  0 iodef "mailto:security@example.co.jp"
; letsencrypt.org matches the issuer of the current certificate (Let's Encrypt). Add every other CA your services use.
```

References: [RFC 8659: DNS Certification Authority Authorization (CAA) Resource Record](https://www.rfc-editor.org/rfc/rfc8659) · [CA/Browser Forum: Baseline Requirements for TLS Server Certificates](https://github.com/cabforum/servercert/blob/main/docs/BR.md)

#### DNSSEC

**Recommendation · Low · P3 When convenient** (`dns.dnssec`)

example.co.jp is not signed with DNSSEC.

**What was observed**

- DS example.co.jp: `nodata`
- DNSKEY example.co.jp: `nodata`
- Observed at: 2026-12-08 01:30 UTC

**Why it matters** DNSSEC signs DNS answers so they cannot be forged on the way to the visitor. A broken DNSSEC setup is worse than none: validating resolvers will refuse to resolve the domain at all.

**Recommended action** Enable DNSSEC at the DNS provider and register the DS record at the domain registrar. If DNSSEC is broken, correct or remove the DS record at the registrar first.

References: [RFC 9364: DNS Security Extensions (DNSSEC)](https://www.rfc-editor.org/rfc/rfc9364) · [RFC 9905: Deprecating the Use of SHA-1 in DNSSEC Signature Algorithms](https://www.rfc-editor.org/rfc/rfc9905) · [ICANN: DNSSEC – What Is It and Why Is It Important?](https://www.icann.org/resources/pages/dnssec-what-is-it-why-important-2019-03-05-en) · [JPRS: DNSSEC 関連情報](https://jprs.jp/dnssec/)

### Website software and content

#### Outdated components

**Potential risk · Medium · P2 Plan soon** (`web.outdated-components`)

Version numbers announced by the site indicate outdated component(s): PHP 7.4.33, Bootstrap 3.3.7. Vendors sometimes back-port fixes without changing the version, so please confirm.

**What was observed**

- PHP 7.4.33 (x-powered-by header): `PHP 7.4 no longer receives security fixes`
- Bootstrap 3.3.7 (asset URL): `Bootstrap 3 and earlier are end of life`
- Observed at: 2026-12-08 01:30 UTC

**Why it matters** Software that no longer receives security fixes, or has publicly known vulnerabilities, is the most common way websites are compromised.

**Recommended action** Update the listed components to a supported version. If your platform vendor maintains the software with back-ported fixes, confirm that with the vendor and consider hiding the version number.

References: [OWASP Top 10 (2021) A06: Vulnerable and Outdated Components](https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/) · [endoflife.date](https://endoflife.date/) · [PHP: Supported Versions](https://www.php.net/supported-versions.php) · [Bootstrap release and support status](https://github.com/twbs/release)

#### Subresource Integrity (SRI)

**Recommendation · Low · P3 When convenient** (`web.sri`)

2 of 2 resource(s) loaded from public CDNs have no integrity attribute.

**What was observed**

- No integrity attribute: `https://maxcdn.bootstrapcdn.com/bootstrap/3.3.7/js/bootstrap.min.js`
- No integrity attribute: `https://maxcdn.bootstrapcdn.com/bootstrap/3.3.7/css/bootstrap.min.css`
- Observed at: 2026-12-08 01:30 UTC

**Why it matters** An integrity attribute lets the browser verify that a file loaded from a public CDN is exactly the one the site intended, so a tampered copy is not executed.

**Recommended action** Add integrity and crossorigin attributes to \<script\> and \<link\> tags that load fixed-version files from public CDNs, or host those files yourself.

References: [MDN: Subresource Integrity](https://developer.mozilla.org/en-US/docs/Web/Security/Subresource_Integrity) · [W3C: Subresource Integrity](https://www.w3.org/TR/SRI/)

#### Software version disclosure

**Recommendation · Low · P3 When convenient** (`web.version-disclosure`)

The site discloses software versions: PHP 7.4.33, WordPress 6.4.3.

**What was observed**

- x-powered-by header: `PHP/7.4.33`
- meta generator: `WordPress 6.4.3`
- Observed at: 2026-12-08 01:30 UTC

**Why it matters** Exact version numbers let attackers match the site against lists of known vulnerabilities automatically. Hiding them does not fix anything, but removes an easy filter.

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

References: [OWASP Secure Headers Project](https://owasp.org/www-project-secure-headers/) · [OWASP WSTG: Fingerprint Web Server](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/01-Information_Gathering/02-Fingerprint_Web_Server)

## Informational notes

| Check | Result |
| --- | --- |
| Referrer-Policy | No Referrer-Policy is set. Current browsers then apply a safe default (strict-origin-when-cross-origin); setting it explicitly makes the behaviour consistent. |
| Cross-origin isolation headers | Cross-Origin-Opener-Policy is not set. This is optional hardening. |
| security.txt contact file | No security.txt file is published. This is optional but recommended. |
| Mail servers (MX) | example.co.jp receives mail through Google Workspace. |
| TLS reporting for mail (TLS-RPT) | No TLS reporting address is published. It becomes useful once MTA-STS is deployed. |
| Detected technologies | Publicly visible signs indicate: Apache HTTP Server, PHP 7.4.33, WordPress 6.4.3. |
| Third-party scripts | The page loads scripts from 2 third-party host(s). |

## Checks that passed

| Check | Result |
| --- | --- |
| HTTPS availability | The site accepts HTTPS connections (TLSv1.3). |
| Certificate trust | The certificate chains to a publicly trusted root (issued by Let's Encrypt). |
| Certificate validity period | The certificate is valid until 2027-02-16 (69 days remaining). |
| Certificate host name match | The certificate covers the requested host name. |
| Certificate key strength | The certificate uses a EC 256-bit key. |
| Current TLS versions (1.2 / 1.3) | TLS 1.3 is supported. |
| HTTP to HTTPS redirect | Plain HTTP requests are redirected to HTTPS. |
| Mixed content | The page loads no resources over plain HTTP. |
| Clickjacking protection | Framing by other sites is restricted (X-Frame-Options). |
| Cross-origin resource sharing (CORS) | The site does not grant other origins access to its responses. |
| Cookie HttpOnly attribute | Session cookie(s) have the HttpOnly attribute: PHPSESSID. |
| SPF (authorised sending servers) | An SPF record is published and marks other senders as suspicious (~all). |
| Name server redundancy and consistency | All 2 name servers answer consistently. |
| Domain registration period | The registration of example.co.jp runs until 2028-03-31 (478 days). |
| Registrar transfer lock | A transfer lock is set on example.co.jp. |
| Credentials in page source | No known credential patterns were found in the fetched page. |
| Error and debug output | No error messages or debug output were found in the fetched page. |

## Not applicable

| Check | Result |
| --- | --- |
| Dangling DNS alias (CNAME) | The host is not a DNS alias. |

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
