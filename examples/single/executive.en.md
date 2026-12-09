# Website Security Configuration Report (Executive Summary): www.example.co.jp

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

## Items that need attention

### P2 · Cookie Secure attribute

**Confirmed issue · Medium · P2 Plan soon**

Cookie(s) that appear to hold a session lack the Secure attribute: PHPSESSID.

**Why it matters** A cookie without the Secure attribute is also sent over unencrypted HTTP, where it can be captured. For a login cookie this means account takeover.

**Recommended action** Add the Secure attribute to every cookie, starting with session and login cookies.

### P2 · Outdated components

**Potential risk · Medium · P2 Plan soon**

Version numbers announced by the site indicate outdated component(s): PHP 7.4.33, Bootstrap 3.3.7. Vendors sometimes back-port fixes without changing the version, so please confirm.

**Why it matters** Software that no longer receives security fixes, or has publicly known vulnerabilities, is the most common way websites are compromised.

**Recommended action** Update the listed components to a supported version. If your platform vendor maintains the software with back-ported fixes, confirm that with the vendor and consider hiding the version number.

### P2 · DMARC (handling of forged mail)

**Recommendation · Medium · P2 Plan soon**

DMARC is in monitoring mode (p=none): forged mail is reported but still delivered.

**Why it matters** DMARC tells receiving mail servers what to do with messages that fake the domain in the From address, and sends the owner reports about it. Without an enforcing DMARC policy, anyone can send convincing e-mail in the organisation's name. Major mailbox providers require DMARC from bulk senders.

**Recommended action** Review the DMARC reports until every legitimate source of mail passes SPF or DKIM, then raise the policy to p=quarantine and later to p=reject.

### P2 · Content Security Policy (CSP)

**Recommendation · Medium · P2 Plan soon**

The site does not send a Content-Security-Policy.

**Why it matters** A Content Security Policy limits which scripts and resources a page may load. It is the main browser-side defence that contains the damage if an attacker manages to inject script into the page (cross-site scripting).

**Recommended action** Define a Content-Security-Policy that only allows the script sources the site needs. Introduce it in Report-Only mode first, review the reports, then enforce it. Prefer nonces or hashes over 'unsafe-inline'.

### P2 · HTTP Strict Transport Security (HSTS)

**Recommendation · Medium · P2 Plan soon**

The site does not send a Strict-Transport-Security header.

**Why it matters** HSTS tells browsers to always use HTTPS for the site. Without it, an attacker on the same network can intercept a visitor's first, unencrypted request and keep them on a fake HTTP version of the site.

**Recommended action** Send the Strict-Transport-Security header on all HTTPS responses, starting with a short max-age and raising it to at least six months (one year is common) once everything works over HTTPS. Add includeSubDomains only when every subdomain supports HTTPS.

## Further improvements, when convenient

| Check | Result |
| --- | --- |
| Obsolete TLS versions (1.0 / 1.1) | The server still accepts TLS 1.0, TLS 1.1. |
| Cookie SameSite attribute | Cookie(s) that appear to hold a session do not declare SameSite: PHPSESSID. |
| CAA (authorised certificate authorities) | example.co.jp has no CAA record, so any certificate authority may issue certificates for it. |
| DNSSEC | example.co.jp is not signed with DNSSEC. |
| DKIM (message signing) | A 1024-bit DKIM key is published; 2048 bits is the current recommendation. |
| MTA-STS (encrypted mail delivery) | example.co.jp receives mail but publishes no MTA-STS policy. |
| Obsolete security headers | The site sends obsolete header(s): X-XSS-Protection. |
| Permissions-Policy | No Permissions-Policy is set, and the page loads scripts from 2 third-party host(s). |
| X-Content-Type-Options | The site does not send an X-Content-Type-Options header. |
| Subresource Integrity (SRI) | 2 of 2 resource(s) loaded from public CDNs have no integrity attribute. |
| Software version disclosure | The site discloses software versions: PHP 7.4.33, WordPress 6.4.3. |

## Changes since the previous check

Since the check of 2026-11-10: 2 resolved, 1 new, 1 changed.

**Resolved (2)**

- Certificate validity period: The certificate is valid until 2027-02-16 (69 days remaining).
- HTTP to HTTPS redirect: Plain HTTP requests are redirected to HTTPS.

**New (1)**

- Subresource Integrity (SRI): Recommendation / 2 of 2 resource(s) loaded from public CDNs have no integrity attribute.

**Changed (1)**

- DMARC (handling of forged mail): Potential risk (Medium) → Recommendation (Medium) / DMARC is in monitoring mode (p=none): forged mail is reported but still delivered.

Open items unchanged since the previous check: 14.

## Results by area

| Area | Confirmed issue | Potential risk | Recommendation | Passed | Could not verify |
| --- | ---: | ---: | ---: | ---: | ---: |
| HTTPS and certificate | 1 | 0 | 1 | 8 | 0 |
| Browser protections | 1 | 0 | 5 | 3 | 0 |
| E-mail spoofing protection | 0 | 0 | 3 | 1 | 0 |
| DNS and domain | 0 | 0 | 2 | 3 | 0 |
| Website software and content | 0 | 1 | 2 | 2 | 0 |

## Scope and limitations

This report describes the security-related configuration of the website as it can be observed from the public internet. It was produced by reading DNS records, completing TLS handshakes and making a small number of ordinary web requests. No login was attempted, no vulnerabilities were exploited and nothing on the website was changed.

- It is not a penetration test or a vulnerability assessment. Application flaws such as SQL injection, broken access control or business-logic errors are outside its scope.
- Only the page at the address above (after redirects) was examined, not the whole site.
- Results reflect the moment of the check and the network location it was run from; content delivery networks and firewalls may answer differently elsewhere.
- Software versions are read from what the site announces. Vendors sometimes fix security problems without changing the version number, so version-based findings are marked as potential risks to confirm.
- A result with no findings does not mean the website is secure; it means no issue was found among the items checked.

The evidence and technical details behind each item are in the full report.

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
