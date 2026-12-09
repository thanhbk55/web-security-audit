# Website Security Configuration Periodic Report: www.example.co.jp

**Corporate website**  
**Website:** `https://www.example.co.jp/`  
**Checked on:** 2026-12-08 01:30 UTC  
**Prepared for:** Sample Trading Co., Ltd.  
**Prepared by:** Sample Web Studio Inc.

## Current status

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

**Configuration changes observed**

| | Before | Now |
| --- | --- | --- |
| `email.dmarc` | – | `v=DMARC1; p=none; rua=mailto:dmarc-reports@example.co.jp` |
| `web.third-party-script-hosts` | `www.googletagmanager.com` | `maxcdn.bootstrapcdn.com, www.googletagmanager.com` |

## Dates to keep in view

| Item | Date | Remaining |
| --- | --- | --- |
| Certificate expires | 2027-02-16 | 69 days |
| Domain expires | 2028-03-31 | 478 days |

## Open items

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
| P3 When convenient | Subresource Integrity (SRI) **(New)**: 2 of 2 resource(s) loaded from public CDNs have no integrity attribute. | Website software and content | Recommendation | Low |
| P3 When convenient | Software version disclosure: The site discloses software versions: PHP 7.4.33, WordPress 6.4.3. | Website software and content | Recommendation | Low |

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
