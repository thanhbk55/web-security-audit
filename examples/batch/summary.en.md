# Website Security Configuration Summary

**Sites checked:** 4  
**Checked on:** 2026-12-08T01:30:00.000Z

## Most common action items across sites

| Priority | Check | Affected sites | Sites |
| --- | --- | ---: | --- |
| P1 | SPF (authorised sending servers) | 1 / 4 | www.example.ne.jp |
| P1 | Certificate validity period | 1 / 4 | blog.example.org |
| P1 | Third-party scripts | 1 / 4 | blog.example.org |
| P2 | Content Security Policy (CSP) | 2 / 4 | www.example.co.jp, www.example.ne.jp |
| P2 | HTTP Strict Transport Security (HSTS) | 2 / 4 | www.example.co.jp, www.example.ne.jp |
| P2 | Cookie Secure attribute | 1 / 4 | www.example.co.jp |
| P2 | Domain registration period | 1 / 4 | www.example.ne.jp |
| P2 | DMARC (handling of forged mail) | 1 / 4 | www.example.co.jp |
| P2 | Clickjacking protection | 1 / 4 | www.example.ne.jp |
| P2 | Outdated components | 1 / 4 | www.example.co.jp |
| P3 | CAA (authorised certificate authorities) | 2 / 4 | www.example.co.jp, blog.example.org |
| P3 | Cookie SameSite attribute | 1 / 4 | www.example.co.jp |
| P3 | DNSSEC | 1 / 4 | www.example.co.jp |
| P3 | DKIM (message signing) | 1 / 4 | www.example.co.jp |
| P3 | MTA-STS (encrypted mail delivery) | 1 / 4 | www.example.co.jp |
| P3 | Obsolete security headers | 1 / 4 | www.example.co.jp |
| P3 | Permissions-Policy | 1 / 4 | www.example.co.jp |
| P3 | X-Content-Type-Options | 1 / 4 | www.example.co.jp |
| P3 | Obsolete TLS versions (1.0 / 1.1) | 1 / 4 | www.example.co.jp |
| P3 | Subresource Integrity (SRI) | 1 / 4 | www.example.co.jp |

## Results per site

| Site | Overall | Confirmed issue | Potential risk | Recommendation | Certificate expires | Domain expires |
| --- | --- | ---: | ---: | ---: | --- | --- |
| blog.example.org (Company blog) | Action required | 0 | 2 | 1 | 2026-12-12 | 2028-03-31 |
| www.example.ne.jp (Campaign site) | Action required | 1 | 1 | 3 | 2027-01-30 | 2026-12-31 |
| www.example.co.jp (Corporate website) | Improvements recommended | 2 | 1 | 13 | 2027-02-16 | 2028-03-31 |
| shop.example.jp (Online shop) | No issues found in the checked scope | 0 | 0 | 0 | 2027-01-30 | 2028-03-31 |

---

This report is provided for information. It is based solely on publicly observable configuration and does not guarantee the security of the website.
