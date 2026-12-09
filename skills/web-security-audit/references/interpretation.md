# Interpreting findings

How to turn the tool's findings into advice. The tool decides *what was observed* and its classification; you decide *what it means for this site and who should do what*.

## Principles

- **Stay inside the evidence.** Each finding lists what was observed and when. If the user asks about something the tool did not check, say it was not checked.
- **Keep the classification.** `recommendation` is not a vulnerability; `unverified` is neither good nor bad; `risk` needs confirmation by the owner.
- **Explain consequences in the owner's terms**: visitors see a warning, mail lands in spam, the domain could lapse.
- **Name the party who can fix it**: web host or server administrator (TLS, headers, redirects), application developer (cookies, CSP, mixed content, exposed secrets), DNS provider (SPF, DMARC, DKIM, CAA, DNSSEC), mail service administrator (DKIM signing, MTA-STS), registrar (expiry, lock, DS record).
- **Order the work by dependency**, not only by priority. Examples: HTTPS redirect before HSTS; SPF and DKIM passing before DMARC enforcement; all subdomains on HTTPS before `includeSubDomains`.

## When context changes the advice

The tool already raises severity when it sees a password field, a form or a session-like cookie. You can refine further with what the user tells you.

| Situation | Adjustment |
| --- | --- |
| Static brochure site, no forms or logins | Header and cookie recommendations are low priority. HTTPS, certificate, redirect and domain health still matter |
| Site with login, checkout or personal data | Treat HSTS, cookie attributes, CSP and clickjacking protection as near-term work even though they are "recommendations" |
| Domain that sends no e-mail | Recommend the parked-domain set: `v=spf1 -all`, DMARC `p=reject`, optionally null MX. DKIM, MTA-STS and TLS-RPT do not apply |
| Domain that sends bulk or transactional mail | SPF, DKIM and DMARC are required by Google, Yahoo and Microsoft for bulk senders. Missing ones affect deliverability today |
| Behind a CDN or WAF (Cloudflare, CloudFront, Akamai) | TLS versions, HSTS and redirects are usually set in the CDN console, not on the origin. The certificate shown is the CDN's |
| Managed platform (Shopify, Wix, STUDIO, hosted WordPress) | Many headers cannot be changed by the customer. Say so instead of prescribing server configuration |
| Japanese organisation | IPA's guidance and the TLS configuration guideline are the references clients expect; government and card-industry requests ask for DMARC with quarantine or reject |

## Notes per area

### HTTPS and certificate

- `tls.cert-validity` *expiring*: thresholds scale with certificate lifetime. For automatically renewed certificates a short remaining time means renewal is failing; for manually renewed ones it is a reminder. Maximum lifetimes are shrinking (200 days from March 2026, 100 days from March 2027, 47 days from March 2029), so recommend automation.
- `tls.cert-trust` *incomplete_chain*: some browsers still work because they fetch missing intermediates; API clients, mobile apps and crawlers fail. That is why owners often do not notice.
- `tls.legacy-versions`: a confirmed deviation from current standards with low practical risk for visitors on current browsers. It matters for compliance (PCI DSS, IPA recommended profile). If the user must support very old clients, that is their trade-off to make.
- `https.redirect` *no_redirect*: confirm both the bare domain and `www`.
- `https.hsts`: do not recommend `preload` casually. It is hard to undo and requires every subdomain to be on HTTPS.
- Cipher suites are not enumerated. For a deep TLS review, point to SSL Labs or testssl.sh.

### Browser protections

- `headers.csp` *missing* or *weak*: a real CSP needs testing against the site. Recommend starting in Report-Only mode. Do not paste a strict policy as a drop-in fix.
- `headers.clickjacking`: `frame-ancestors` in CSP supersedes X-Frame-Options; sending both is fine.
- `headers.cors` *reflect_credentials* is the serious case. `public` (wildcard without credentials) is normal for public assets and APIs.
- Cookie checks identify "session-like" cookies by name. If the user says a flagged cookie is not a session cookie, the finding can be set aside. Cookie values are never recorded.
- `headers.deprecated`: IPA's older guidance still mentions `X-XSS-Protection: 1; mode=block`; current browser vendors and OWASP advise removing it or setting it to `0`. If a client cites IPA, explain the change.

### E-mail

- The audited mail domain is the DNS zone apex of the site's host (for `www.example.co.jp`, `example.co.jp`).
- `email.spf` *ok_softfail* (`~all`) is acceptable when DMARC is enforced. Do not insist on `-all`.
- `email.spf` *too_many_lookups* breaks SPF for real receivers even though the record "looks fine".
- `email.dmarc` *monitoring* (`p=none`) is a legitimate first stage. The advice is to keep moving: read reports, fix senders, then enforce. RFC 9989 (2026) replaced RFC 7489: the `pct` tag is gone and policy discovery walks up the DNS tree.
- `email.dkim` *selector_unknown* is the normal result when the selector is not a common one. Ask for the selector (visible in the `DKIM-Signature` header of any mail from the domain, `s=` tag) and re-run with `--dkim-selector`.
- No SMTP connection is made, so STARTTLS on the mail servers is not tested.

### DNS and domain

- `dns.dnssec` *unsigned* is a recommendation. *validation_fails*, *ds_mismatch*, *no_dnskey* are outages for users of validating resolvers (including Google Public DNS and Cloudflare) and need the registrar's DS record fixed first.
- `dns.caa` *missing*: before adding CAA, list every certificate authority the organisation's services use (web host, CDN, mail, SaaS on subdomains); a wrong CAA record blocks renewals. When the site is behind a CDN or hosting platform, that platform picks the certificate authority and may rotate between several, so use the records the platform documents instead of the current issuer.
- `dns.nameservers` *serial_mismatch* can be legitimate with multiple DNS providers. Ask before calling it a fault.
- `domain.expiry` relies on RDAP, or WHOIS where the registry has no RDAP (for example .jp). Some registries publish no expiry date; then the result is `unverified`.
- `dns.dangling-cname` only concerns the audited host. Subdomains are not enumerated.

### Website software and content

- `web.outdated-components` and `web.version-disclosure` are based on what the site announces (headers, generator tag, asset URLs). A hidden version cannot be assessed: that is `unverified`, not a pass.
- `web.exposed-secrets`: the first step is always to revoke and replace the credential, then remove it. Previews are redacted in the report; do not ask the tool or the site for the full value.
- `web.third-party-scripts` *compromised_host* refers to domains named in the 2024 polyfill.io supply-chain incident.
- Only the HTML of the audited page is examined. External script files are not downloaded or analysed.

## What the tool does not cover

Application vulnerabilities (injection, XSS, access control), authentication strength, server patch level beyond announced versions, open ports, subdomain inventory, malware, content of external scripts, SMTP transport security, and anything behind a login. If the user needs those, recommend a vulnerability assessment or penetration test by a qualified provider.
