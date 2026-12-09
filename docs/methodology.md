# Methodology, scope and limits

What each group of checks looks at, how, and what it cannot tell you. The list of individual checks and outcomes is in the [check catalogue](../skills/web-security-audit/references/checks.md).

## General method

- **Vantage point.** Everything is observed from the machine that runs the audit, at one moment. CDNs, geo-routing, firewalls and split-horizon DNS can show something different elsewhere or later.
- **Requests made to the audited site**, per audit: the HTTPS page (following up to 8 redirects), the same address over plain HTTP, one repeat of the page with an `Origin` request header, and `/.well-known/security.txt`. Up to four TLS handshakes: the first reads the certificate and shows the best protocol version the server offers; each lower version, down to TLS 1.0, is tested with one handshake that offers only that version. If the domain publishes an MTA-STS record, its policy file is fetched from `mta-sts.<domain>`.
- **Requests made elsewhere**: DNS queries to the configured resolvers, one SOA query to each of the domain's authoritative name servers (at most six), the IANA RDAP bootstrap file and the registry's RDAP server, or a WHOIS query where no RDAP exists.
- **Not done**: crawling, form submission, login, path or subdomain guessing, port scanning, cipher enumeration, vulnerability probes, SMTP connections, JavaScript execution.
- **Pace.** Requests to the audited host are sequential with a short pause; batches audit three sites in parallel by default.
- **Evidence.** Each finding records what was seen and when. Values are sanitised and length-limited; cookie values, page bodies and registrant data are never stored.
- **Classification.** A finding is a *confirmed issue* only when the evidence is direct. Signals that need the owner's confirmation are *potential risks*. Missing hardening is a *recommendation*. Anything that could not be decided is *could not verify*, never a pass.

## HTTPS and certificate

| Check | Method | Limits |
| --- | --- | --- |
| HTTPS availability | TLS handshake on port 443 | A refused connection may be a firewall that blocks the audit's location |
| Certificate trust | Chain validation against the Mozilla root store bundled with Node.js | No revocation check (OCSP/CRL). A missing intermediate is reported even though some browsers work around it. Roots differ slightly between platforms |
| Validity period | `notBefore` / `notAfter` of the leaf certificate; warning thresholds scale with the certificate lifetime | Says nothing about whether renewal is automated |
| Host name match | The certificate's subject alternative names are matched against the audited host name with Node.js's server identity check | Only the audited host name |
| Key strength | Public key type and size of the leaf certificate | Signature algorithm and intermediates are not assessed |
| TLS versions | The version negotiated in the first handshake is the server's best; versions above it are reported as not supported, versions below it are tested with one handshake each. A reset connection is retried once | SSL 2/3 cannot be tested with modern TLS libraries. If the local library cannot offer TLS 1.0/1.1, the result is "could not verify". Cipher suites, key-exchange groups and known TLS attacks are **not** tested: use SSL Labs or testssl.sh |
| HTTP→HTTPS redirect | GET over plain HTTP, redirects followed | JavaScript and `<meta refresh>` redirects do not count |
| HSTS | `Strict-Transport-Security` on the final HTTPS response and on the first redirect | The browser preload list itself is not consulted |
| Mixed content | `http://` references in the page's markup (scripts, styles, frames, media, form actions) | Resources added by JavaScript or CSS are not seen |

## Browser protections

| Check | Method | Limits |
| --- | --- | --- |
| Content-Security-Policy | Header (or `<meta>`) parsed; script-related weaknesses identified | The policy is not tested against the page; a policy can be strict on paper and still broken, or vice versa. Only the first policy header is analysed |
| X-Content-Type-Options, clickjacking, Referrer-Policy, Permissions-Policy, cross-origin headers, obsolete headers | Presence and value on the final response | Only one page is examined; other paths may differ |
| CORS | The page is requested once with `Origin: https://cors-probe.invalid` and the `Access-Control-*` response headers are read | Only this URL and this origin. API endpoints are not discovered |
| Cookies | Attributes of `Set-Cookie` headers in the HTTPS redirect chain | Cookies set by JavaScript or after login are not seen. "Session-like" is inferred from the cookie name |
| security.txt | GET `/.well-known/security.txt`; `Contact` and `Expires` read | Signature is not verified |

A missing header is never reported as a confirmed issue. Severity rises when the page has a password field, a form or a session-like cookie.

## E-mail spoofing protection

The mail domain is the DNS zone apex of the audited host.

| Check | Method | Limits |
| --- | --- | --- |
| MX | MX lookup; first five targets resolved | No SMTP connection: reachability and STARTTLS are not tested |
| SPF | TXT record parsed; `include` and `redirect` followed to count DNS lookups (limit 10) and void lookups | Macros are not expanded. IP ranges are not checked against actual senders |
| DMARC | RFC 9989 tree walk from `_dmarc.<domain>` upward; record parsed; external report destinations checked for authorisation | Alignment of real mail is not tested. Reports are not read |
| DKIM | `_domainkey` subtree existence, then about 25 common selectors plus any given with `--dkim-selector`; key type and size | Selectors cannot be enumerated. A key that is not found is "could not verify" unless DNS shows that no selector exists at all |
| MTA-STS | TXT record and HTTPS policy file; MX hosts matched against the policy | — |
| TLS-RPT | TXT record syntax | — |

## DNS and domain

| Check | Method | Limits |
| --- | --- | --- |
| DNSSEC | DS and DNSKEY lookups; the DS digest is recomputed from the DNSKEY; SERVFAIL that disappears with Checking Disabled marks a validation failure; the AD flag is used when the resolver validates | Signatures are not validated cryptographically by the tool. If the resolver does not validate, a signed zone is reported as "signed" without confirmation |
| CAA | CAA lookup from the host up to the zone apex | Does not verify that the current certificate's issuer is listed |
| Name servers | NS count; SOA serial and authoritative flag from each server | Network diversity is not measured. Serial differences can be legitimate with multiple providers |
| Dangling CNAME | The audited host's CNAME chain ends in a name that does not resolve | Only the audited host; no subdomain discovery. Whether the target can actually be claimed is not tested |
| Domain expiry and lock | RDAP (IANA bootstrap), or WHOIS for TLDs without RDAP such as .jp | Some registries publish no expiry date. WHOIS formats vary; unparsable answers are "could not verify". Auto-renewal status is unknown |

Hosts under shared platform suffixes (for example `github.io`, `vercel.app`) skip e-mail and zone-level checks, because the customer does not control that domain.

## Website software and content

| Check | Method | Limits |
| --- | --- | --- |
| Technologies | Signatures in response headers, `<meta name="generator">`, asset URLs and cookie names | Hidden technology is not detected. Signatures can be spoofed |
| Version disclosure | Version numbers in `Server`, `X-Powered-By` and similar headers and the generator tag | — |
| Outdated components | Announced versions compared with a small vendor-sourced end-of-life and known-vulnerability table (PHP, Apache httpd 2.2, IIS ≤ 8.5, OpenSSL < 3, Drupal ≤ 7, WordPress < 4.7, jQuery < 3.5, jQuery UI < 1.13, AngularJS, Bootstrap ≤ 4, Vue 2) | Reported as a potential risk: distributions back-port fixes without changing the version. Not a CVE scanner. Absence of a finding does not mean software is current |
| Third-party scripts | Hosts of `<script src>` outside the site's own domain; hosts named in the 2024 polyfill.io supply-chain incident are flagged | Script contents are not downloaded or analysed |
| Subresource Integrity | `integrity` attribute on fixed-version files from well-known public CDNs | Dynamic third-party scripts (analytics, tag managers) cannot use SRI and are not flagged |
| Credentials in page source | Patterns for private keys and well-known secret key formats in the HTML of the fetched page; matches are redacted | Only the fetched HTML. External JavaScript files are not scanned. Unknown key formats are not detected |
| Error and debug output | Patterns for stack traces, framework debug pages, SQL errors and directory listings in the fetched page | Only the fetched page; errors are not provoked |

## Data sources

- Root certificates: the Mozilla CA store shipped with Node.js.
- End-of-life dates: vendor pages (php.net, Microsoft Lifecycle, project announcements) as of the date in `scripts/lib/data/eol.mjs`. They need periodic review; see [CONTRIBUTING.md](../CONTRIBUTING.md).
- Registration data: the registry's RDAP or WHOIS service.
