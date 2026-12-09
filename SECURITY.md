# Security policy

## Reporting a vulnerability

Please report security problems in this project privately, not in a public issue.

Use GitHub's **"Report a vulnerability"** button on the repository's *Security* tab (private vulnerability reporting). Include the affected version, what you observed, and steps to reproduce. You will get an acknowledgement within a few days, and a fix or mitigation plan once the report is confirmed. Please allow time for a fix before publishing details.

Things we especially want to hear about:

- A way to make the tool connect to a private, loopback or link-local address without `--allow-private` (SSRF, DNS rebinding, redirect tricks).
- Content from an audited site that ends up as active content in a report (HTML or script injection), or that breaks out of Markdown or CSV escaping.
- Content from an audited site that can steer an AI agent using the skill into actions the user did not ask for.
- A path traversal or file overwrite through host names, labels or file names.
- Sensitive data ending up in stored results (cookie values, credentials, registrant data).

Wrong or missing findings are ordinary bugs: please open a normal issue.

## Intended use

`web-security-audit` is for checking websites **you own or are authorised to check**. It is an external configuration check, not a penetration-testing tool. It does not exploit vulnerabilities, guess credentials or paths, bypass authentication, or modify the audited site, and contributions that add such behaviour will not be accepted.

## What the tool does on the network

Per audited site:

- DNS queries to the configured resolvers (system resolvers by default), and one SOA query to each of the domain's authoritative name servers.
- Up to four TLS handshakes: one reads the certificate and shows the best protocol version the server offers; each lower version (down to TLS 1.0) is tested with one handshake.
- About five HTTP GET requests: the HTTPS page and its redirects, the plain-HTTP variant, one repeat with an `Origin` header, and `/.well-known/security.txt`. If the domain publishes MTA-STS, its policy file.
- One RDAP lookup (via the IANA bootstrap file) or one WHOIS query for the domain's registration data.

It identifies itself with the User-Agent `Mozilla/5.0 (compatible; web-security-audit/<version>)`.

It sends **no telemetry** and contacts no server operated by this project. Results are written only to the local output directory.

## Threat model and mitigations

### The audited site is hostile to the machine running the audit

| Threat | Mitigation |
| --- | --- |
| SSRF: the target, or a redirect from it, points at an internal service or cloud metadata endpoint | `net/guard.mjs` refuses any host with a non-public address (IPv4 and IPv6 special-purpose ranges, IPv4-mapped and NAT64 forms). Checked for the target and again at every redirect hop |
| DNS rebinding: the name resolves to a public address when checked and a private one when used | Each host is resolved once per audit; the vetted address is pinned and used for every connection. A host is refused if *any* of its addresses is non-public |
| Redirects to unexpected schemes or ports | Only `http:` and `https:`; only ports 80 and 443 (plus an explicitly requested port for the original host) |
| Resource exhaustion | Timeouts on every operation, response bodies capped (1.5 MB after decompression), at most 8 redirects, bounded DNS and WHOIS response sizes, bounded lists in evidence |
| Malformed DNS, TLS or HTML input | Parsers are defensive and covered by tests with malformed input; a failing rule yields "could not verify" instead of aborting |

`--allow-private` disables the address restriction for people auditing their own staging or intranet hosts. It is off by default and the skill tells agents to use it only on explicit request.

### The audited site is hostile to the reader of the report or to the AI agent

| Threat | Mitigation |
| --- | --- |
| HTML or script injection into reports | Every dynamic value is HTML-escaped. Reports contain no scripts and carry `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; img-src data:; form-action 'none'; base-uri 'none'`. Links are limited to the project's own reference catalogue |
| Markdown and CSV injection | Evidence is placed in code spans that cannot be closed by the value; table cells are escaped; CSV cells beginning with `= + - @` are neutralised |
| Prompt injection through page content, headers, DNS records or WHOIS text | Page bodies and comments are never stored; evidence values are stripped of control characters and length-limited; `result.json` carries a notice that evidence is untrusted; `SKILL.md` instructs the agent to treat evidence as data and to report, not follow, instruction-like content |
| Path traversal via host names or labels | Output directory names are derived from the validated host name and reduced to `[a-z0-9.-]`; file names are fixed |

### Privacy of the audited organisation

- Cookie **values** are discarded at parse time; only names and attributes are kept.
- Detected credentials are stored and shown only in redacted form.
- Registrant and contact data in WHOIS/RDAP responses is never extracted.
- Using `--resolver` with a public resolver discloses the audited domain names to that resolver.

## Supported versions

Security fixes are made on the latest release.
