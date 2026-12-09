# Design notes

Why the project looks the way it does: what was learned from existing tools, what the first release covers, and how the pieces fit together.

## 1. Research summary (December 2026)

### Existing tools

| Tool | What it does well | What we took from it | What we left out, and why |
| --- | --- | --- | --- |
| MDN HTTP Observatory | Clear tests for headers, cookies, CORS, redirection, SRI | The test areas; treating CSP `frame-ancestors` as clickjacking protection; no penalty for a missing Referrer-Policy | The numeric score and letter grade. A grade reads as "A = secure", which an external check cannot support |
| Internet.nl | Standards-based pass/fail for web and mail, including DNSSEC, CAA, security.txt | DNSSEC existence *and* validity, CAA, security.txt, separate web and mail views | IPv6, RPKI, DANE and full cipher-suite tests: valuable, but either need many connections or SMTP access |
| Qualys SSL Labs | Deep TLS analysis | The decisive certificate checks (trust, name, expiry, key) and protocol versions | Cipher enumeration and vulnerability probes: dozens of handshakes per host, and already done well by SSL Labs and testssl.sh |
| securityheaders.com | Simple header overview | The list of headers people expect to see | Grading by presence alone; headers such as Permissions-Policy are optional in many contexts |
| MXToolbox, dmarcian | Practical SPF/DKIM/DMARC diagnostics | SPF lookup counting, multiple-record and syntax checks, external DMARC report authorisation | Blacklist lookups and SMTP tests: need third-party services or port 25 |
| Existing agent skills for site security | Mostly instructions that tell the model to run `curl`, or static code review | — | We found none that is deterministic, dependency-free, cross-agent, and covers TLS, headers, cookies, DNS and mail together |

### Standards and guidance followed

- **IETF**: RFC 8996 (TLS 1.0/1.1 deprecated), RFC 9846 (TLS 1.3), RFC 6797 (HSTS), RFC 7208 (SPF), RFC 6376/8301 (DKIM), **RFC 9989 (DMARC, May 2026, replaces RFC 7489)**, RFC 8461 (MTA-STS), RFC 8460 (TLS-RPT), RFC 8659 (CAA), RFC 9364 and RFC 9905 (DNSSEC, SHA-1 retirement), RFC 9116 (security.txt).
- **CA/Browser Forum** Baseline Requirements: certificate lifetimes drop to 200 days (March 2026), 100 days (March 2027) and 47 days (March 2029), so expiry warnings scale with the certificate's own lifetime instead of using fixed day counts.
- **MDN and OWASP** (Secure Headers Project, cheat sheets): current header recommendations, including the retirement of `X-XSS-Protection`, `Expect-CT`, `Public-Key-Pins` and `Feature-Policy`.
- **Google, Yahoo and Microsoft** bulk-sender requirements: SPF, DKIM and DMARC are now operational requirements, not just good practice.
- **Japan**: IPA「安全なウェブサイトの作り方」, IPA/CRYPTREC「TLS暗号設定ガイドライン」(recommended profile requires TLS 1.2+), the 2023 joint government request for DMARC adoption, and JPRS WHOIS for .jp registration data (JPRS offers no RDAP for .jp).

Where sources disagree (for example IPA's older advice to send `X-XSS-Protection: 1; mode=block`), the tool follows current browser-vendor and OWASP guidance and the interpretation guide explains the difference.

## 2. Scope of the first release

**In**: everything that can be decided reliably from public DNS, one TLS endpoint and one page, with few requests:

- HTTPS and certificate (10 checks), browser protections (12), e-mail authentication (6), DNS and domain (6), website software and content (7).
- Single and batch audits, stored history, comparison between runs.
- JSON, Markdown, standalone HTML and CSV output in English, Japanese, Vietnamese, Korean, Simplified Chinese, Spanish, French and German.
- Report templates for different readers (full, executive, checklist, periodic), all rendered from the same stored result.

**Out, on purpose**:

- Anything resembling penetration testing: exploitation, fuzzing, brute force, path or subdomain enumeration, port scanning.
- Checks that need many connections (cipher enumeration) or SMTP access (STARTTLS, DANE for mail).
- Scores and grades.
- Automatic fixing.
- Fetching and analysing external JavaScript files.

The guiding rule is *fewer checks, each one trustworthy*: a finding is only reported when its evidence is direct, and anything else is labelled "could not verify".

## 3. Architecture

```
            ┌──────────────────────────── Agent Skill ────────────────────────────┐
user ──▶ AI agent ──reads──▶ SKILL.md + references/         (orchestration, context, explanation)
            │
            └─runs──▶ scripts/wsa.mjs (CLI) ─▶ lib/audit.mjs
                                                 │
                 ┌───────────────────────────────┼────────────────────────────────┐
                 ▼                               ▼                                ▼
          collect/*  (I/O)                 rules/*  (pure)                  report/*  (pure)
   DNS · TLS · HTTP · e-mail · domain   evidence → findings          JSON · Markdown · HTML · CSV · diff
                 │                               ▲                                ▲
                 ▼                               │                                │
            net/*  (guarded I/O)            data/*  locales/*  ───────────────────┘
   dns-client · tls-probe · http-client · whois · guard
```

Three layers that do not know about each other's internals:

1. **Audit engine** (`net/`, `collect/`): performs the network operations and returns an *evidence* document. All outbound connections go through `net/guard.mjs`. Collectors never judge.
2. **Rules** (`rules/`, `data/`): each rule is a pure function `(evidence, context) → finding`. No I/O, so every rule is unit-testable with hand-written evidence and re-runnable on stored evidence.
3. **Presentation** (`report/`, `locales/`) and **AI guidance** (`SKILL.md`, `references/`): findings carry a check id, a reason code (`variant`) and parameters; texts are rendered from locale files. The AI layer adds context and language, and never changes a finding.

### Decisions

- **Node.js, zero dependencies.** Node's `tls` module exposes the certificate chain and validation result even when validation fails, which Python's standard library does not. Everything else needed (DNS wire protocol, HTML scanning, CSV, RDAP) is small enough to implement. No dependencies means nothing to install, no supply chain and no licence audit.
- **Own DNS stub resolver.** Node's `dns` module cannot query DS or DNSKEY, does not expose the AD flag and blurs NXDOMAIN, NODATA and SERVFAIL. Those distinctions are exactly what separates "absent" from "could not verify", and they enable an offline DS↔DNSKEY digest check.
- **No Public Suffix List.** The registrable domain is approximated by the DNS zone apex (found by SOA lookups), DMARC uses the RFC 9989 tree walk, and a short list of shared hosting suffixes marks zone-level checks as not applicable. This avoids a large data file that goes stale.
- **Findings are language-neutral.** `result.json` stores ids and parameters; any stored result can be re-rendered in another language or with other branding.
- **Classification instead of a grade.** Status (issue / risk / recommendation / unverified / info / pass / not applicable) and severity are separate, and priority (P1–P3) is derived from both.
- **History is plain files.** One directory per host and run. No database, nothing to migrate, easy to delete.

### Safety model

See [SECURITY.md](../SECURITY.md) for the threat model: SSRF and DNS rebinding (guard, pinning, per-hop validation), untrusted content (sanitised evidence, escaped reports with a restrictive CSP, agent instructions), privacy (no cookie values, redacted secrets, no registrant data, no telemetry).

## 4. Adding a check

1. Add a rule object to the matching file in `rules/`. Return `{ status, severity, variant, params, evidence, observedAt }`.
2. If it needs new data, extend a collector; keep judgement out of it.
3. Add `title`, `why`, `fix` and one text per `variant` to **every** locale.
4. Add references to `data/references.mjs` (primary sources only).
5. Add unit tests with hand-written evidence, and extend the mock world if the collector changed.
6. Run `npm run docs` to regenerate the catalogue.

`tests/unit/registry.test.mjs` fails if a variant has no text, a text has no variant, locales differ, or a reference is missing.
