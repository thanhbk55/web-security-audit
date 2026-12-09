<div align="center">

<img src="tools/site/icon.svg" width="64" height="64" alt="">

# web-security-audit

**Website security checks your clients can actually read.**

An [Agent Skill](https://agentskills.io/) for Claude Code, Codex and other agents, with a zero-dependency Node.js CLI inside.<br>
It checks the externally visible security configuration of a website and writes a prioritised, evidence-backed report.

[**Live demo**](https://thanhbk55.github.io/web-security-audit/) · [Quick start](#quick-start) · [Report templates](#choose-a-report-template) · [Install](#install) · [日本語](README.ja.md)

[![CI](https://github.com/thanhbk55/web-security-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/thanhbk55/web-security-audit/actions/workflows/ci.yml)
[![Pages](https://github.com/thanhbk55/web-security-audit/actions/workflows/pages.yml/badge.svg)](https://thanhbk55.github.io/web-security-audit/)

`41 checks` · `5 areas` · `8 languages` · `4 report templates` · `0 dependencies` · `no API key`

</div>

<p align="center">
  <a href="https://thanhbk55.github.io/web-security-audit/#templates"><img src="docs/images/demo.en.webp" width="820" alt="Live preview on the demo site, switching between the four report templates and several report languages."></a>
  <br><sub>One check, four documents, eight languages. <a href="https://thanhbk55.github.io/web-security-audit/#templates">Try the live preview</a>.</sub>
</p>

> [!IMPORTANT]
> Use it only on websites you own or are authorised to check. It is an external configuration check, not a penetration test, and it never claims that a site "is secure".

## Quick start

<p align="center"><img src="docs/images/how-it-works.en.svg" width="900" alt="How it works: ask your agent (or run the CLI) → the wsa CLI reads DNS, one TLS handshake and a few ordinary web requests → result.json with 41 checks, evidence and references → reports: full, executive, checklist, periodic, in 8 languages."></p>

**1. Install the skill** (Claude Code, Codex and other agents; [other ways](#install)):

```bash
npx skills add thanhbk55/web-security-audit
```

**2. Ask your agent in your own words:**

> *Check the security configuration of example.com and prepare an executive summary for my client.*<br>
> *このサイトのセキュリティ設定を診断して、日本語で対応チェックリストを作ってください。*<br>
> *Audit every site in sites.csv and compare with last month.*

The agent runs the bundled CLI, reads the findings in context, explains them, and tells you where the report files are.

**3. Or run the CLI yourself**, without an agent (Node.js 20+):

```bash
npx --yes github:thanhbk55/web-security-audit audit example.com --template full,executive
```

```text
example.com
  Checked on: 2026-12-08 10:57 UTC · 41 checks
  Overall: Improvements recommended
  Confirmed issue: 2 · Potential risk: 0 · Recommendation: 5 · Passed: 19 · Could not verify: 1
  Limitations: none

  Recommended actions, in priority order
    P2  [Confirmed issue / Medium]  HTTP to HTTPS redirect: The site serves content over plain HTTP (status 200) without redirecting to HTTPS.
    P3  [Confirmed issue / Low]  Obsolete TLS versions (1.0 / 1.1): The server still accepts TLS 1.0, TLS 1.1.
    ...

  result.json         wsa-results/example.com/2026-12-08T10-57-31Z/result.json
  report.en.html      wsa-results/example.com/2026-12-08T10-57-31Z/report.en.html
  executive.en.html   wsa-results/example.com/2026-12-08T10-57-31Z/executive.en.html
  ...
```

Open the `.html` file in a browser. It is one self-contained file that prints cleanly to PDF.

<p align="center"><a href="https://thanhbk55.github.io/web-security-audit/demo/full.en.html"><img src="docs/images/template-full.en.webp" width="680" alt="The first page of a full report: overall status, counts by classification, analyst comments and prioritised actions."></a></p>

## Choose a report template

One check, four documents. Every template is rendered from the same stored result, so they never disagree. A template only chooses what to show: it never changes how a finding is classified, and every one keeps the scope, limitations and disclaimer.

| | Template | Give it to | What it contains |
| --- | --- | --- | --- |
| 📘 | `full` (default) | Anyone who needs the complete record | Summary, prioritised actions, changes since the last check, every finding with evidence, configuration examples and references, passed checks |
| 📄 | `executive` | A client contact or manager who decides but does not configure | Overall status, the items that need a decision with why they matter and what to do, minor items as a short list. No evidence tables |
| ✅ | `checklist` | Whoever makes the changes: developer, hosting company, DNS administrator | One task per item, grouped P1 to P3, with fix steps, examples for the detected stack and the evidence to verify against. Owner, due and done fields; the Markdown version pastes into GitHub, Jira or Backlog as a task list |
| 📅 | `periodic` | Monthly or quarterly maintenance reporting | Current status, what was resolved, new or changed since the previous check, certificate and domain expiry dates, open items |

<table>
  <tr>
    <td width="50%" valign="top"><a href="https://thanhbk55.github.io/web-security-audit/demo/full.en.html"><img src="docs/images/card-full.en.webp" alt="Full report: summary and prioritised actions"></a><br><b>full</b>: summary, priorities, evidence for everything · <a href="https://thanhbk55.github.io/web-security-audit/demo/full.en.html">open sample</a></td>
    <td width="50%" valign="top"><a href="https://thanhbk55.github.io/web-security-audit/demo/executive.en.html"><img src="docs/images/card-executive.en.webp" alt="Executive summary: items that need attention, with why and what to do"></a><br><b>executive</b>: what needs a decision, and why · <a href="https://thanhbk55.github.io/web-security-audit/demo/executive.en.html">open sample</a></td>
  </tr>
  <tr>
    <td width="50%" valign="top"><a href="https://thanhbk55.github.io/web-security-audit/demo/checklist.en.html"><img src="docs/images/card-checklist.en.webp" alt="Remediation checklist: tasks by priority with fix steps and configuration examples"></a><br><b>checklist</b>: tasks with fix steps and examples · <a href="https://thanhbk55.github.io/web-security-audit/demo/checklist.en.html">open sample</a></td>
    <td width="50%" valign="top"><a href="https://thanhbk55.github.io/web-security-audit/demo/periodic.en.html"><img src="docs/images/card-periodic.en.webp" alt="Periodic report: resolved, new and changed items since the previous check"></a><br><b>periodic</b>: what changed since last time · <a href="https://thanhbk55.github.io/web-security-audit/demo/periodic.en.html">open sample</a></td>
  </tr>
</table>

**Every template in every language** is in the [live demo](https://thanhbk55.github.io/web-security-audit/#templates), with a preview you can switch.

### Which one should I send?

| Situation | Template |
| --- | --- |
| Reporting to a client who will not touch the configuration | `executive`, with `full` attached |
| Handing the work to a developer or hosting company | `checklist` |
| A monthly maintenance contract | `periodic`, run with the same `--out` folder each month |
| Keeping a record of what was checked | `full` |

```bash
# Write three documents from one check
wsa audit example.com --template full,executive,checklist --lang ja

# Later, from the stored result, without touching the network:
# another template, another language, your branding and your comments
wsa report wsa-results/example.com/<time>/result.json --template periodic --lang en \
  --brand-name "Your Studio" --brand-logo logo.png --brand-color "#0b5fff" \
  --client "Client Co." --notes notes.md
```

`wsa` stands for `node skills/web-security-audit/scripts/wsa.mjs` in a clone, or `npx --yes github:thanhbk55/web-security-audit`.

### Many sites at once

```bash
wsa audit --input sites.csv --format json,md,html,csv --lang ja
```

Lists can be CSV (`url,label,dkim_selector`; see [examples/sites.csv](examples/sites.csv)), JSON or plain text. Each site gets its own reports, and an overview shows the sites that need attention first, the issues most sites share, and the certificates and domains that expire soon ([sample](https://thanhbk55.github.io/web-security-audit/demo/batch.en.html)). Every run is kept under `wsa-results/<host>/<timestamp>/`, so the next report says what was **resolved**, what is **new** and what **changed**. Nothing is uploaded anywhere.

<p align="center"><a href="https://thanhbk55.github.io/web-security-audit/demo/batch.en.html"><img src="docs/images/batch.en.webp" width="680" alt="Multi-site summary: totals, the most common action items across sites, and certificate and domain expiry per site."></a></p>

## Report languages

<p align="center"><img src="docs/images/languages.webp" width="900" alt="The same report in English, Japanese, Vietnamese, Korean, Simplified Chinese, Spanish, French and German."></p>

| | `--lang` | Sample | | `--lang` | Sample |
| --- | --- | --- | --- | --- | --- |
| English | `en` | [open](https://thanhbk55.github.io/web-security-audit/demo/full.en.html) | 简体中文 | `zh` | [open](https://thanhbk55.github.io/web-security-audit/demo/full.zh.html) |
| 日本語 | `ja` | [open](https://thanhbk55.github.io/web-security-audit/demo/full.ja.html) | Español | `es` | [open](https://thanhbk55.github.io/web-security-audit/demo/full.es.html) |
| Tiếng Việt | `vi` | [open](https://thanhbk55.github.io/web-security-audit/demo/full.vi.html) | Français | `fr` | [open](https://thanhbk55.github.io/web-security-audit/demo/full.fr.html) |
| 한국어 | `ko` | [open](https://thanhbk55.github.io/web-security-audit/demo/full.ko.html) | Deutsch | `de` | [open](https://thanhbk55.github.io/web-security-audit/demo/full.de.html) |

Every text, evidence label and date is localised. The agent explains the results in whatever language you write in. Translations other than English and Japanese have not yet been reviewed by native speakers; corrections are welcome ([how to](CONTRIBUTING.md#adding-a-language)).

## What it checks

41 checks in five areas, all from public information: DNS records, a TLS handshake and a handful of ordinary web requests.

| Area | Checks |
| --- | --- |
| **HTTPS and certificate** | HTTPS availability, certificate trust chain, validity period, host name match, key strength, obsolete TLS versions (1.0/1.1), TLS 1.2/1.3 support, HTTP→HTTPS redirect, HSTS, mixed content |
| **Browser protections** | Content-Security-Policy, X-Content-Type-Options, clickjacking protection, Referrer-Policy, Permissions-Policy, cross-origin isolation headers, CORS, cookie `Secure` / `HttpOnly` / `SameSite`, obsolete headers, security.txt |
| **E-mail spoofing protection** | MX, SPF (including the 10-lookup limit), DKIM (when a selector can be found), DMARC (RFC 9989), MTA-STS, TLS-RPT |
| **DNS and domain** | DNSSEC (including DS/DNSKEY consistency), CAA, name-server redundancy and consistency, dangling CNAME, domain expiry (RDAP, WHOIS for TLDs such as .jp), registrar lock |
| **Website software and content** | Detected CMS/framework/server, version disclosure, end-of-life or known-vulnerable components, third-party scripts, Subresource Integrity, credentials and debug output in the page |

Full catalogue with every possible outcome: [references/checks.md](skills/web-security-audit/references/checks.md). Method and limits per area: [docs/methodology.md](docs/methodology.md).

### Results you can stand behind

Every finding states what was observed, when, why it was judged that way, and links to a primary source (IETF, MDN, OWASP, CA/Browser Forum, IPA, vendor documentation). Findings are classified, not scored:

| Classification | Meaning |
| --- | --- |
| Confirmed issue | A misconfiguration backed by direct evidence |
| Potential risk | Evidence suggests a problem that cannot be confirmed from outside |
| Recommendation | Hardening worth adopting; its absence is not a vulnerability |
| Could not verify | No conclusion was possible, and the report says so |
| Information / Passed / Not applicable | Context, and what is in order |

A missing security header is a recommendation, not a "vulnerability". A DKIM key that cannot be found is "could not verify", because selectors cannot be discovered from outside. Severity takes context into account, for example whether the page has a login form or sets a session cookie. There is deliberately no letter grade. Priorities are P1 (act now), P2 (plan soon) and P3 (when convenient), and fixes come with configuration examples for the detected stack (nginx, Apache, IIS, Cloudflare, Next.js, WordPress, PHP and others).

## Install

Requires **Node.js 20 or newer** (22+ recommended). No other dependencies, no build step, no account.

<details open>
<summary><b>skills.sh</b> (Claude Code, Codex and others)</summary>

```bash
npx skills add thanhbk55/web-security-audit
```

Non-interactive, for both agents, user-wide:

```bash
npx skills add thanhbk55/web-security-audit --skill web-security-audit -g -a claude-code -a codex -y
```

</details>

<details>
<summary><b>Claude Code</b></summary>

As a plugin, from inside Claude Code:

```text
/plugin marketplace add thanhbk55/web-security-audit
/plugin install web-security-audit@web-security-audit
```

Or copy the skill folder by hand (use `.claude/skills/` inside a project for a project-only install):

```bash
git clone https://github.com/thanhbk55/web-security-audit.git
cp -R web-security-audit/skills/web-security-audit ~/.claude/skills/
```

</details>

<details>
<summary><b>Codex</b></summary>

```bash
git clone https://github.com/thanhbk55/web-security-audit.git
mkdir -p ~/.agents/skills && cp -R web-security-audit/skills/web-security-audit ~/.agents/skills/
```

Codex picks the skill up automatically when a request matches; you can also invoke it explicitly with `$web-security-audit`. Use `.agents/skills/` in a repository for a project-level install.

</details>

<details>
<summary><b>Other agents</b></summary>

Any agent that implements the Agent Skills specification can use the folder `skills/web-security-audit/` as is.

</details>

## CLI reference

| Command | Purpose |
| --- | --- |
| `wsa audit <domain-or-url>...` | Audit one or more sites |
| `wsa audit --input sites.csv` | Audit a list from CSV, JSON or a text file |
| `wsa report <result.json>` | Re-render a stored result: other template, other language, your branding, your comments. No network access |
| `wsa diff <old.json> <new.json>` | Compare two results |
| `wsa checks` | List all checks |

Most used options: `--lang <code>`, `--template full,executive,checklist,periodic`, `--format json,md,html,csv`, `--out <dir>`, `--dkim-selector <name>`, `--brand-name`, `--brand-logo`, `--client`, `--notes`, `--fail-on issue|risk|P1|P2|P3`. All options: [references/cli.md](skills/web-security-audit/references/cli.md), or `wsa --help`.

### In CI

```yaml
- uses: actions/setup-node@v4
  with: { node-version: 22 }
- run: npx --yes github:thanhbk55/web-security-audit audit example.com --fail-on issue
```

`--fail-on` makes the command exit with code 2 when findings reach that level.

## Safety by design

- **Low impact.** One audit makes about five ordinary HTTP requests to the site (the page, the plain-HTTP variant, one request with an `Origin` header, `/.well-known/security.txt`), up to four extra TLS handshakes to read the certificate and the supported protocol versions, and around fifty DNS queries. No crawling, no path guessing, no brute force, no exploitation, no authentication bypass.
- **SSRF and DNS-rebinding protection.** Hosts that resolve to private, loopback, link-local or otherwise non-public addresses are refused (unless you pass `--allow-private` for your own staging host). Every host is resolved once and pinned; redirects are re-validated at every hop and limited to ports 80/443.
- **Prompt-injection aware.** Page content and DNS data are treated as untrusted. Evidence is sanitised, length-capped and never contains page bodies; the skill instructs the agent to treat it as data. HTML reports escape everything and ship with a Content-Security-Policy that forbids scripts and network loads.
- **Privacy.** No telemetry, no project server, no API keys. Cookie values are never stored, detected credentials are redacted, registrant contact data from WHOIS/RDAP is never read.
- **Never changes the site.** The tool only reads. Fixes are described, not applied.

Details: [SECURITY.md](SECURITY.md).

## Limitations

This tool sees what any visitor on the internet can see, at one moment, from one network location. It cannot find application vulnerabilities such as SQL injection or broken access control, it does not look behind logins, it does not enumerate cipher suites or subdomains, and it reads software versions only where the site announces them. For those needs, use a vulnerability assessment or penetration test by a qualified provider. See [docs/methodology.md](docs/methodology.md) for the limits of each check.

## How it is built

```
skills/web-security-audit/
├── SKILL.md              instructions for the AI agent
├── references/           check catalogue, interpretation guide, reporting guide, CLI reference
└── scripts/
    ├── wsa.mjs           CLI entry point
    └── lib/
        ├── net/          DNS client, TLS probe, guarded HTTP client, WHOIS
        ├── collect/      evidence collectors (DNS, TLS, HTTP, e-mail, domain, page)
        ├── rules/        pure rule functions: evidence → findings
        ├── data/         signatures, end-of-life data, references, remediation examples
        ├── locales/      report texts: en, ja, vi, ko, zh, es, fr, de
        └── report/       templates, Markdown, HTML, CSV, diff
```

The audit engine, the rules and the AI guidance are separate layers: collectors gather evidence, rules are pure functions of that evidence, and texts live in locale files. Adding a check means adding one rule, its texts and a test. See [docs/design.md](docs/design.md) and [CONTRIBUTING.md](CONTRIBUTING.md).

## Development

```bash
npm test           # offline test suite (mock DNS, HTTP, TLS, RDAP and WHOIS servers)
npm run check      # validate the skill against the Agent Skills specification
npm run locales    # check every translation against the English source
npm run examples   # regenerate examples/
npm run site       # build the project site into _site/
npm run docs       # regenerate references/checks.md
```

There are no runtime or development dependencies, so there is nothing to install and no third-party licence to track. `npm run previews` regenerates the images in `docs/images/` (screenshots, the animation, the language grid and the diagram) and is the only script that needs extra software (headless Chrome and ImageMagick).

## Licence

[MIT](LICENSE)
