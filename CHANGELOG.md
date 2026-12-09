# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [0.1.0] - 2026-12-09

First public release.

### Added

- Agent Skill `web-security-audit` for Claude Code, Codex and other agents that support the Agent Skills specification.
- Zero-dependency Node.js CLI (`wsa`) with `audit`, `report`, `diff` and `checks` commands.
- 41 checks in five areas: HTTPS and certificate, browser protections, e-mail spoofing protection, DNS and domain, website software and content.
- Finding classification (confirmed issue, potential risk, recommendation, could not verify, information, passed, not applicable) with context-aware severity and P1 to P3 priority.
- Reports in JSON, Markdown, standalone HTML (printable, brandable) and CSV.
- Four report templates, selected with `--template`: `full`, `executive` (short summary for a decision-maker), `checklist` (tasks for whoever makes the changes, with Markdown task lists) and `periodic` (recurring report: changes, expiry dates, open items).
- Eight report languages: English, Japanese, Vietnamese, Korean, Simplified Chinese, Spanish, French and German, with translated evidence labels, local date notation and punctuation.
- Batch audits from CSV, JSON or text lists, stored history, and comparison between runs.
- Network guard against SSRF and DNS rebinding; sanitised evidence; no telemetry.
- Test suite with mock DNS, HTTP, TLS, RDAP and WHOIS servers.
- Project site with every template in every language, built from fictional sample data and published to GitHub Pages.
- `tools/check-locale.mjs` to check a translation against the English source.
