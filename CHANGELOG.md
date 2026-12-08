# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [1.0.2] - 2026-12-09

### Added
- README warning: run locally, never attach logs in cloud chats (claude.ai, ChatGPT); install notes for claude.ai / Claude Desktop.
- `SKILL.md` rule for cloud chat environments: guidance only, never ask for log uploads.

## [1.0.1] - 2026-12-09

### Fixed
- Shortened the `SKILL.md` description to under 1,024 characters so the skill can be uploaded to claude.ai / Claude Desktop.

### Changed
- README banner and workflow images; LF line endings for all text files.

## [1.0.0] - 2026-12-08

### Added
- Skill `anonymization-pseudonymization` (`skills/anonymization-pseudonymization/SKILL.md`) with an agent-neutral `AGENTS.md`.
- `Invoke-LogInventory.ps1`: data inventory and classification of log sources (no values in the summary).
- `Invoke-LogAnonymization.ps1`: two-pass pseudonymization / anonymization with keyed HMAC-SHA256 tokens, free-text sweep of learned identifiers, file/folder name transformation, vault with mapping list, run record and report.
- `Test-LogAnonymization.ps1`: leak validation (re-detection, mapping originals sweep, optional comparison with the originals), exit codes 0 PASS / 1 REVIEW / 2 FAIL.
- `Protect-LAMapping.ps1`: AES-256 + HMAC encryption of the mapping (PBKDF2-SHA256, 600k iterations).
- Input formats: text logs, syslog (RFC 3164/5424), CSV/TSV, W3C/IIS, JSON/NDJSON, XML, Windows EVTX, `.gz`, `.eml`; UTF-8/UTF-16/Latin-1.
- Coverage for 20 log source types (endpoints, servers, AD/Entra ID, VPN, firewall, DNS, proxy, IDS/NDR, e-mail, AWS/Azure/GCP, SaaS, web/WAF, databases, file servers, backup, Kubernetes, SIEM, network devices) with English and German field names and message texts.
- References: GDPR background, methods, per-source field guide; config example, known-identifiers example, processing record template.
- Claude Code plugin marketplace manifests and skills.sh-compatible layout.
