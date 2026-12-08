<p align="center">
  <img src="docs/images/banner.png" alt="Anonymization and Pseudonymization - GDPR-compliant, fully local de-identification of incident-response logs" width="100%">
</p>

# Anonymization and Pseudonymization

**GDPR-compliant, fully local anonymization and pseudonymization of incident-response logs, with a protected re-identification mapping list.**

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
![PowerShell 5.1 | 7+](https://img.shields.io/badge/PowerShell-5.1%20%7C%207%2B-5391FE)
![Local only](https://img.shields.io/badge/data-local%20only-success)
![Agent Skill](https://img.shields.io/badge/Agent%20Skill-SKILL.md-orange)

After a security incident, logs have to be shared with forensics providers, insurers, CERTs, authorities or vendors. They are full of personal data: user names, e-mail addresses, IP addresses, host names, SIDs, names in free text, and often secrets. This skill gives AI agents (and humans) a repeatable, documented workflow and a set of PowerShell scripts that

1. **inventory and classify** the collected log sources,
2. **pseudonymize** (reversible with a separately kept key) or **anonymize** them,
3. write a **mapping list** (original -> token) into a locked, local **vault**,
4. **validate** the result for leaks, and
5. **encrypt** the mapping.

<p align="center">
  <img src="docs/images/workflow.png" alt="Workflow: inventory, configure, transform, validate, protect, document" width="100%">
</p>

> **Log content never leaves the machine.** The scripts run locally, use no network and no external modules, and print counts only. An AI agent using this skill only runs the scripts and reads the summaries; it never reads raw logs, the vault or the output.

---

## Contents

- [Features](#features)
- [Supported log sources](#supported-log-sources)
- [Installation](#installation)
- [Usage](#usage)
- [How it works](#how-it-works)
- [GDPR](#gdpr)
- [Security model](#security-model)
- [Limits](#limits)
- [Repository layout](#repository-layout)
- [Contributing and security](#contributing-and-security)
- [License](#license)

## Features

- **Keyed, consistent pseudonyms** - HMAC-SHA256 with a per-case key: the same user is always `usr-3f9a1c2b` across all files and runs, so timelines stay analysable.
- **Format-preserving tokens** - private IPv4 -> `10.x.x.x` (optionally /24-preserving), public -> `240.0.0.0/4`, IPv6 -> `2001:db8::/32`, MAC -> locally administered `02:..`, SIDs keep their well-known RID, internal domains -> `dom-xxxxxxxx.invalid`.
- **Secrets are destroyed** - passwords, tokens, JWTs, cloud keys, private keys, NTLM hashes, card numbers (Luhn) and IBANs (mod 97) are redacted and never mapped.
- **Two-pass discovery** - identifiers learned from structured fields are also replaced in free text and in file/folder names.
- **IOCs stay readable** - attacker IPs/CIDRs and external domains can be kept in clear (documented allowlist).
- **English and German** field names and message texts (e.g. `Kontoname`, `Arbeitsstationsname`, `Benutzer`, `Betreff`).
- **Many formats** - text, syslog (RFC 3164/5424), CSV/TSV, W3C/IIS, JSON/NDJSON, XML, Windows `.evtx`, `.gz`, `.eml`; UTF-8/UTF-16/Latin-1.
- **Leak validation** - re-detection, sweep for every mapped original, optional comparison with the originals; exit code 0 PASS / 1 REVIEW / 2 FAIL.
- **Encrypted mapping** - AES-256 + HMAC, PBKDF2-SHA256 with 600,000 iterations.
- **Agent-neutral** - works with Claude Code, Codex, Gemini CLI, Cursor, GitHub Copilot and any agent that can read `SKILL.md`/`AGENTS.md` and run PowerShell; also usable without any AI.

## Supported log sources

| Priority | Sources |
|---|---|
| 1 | Identity: Active Directory, Entra ID / Azure AD sign-in and audit logs, LDAP |
| 2 | Affected endpoints and servers: Windows Security/System/Sysmon/PowerShell, EDR/AV, macOS unified log, Linux auth/syslog/journald/auditd, USB/file activity |
| 3 | VPN and remote access |
| 4 | Firewall, DNS, proxy/SWG, IDS/IPS/NDR, network devices |
| 5 | Cloud (AWS CloudTrail, Azure Activity, GCP Audit), SaaS/M365, e-mail/Exchange, web server/WAF/load balancer, application servers, databases, file server/NAS/SharePoint, backup, container/Kubernetes, SIEM exports |

Field guide per source: [`references/log-sources.md`](skills/anonymization-pseudonymization/references/log-sources.md).

## Installation

Requirements: Windows PowerShell 5.1 (built into Windows 10/11 and Server) or PowerShell 7+ on Windows, macOS or Linux. Reading `.evtx` requires Windows.

> [!WARNING]
> **Run it locally - never upload logs to a cloud chat.**
> The skill is designed for **local** agents (Claude Code, Codex CLI, Gemini CLI, Cursor, ...) or for running the scripts by hand. The agent only starts the scripts and reads counts; the logs stay on your disk.
>
> If you install the skill in a **cloud chat** (claude.ai web/desktop chat, ChatGPT and similar), any file you attach there is uploaded to the provider. That is a transfer of personal data and defeats the purpose of the skill. Use the skill there **for guidance only** (method, GDPR, configuration) and never attach real logs, the vault, the mapping or the key. The scripts also need PowerShell, which cloud sandboxes usually do not have.
>
> Also keep the case folders (`raw`, `vault`, output) **out of cloud-synchronised folders** (OneDrive, Dropbox, iCloud, Google Drive). The scripts refuse such paths.

### Claude Code (plugin marketplace)

```text
/plugin marketplace add smyrna-pergamum/anonymization-pseudonymization
/plugin install anonymization-pseudonymization@smyrna-pergamum-skills
```

or from a shell:

```bash
claude plugin marketplace add smyrna-pergamum/anonymization-pseudonymization
claude plugin install anonymization-pseudonymization@smyrna-pergamum-skills
```

### skills.sh (Claude Code, Codex, Cursor, Gemini CLI, Copilot and others)

```bash
npx skills add smyrna-pergamum/anonymization-pseudonymization
```

Options: `-a claude-code` (or another agent) to pick the agent, `-g` to install globally.

### claude.ai / Claude Desktop (guidance only)

Download `anonymization-pseudonymization.zip` from the [latest release](https://github.com/smyrna-pergamum/anonymization-pseudonymization/releases/latest) and upload it under **Settings > Capabilities > Skills**. Read the warning above: do not attach logs in the chat.

### Manual

Copy `skills/anonymization-pseudonymization/` to your agent's skill folder, for example:

| Agent | Folder |
|---|---|
| Claude Code | `~/.claude/skills/anonymization-pseudonymization/` |
| Other agents | the agent's skills folder, or point the agent at `AGENTS.md` in the skill folder |

```powershell
git clone https://github.com/smyrna-pergamum/anonymization-pseudonymization.git
Copy-Item -Recurse .\anonymization-pseudonymization\skills\anonymization-pseudonymization "$HOME\.claude\skills\"
```

## Usage

### With an AI agent

Ask in plain language, for example:

> Pseudonymize the incident logs in `D:\IR\case-042\raw` for the external forensics provider. Internal domains are `corp.local` and `contoso.com`; keep the attacker IP 203.0.113.66.

The agent follows the workflow in [`SKILL.md`](skills/anonymization-pseudonymization/SKILL.md): inventory -> config -> transform -> validate -> protect mapping -> processing record. It only sees counts and masked summaries.

### Without an AI agent

```powershell
$S = ".\skills\anonymization-pseudonymization\scripts"

# 1-2  inventory and classification
powershell -NoProfile -ExecutionPolicy Bypass -File "$S\Invoke-LogInventory.ps1" -InputPath D:\IR\case\raw -ReportPath D:\IR\case\vault\inventory

# 3    config: copy assets\config.example.json to D:\IR\case\vault\config.json and adapt

# 4    transform (Mode pseudonymize or anonymize is set in the config)
powershell -NoProfile -ExecutionPolicy Bypass -File "$S\Invoke-LogAnonymization.ps1" -InputPath D:\IR\case\raw -OutputPath D:\IR\case\pseudonymized -VaultPath D:\IR\case\vault -ConfigPath D:\IR\case\vault\config.json

# 5    validate (exit code 0 PASS, 1 REVIEW, 2 FAIL)
powershell -NoProfile -ExecutionPolicy Bypass -File "$S\Test-LogAnonymization.ps1" -OutputPath D:\IR\case\pseudonymized -VaultPath D:\IR\case\vault -ConfigPath D:\IR\case\vault\config.json -InputPath D:\IR\case\raw

# 6    encrypt the mapping (asks for a passphrase)
powershell -NoProfile -ExecutionPolicy Bypass -File "$S\Protect-LAMapping.ps1" -Path D:\IR\case\vault\mapping-<run>.csv -RemovePlaintext
```

Keep `raw`, `vault` and the output on local disks that are **not** synchronised to OneDrive, Dropbox, iCloud or similar; the scripts refuse such paths.

### Outputs

| Location | File | Share? |
|---|---|---|
| output | transformed logs, `_anonymization-report.md/.json` | yes (after validation) |
| vault | `pseudonymization.key`, `mapping-<run>.csv(.enc)`, `files-<run>.csv`, `run-<run>.json`, inventory | **never** |

## How it works

```text
raw logs --> Invoke-LogInventory --> inventory-summary.md (categories, counts, uncovered fields)
         --> Invoke-LogAnonymization
               pass 1: discover identifiers in fields (users, hosts, domains, persons, e-mails)
               pass 2: transform fields + free text + file names; redact secrets
         --> output (tokens)            vault (key, mapping, run record)
         --> Test-LogAnonymization --> PASS / REVIEW / FAIL
         --> Protect-LAMapping     --> mapping-<run>.csv.enc
```

Details: [`references/methods.md`](skills/anonymization-pseudonymization/references/methods.md).

## GDPR

- Pseudonymized logs remain **personal data** (Art. 4(5), Recital 26 GDPR); the mapping and key must be kept separately and protected (Art. 25, 32). Anonymize mode discards the key and the mapping.
- Typical legal basis: Art. 6(1)(f) with Recital 49 (network and information security), Art. 6(1)(c) for notifications under Art. 33/34 GDPR or NIS2.
- The template [`processing-record-template.md`](skills/anonymization-pseudonymization/assets/processing-record-template.md) documents the processing for Art. 5(2) and Art. 30.
- Germany: check works council rights (§ 87(1) No. 6 BetrVG) and § 26 BDSG.

Background, case law (CJEU Breyer C-582/14, EDPS v SRB C-413/23 P) and EDPB Guidelines 01/2025: [`references/gdpr.md`](skills/anonymization-pseudonymization/references/gdpr.md). This project is not legal advice.

## Security model

- No network access, no telemetry, no external modules.
- Vault folder ACL restricted to the current user; cloud-synced paths refused.
- Console and reports show counts and masked shapes only, never values.
- Secrets are redacted and never stored in the mapping.

See [SECURITY.md](SECURITY.md).

## Limits

- Names that appear only in free text (e.g. a person's name in a message) are found only if they were learned from a field or listed in a `KnownIdentifiersFile`.
- Headerless positional CSV columns, phone numbers without a `+` prefix, bare-hex MAC addresses and semicolon-separated CSV columns need configuration or manual review.
- Binary formats other than `.evtx` and `.gz` (e.g. pcap, databases, images) are skipped and listed in the report.
- Always read the validation report and complete its manual checks before sharing.

## Repository layout

```text
.claude-plugin/
  marketplace.json          Claude Code marketplace catalog
  plugin.json               Claude Code plugin manifest
  icon.png                  plugin icon
docs/images/                README banner and workflow images
skills/anonymization-pseudonymization/
  SKILL.md                  workflow for AI agents
  AGENTS.md                 agent-neutral safety rules
  scripts/                  inventory, transform, validate, encrypt (PowerShell)
  references/               GDPR, methods, per-source field guide
  assets/                   config example, known identifiers example, processing record template
```

## Contributing and security

Issues and pull requests are welcome. **Never attach real logs, mappings or keys** - use synthetic examples with documentation ranges (`192.0.2.0/24`, `example.com`). Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## License

[Apache License 2.0](LICENSE)
