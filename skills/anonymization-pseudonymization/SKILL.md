---
name: anonymization-pseudonymization
description: GDPR-compliant, fully local anonymization and pseudonymization of incident-response logs (Windows EVTX, macOS, Linux, AD/Entra ID, VPN, firewall, DNS, proxy, IDS, e-mail, AWS/Azure/GCP, SaaS, web/WAF, databases, file servers, Kubernetes, SIEM, network devices; English and German). Produces a protected re-identification mapping list (keyed HMAC tokens, key and mapping in a separate vault), a data inventory of the log sources and a leak validation report. Use whenever someone wants to anonymize, pseudonymize, mask, sanitize, redact or de-identify logs, prepare logs for a forensics provider, insurer, CERT or authority, needs a mapping list for logs, or wants usernames, IPs, hostnames, e-mails, SIDs or secrets removed from log files - also in Turkish or German ("loglari anonimize et", "Logs pseudonymisieren", "DSGVO-konform"), even if "skill" is not said. Log content must never leave the machine.
license: Apache-2.0
compatibility: Windows PowerShell 5.1+ (built into Windows) or PowerShell 7+ on Windows/macOS/Linux. No internet access, no Python, no external modules. EVTX reading requires Windows.
---

# Anonymization and Pseudonymization of Incident Logs

This skill turns raw incident logs into a dataset that can be shared under GDPR, using local scripts only. It works with any AI coding agent that can run shell commands (Claude Code, Codex, Copilot, Cursor, Gemini CLI, ...) and also works without any AI: every step is a plain PowerShell command.

## Rule zero: log content never leaves the machine

AI agents usually run on a cloud model. Anything the agent *reads* (file contents, command output, search results) is sent to that model. So the agent:

- **Never reads raw logs, never greps or `cat`s them, never opens samples "to understand the format".** Format and content are understood through `Invoke-LogInventory.ps1`, which reports counts and field *names* only.
- **Never reads** the vault: `pseudonymization.key`, `mapping-*.csv`, `files-*.csv`, `run-*.json`, `inventory-detail.csv` (it contains original file names).
- **Does not read pseudonymized output either** unless the user explicitly allows it: pseudonymized data is still personal data (Art. 4(5) GDPR).
- **May read** only the reports designed to be value-free: `inventory-summary.md`, `_anonymization-report.md`, `_validation-report.md`, and the console output of the scripts (counts, file ids).
- Does not pass log content to web searches, subagents, uploads, issue trackers or any other remote tool.
- If something cannot be diagnosed from counts, writes a *local* diagnostic script that prints only masked shapes (letters -> `a`/`A`, digits -> `9`) or field names, never values. Or it asks the user to look locally.

- **Cloud chat environments** (claude.ai web/desktop chat, ChatGPT, other hosted sandboxes): files attached to the chat are already uploaded to the provider. Never ask the user to attach or upload logs there. In such an environment give guidance only (method, GDPR, config) and tell the user to run the scripts locally - with a local coding agent (e.g. Claude Code) or by hand in PowerShell. If a user has already attached real logs, do not process them; say that they were uploaded and recommend deleting the chat and checking whether this is a reportable event.

Tell the user this rule at the start, once, in one or two sentences.

The scripts enforce the storage side: they refuse paths inside OneDrive/Dropbox/Google Drive/iCloud/Nextcloud folders (override `-AllowSyncedFolder` only on explicit user request), lock the vault folder to the current user, and never print original values.

## Working layout (suggest this to the user)

```
C:\IR\<case-id>\raw\            original collected logs (read-only, never modified)
C:\IR\<case-id>\vault\          key, mapping, inventory detail, config  (restricted, never shared)
C:\IR\<case-id>\pseudonymized\  output to share (or \anonymized\)
```

All paths must be local and not cloud-synchronised. Scripts live in this skill's `scripts/` folder. Run them with:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File "<skill>\scripts\<Script>.ps1" <args>
```

`-ExecutionPolicy Bypass` applies to that one process only and changes no system setting. On macOS/Linux use `pwsh -File ...`.

## Workflow

The seven steps follow the standard log de-identification workflow:
`sources -> inventory & classify -> choose method -> transform -> validate -> protect & retain -> monitor`.

### Step 0 - Clarify purpose and recipients (ask, do not assume)

Ask briefly:
1. **Who receives the data and why?** (external DFIR provider, cyber insurer, CERT/BSI/police, vendor support, internal SOC, training). This decides the mode:
   - Analysis by a third party who may need to ask "who is usr-3fa2c1d0?" -> **pseudonymize** (default; mapping is kept).
   - Training, publication, long-term statistics, nobody needs re-identification -> **anonymize** (no key, no mapping).
2. **Internal DNS/mail domains** (e.g. `corp.local`, `contoso.com`). Hosts and mail addresses in these domains get pseudonymized; external domains are kept by default because they are usually IOCs.
3. **IOCs that must stay readable** (attacker IPs/CIDRs). They go into `KeepIPs` / `KeepCIDRs`. Attacker IPs can be personal data too; keeping them rests on legitimate interest (Art. 6(1)(f), Recital 49), so record that decision.
4. **Known names** that appear in free text (employees, customers, project names): offer a `KnownIdentifiersFile` (see `assets/known-identifiers.example.csv`). Free-text names are not detected otherwise (there is deliberately no cloud NER).
5. Whether e-mail subjects/bodies may stay (defaults: subjects pseudonymized for campaign linking, `.eml` bodies redacted) and whether timestamps should be shifted (default: kept).

If the user already gave these answers, don't ask again.

### Step 1+2 - Inventory and classify (data analysis)

```powershell
... -File scripts\Invoke-LogInventory.ps1 -InputPath C:\IR\case\raw -ReportPath C:\IR\case\vault\inventory [-ConfigPath ...] [-MaxLinesPerFile 200000]
```

Read **only** `inventory-summary.md`. Present to the user:
- sources found (Windows, Linux, macOS, firewall, mail, web, cloud...), formats, sizes, skipped files and the conversions they need (`.journal`, `.logarchive`, archives, `.msg`/`.pst`);
- the identifier categories with occurrence/distinct counts and their class (direct identifier / indirect identifier / sensitive) and the default method (table below);
- **field names that look identifying but are not covered yet**. Propose config additions (`AddUserKeys`, `AddHostKeys`, `AddPersonKeys`, `AddSubjectKeys`) for them.

Use `references/log-sources.md` to check per source which fields matter and how to export binary formats to text first.

### Step 3 - Choose the method per category

Default policy (details and rationale in `references/methods.md`):

| Category | Class | Default method |
|---|---|---|
| Usernames, UPNs, e-mail local parts, SIDs, AD CNs, display names, phone numbers | direct identifier | keyed pseudonym (`usr-`, `mail-`, `person-`, `cn-`, `phone-`, SID with fake domain) |
| Internal hostnames / domains, NetBIOS domains | indirect, often direct (named after people) | pseudonym (`host-`, `dom-....invalid`, `DOM-`) |
| IPv4 / IPv6 / MAC | indirect (online identifier) | pseudonym that stays a valid address: private -> `10/8`, public -> `240/4`, `/24` structure kept; IPv6 -> `2001:db8::/32`; MAC -> `02:...` |
| Passwords, tokens, cookies, API keys, JWTs, private keys, NTLM hashes | sensitive | **redacted, never mapped** |
| Card numbers (Luhn), IBANs (mod-97) | sensitive financial | **redacted, never mapped** |
| Mail subjects | content | pseudonym (same subject = same token) or redact |
| External domains / IOC IPs | threat data | kept (configurable) |
| Timestamps | indirect | kept (optional `TimeShiftDays`) |

Create the config in the vault from `assets/config.example.json` and fill in the answers from Step 0. Only keys that differ from the defaults are needed; `Add*` keys extend default lists instead of replacing them.

### Step 4 - Transform

```powershell
... -File scripts\Invoke-LogAnonymization.ps1 -InputPath C:\IR\case\raw -OutputPath C:\IR\case\pseudonymized -VaultPath C:\IR\case\vault -ConfigPath C:\IR\case\vault\config.json
# anonymize instead: add -Mode anonymize (no -VaultPath needed; nothing is kept)
```

What it does: pass 1 learns identifiers from structured fields across all files. Pass 2 writes the transformed copy and replaces the learned identifiers everywhere, including free text and file/folder names. The original folder is never modified. The mapping (`mapping-<run>.csv`: EntityType, Original, Pseudonym, Occurrences, FirstSeenFileId, KeyFingerprint, RunId) and the run manifest go to the vault. Re-running with the same vault key gives the same pseudonyms, so later batches stay linkable.

### Step 5 - Validate

```powershell
... -File scripts\Test-LogAnonymization.ps1 -OutputPath C:\IR\case\pseudonymized -VaultPath C:\IR\case\vault -ConfigPath C:\IR\case\vault\config.json -InputPath C:\IR\case\raw
```

`-InputPath` is optional but recommended (and needed in anonymize mode): originals are re-detected locally and searched for in the output. Read `_validation-report.md`. Exit code `0` = PASS, `1` = REVIEW (residual identifier-like values), `2` = FAIL (leaks: originals, secrets or financial data present).

- **FAIL**: do not share. Find the cause from the categories and file:line references (no values are shown), adjust the config (keys, keep lists, known identifiers) and re-run Steps 4-5. If a rule itself is wrong, use a masked local diagnostic. Never print the values.
- **REVIEW**: typical causes are kept IOCs, version strings that look like IPs, or new identifier types. Let the user spot-check the listed lines locally.
- Also walk through the manual checks at the end of the report (singling out, linkability, inference, motivated intruder) with the user, especially for VIP accounts and unique hosts.

### Step 6 - Protect and retain

- Encrypt the mapping (the user runs this interactively and types the passphrase; the agent never handles it):
  `... -File scripts\Protect-LAMapping.ps1 -Path C:\IR\case\vault\mapping-<run>.csv -RemovePlaintext`
  Decrypt only for a documented re-identification request: `-Decrypt`.
- Keep key/mapping separate from the shared data and from the recipient (separation of duties; ideally held by the DPO or the IR lead). Store the passphrase in a password manager.
- Define retention: delete the mapping and key when the case is closed or the retention period ends. Deleting the key turns the pseudonymized set into one that can no longer be re-identified via the key, though other linkability remains.
- Fill in the processing record `assets/processing-record-template.md` (Art. 5(2) accountability, Art. 30 RoPA entry, legal basis, recipients, retention, TOMs). Share via an encrypted channel; use a DPA (Art. 28) with processors such as DFIR providers.

### Step 7 - Monitor and improve

For new log batches use the same vault (same key, so the pseudonyms stay consistent). Re-run the inventory when sources or logging settings change and extend the config. Re-validate every batch before sharing.

## Script reference

| Script | Purpose | Key parameters |
|---|---|---|
| `Invoke-LogInventory.ps1` | Step 1-2 data analysis | `-InputPath -ReportPath [-ConfigPath -MaxLinesPerFile]` |
| `Invoke-LogAnonymization.ps1` | Step 4 transform + mapping | `-InputPath -OutputPath -VaultPath [-ConfigPath -Mode pseudonymize/anonymize -NoDiscoveryPass -Force]` |
| `Test-LogAnonymization.ps1` | Step 5 leak validation | `-OutputPath [-VaultPath/-MappingFile -InputPath -ConfigPath -ReportPath]` |
| `Protect-LAMapping.ps1` | Step 6 encrypt/decrypt vault files | `-Path [-Decrypt -RemovePlaintext -OutFile]` |
| `LogAnon.Common.ps1` | shared engine (dot-sourced) | - |

Supported input: text logs in any encoding (UTF-8/UTF-16/Latin-1), `.gz`, `.evtx` (Windows), JSON/JSONL, CSV (header-aware), W3C/IIS and Exchange tracking (`#Fields`), syslog RFC 3164/5424, CEF/LEEF/key=value, auditd, Windows event XML, rendered Windows messages in English and German (`Account Name:` / `Kontoname:`), `.eml`. Not supported (convert first, see `references/log-sources.md`): archives, systemd `.journal`, macOS `.logarchive`/`.tracev3`, `.etl`, `.evt`, `.msg`/`.pst`, databases, pcaps, memory images.

## Known limits (state them honestly to the user)

- Person names in free text are found only if they also appear in a structured field or in the `KnownIdentifiersFile`. There is no machine-learning NER, by design.
- Positional formats without a header (e.g. Palo Alto syslog CSV) only get value-pattern detection (IPs, e-mails, `DOMAIN\user`, MACs).
- Phone numbers without a `+` country prefix, postal addresses, national ID numbers and licence plates are not detected.
- Pseudonymized output is still personal data. Calling it "anonymous" requires the Recital 26 test (all means reasonably likely to be used), not just running the script.
- Over-pseudonymization is possible (e.g. a word that is also a username). It reduces analytic value, not privacy.

## References

- `references/gdpr.md` - legal basis, anonymization vs. pseudonymization, EDPB/WP29 guidance, accountability, sharing.
- `references/methods.md` - technique per category, token formats, risk tests, how to decide anonymize vs. pseudonymize.
- `references/log-sources.md` - per source (endpoints, servers, AD/Entra, VPN, firewall, DNS, proxy, IDS, mail, cloud, SaaS, web/WAF, apps, DB, file servers, backup, Kubernetes, SIEM, network devices): typical identifying fields and export/conversion commands.
- `assets/config.example.json`, `assets/known-identifiers.example.csv`, `assets/processing-record-template.md`.
