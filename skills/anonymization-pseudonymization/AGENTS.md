# AGENTS.md - instructions for any AI agent using this folder

This folder is the **anonymization-pseudonymization** skill. The full workflow is in `SKILL.md`; read it before doing anything with logs.

Agent-independent rules (Claude, Codex, Copilot, Cursor, Gemini, Windsurf, local LLM agents, ...):

1. **Never read, print, grep, summarize or upload raw log content**, the vault (key, mapping, `files-*.csv`, `run-*.json`, `inventory-detail.csv`) or, unless the user explicitly allows it, the pseudonymized output. Your context may be processed by a remote model; that would be a transfer of personal data.
2. Do all processing with the PowerShell scripts in `scripts/`. Read only `inventory-summary.md`, `_anonymization-report.md`, `_validation-report.md` and the scripts' console output (counts and file ids only).
3. Keep raw data, vault and output in local, non-synchronised folders. Do not pass `-AllowSyncedFolder` unless the user asks for it explicitly.
4. Never handle the mapping passphrase. The user runs `Protect-LAMapping.ps1` interactively.
5. Do not share output whose validation result is FAIL (exit code 2).
6. Diagnose rule problems only with masked output (letters -> a/A, digits -> 9) or field names.

Install: copy this whole folder into your agent's skills/instructions location, or reference `SKILL.md` from your agent's project instructions (e.g. `AGENTS.md`, `CLAUDE.md`, `.github/copilot-instructions.md`, `.cursor/rules`, `GEMINI.md`). The scripts work standalone without any agent.
