# anonymization-pseudonymization

Local, GDPR-oriented anonymization and pseudonymization of incident-response logs with a protected mapping list. PowerShell only (Windows PowerShell 5.1 or PowerShell 7). No internet access and no external modules needed.

- `SKILL.md` - workflow for AI agents (and humans)
- `AGENTS.md` - agent-independent safety rules
- `scripts/` - inventory, anonymization, validation, mapping encryption
- `references/` - GDPR background, methods, per-source field guide
- `assets/` - config example, known-identifiers example, processing record template

## Quick start (no AI needed)

```powershell
$S = "<path-to-this-folder>\scripts"
# 1-2 inventory and classification
powershell -NoProfile -ExecutionPolicy Bypass -File "$S\Invoke-LogInventory.ps1" -InputPath C:\IR\case\raw -ReportPath C:\IR\case\vault\inventory
# 3 config: copy assets\config.example.json to C:\IR\case\vault\config.json and adapt
# 4 transform
powershell -NoProfile -ExecutionPolicy Bypass -File "$S\Invoke-LogAnonymization.ps1" -InputPath C:\IR\case\raw -OutputPath C:\IR\case\pseudonymized -VaultPath C:\IR\case\vault -ConfigPath C:\IR\case\vault\config.json
# 5 validate
powershell -NoProfile -ExecutionPolicy Bypass -File "$S\Test-LogAnonymization.ps1" -OutputPath C:\IR\case\pseudonymized -VaultPath C:\IR\case\vault -ConfigPath C:\IR\case\vault\config.json -InputPath C:\IR\case\raw
# 6 protect the mapping (asks for a passphrase)
powershell -NoProfile -ExecutionPolicy Bypass -File "$S\Protect-LAMapping.ps1" -Path C:\IR\case\vault\mapping-<run>.csv -RemovePlaintext
```

Keep `raw`, `vault` and the output on local disks that are not synchronised to OneDrive/Dropbox/iCloud. The scripts refuse such paths.
