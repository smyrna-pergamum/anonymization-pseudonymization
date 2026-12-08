# Security policy

This project processes highly sensitive data (incident-response and forensic logs). Its security model is part of the product.

## Design guarantees

- **Local only.** The scripts never open network connections, load no external modules and send no telemetry. Log content, the key and the mapping never leave the machine.
- **No values on the console.** Scripts print counts, categories and masked shapes only (letters become `a`/`A`, digits become `9`). AI agents using the skill work from these summaries and never read raw logs, the vault or the output.
- **Separated vault.** The HMAC key and the re-identification mapping are written to a vault folder whose ACL is restricted to the current user. Cloud-synchronised folders (OneDrive, Dropbox, iCloud, Google Drive, Box) are refused by default.
- **Secrets are destroyed, not mapped.** Passwords, tokens, private keys, hashes, card numbers and IBANs are redacted and never stored in the mapping.
- **Encrypted mapping.** `Protect-LAMapping.ps1` encrypts the mapping with AES-256-CBC + HMAC-SHA256 (encrypt-then-MAC), key derived with PBKDF2-SHA256 (600,000 iterations).

## Supported versions

| Version | Supported |
|---|---|
| 1.x | yes |

## Reporting a vulnerability

Please report vulnerabilities **privately** via GitHub: *Security* tab -> *Report a vulnerability* (private vulnerability reporting). Do not open a public issue for a vulnerability.

Especially relevant:

- an identifier type or log format that leaks through in clear text after transformation and validation (`Test-LogAnonymization.ps1` reports PASS);
- any path by which log content, the key or the mapping could be written outside the given output/vault folders or sent over the network;
- weaknesses in the token derivation or the mapping encryption.

**Never attach real logs, real mappings or keys to a report or an issue.** Describe the format and give a synthetic example (e.g. `user=jdoe host=PC-0001 ip=192.0.2.10`) instead.

You will get an acknowledgement within 7 days. Fixes are published as a new release with a note in `CHANGELOG.md`.

## Limits

Pseudonymized data is still personal data under GDPR (Art. 4(5), Recital 26). Automated detection cannot guarantee that every identifier in free text is found; always review the validation report and apply the manual checks listed there before sharing a dataset.
