# Processing record: anonymization / pseudonymization of incident logs

Keep this record with the case file (not with the shared dataset). It documents accountability (Art. 5(2) GDPR) and feeds the record of processing activities (Art. 30(1) GDPR).

## 1. Case and controller
| Field | Value |
|---|---|
| Case id / incident reference | |
| Controller (Art. 30(1)(a)): name, contact, DPO contact | |
| Responsible IR lead | |
| Date(s) of processing | |
| Tool / version / run ids | anonymization-pseudonymization `<version>`, runs `<runId>` |
| Key fingerprint | |

## 2. Purpose and legal basis (Art. 30(1)(b), Art. 6)
| Field | Value |
|---|---|
| Purpose | e.g. analysis of security incident by external DFIR provider; notification to authority |
| Legal basis | e.g. Art. 6(1)(f) + Recital 49 (network and information security); Art. 6(1)(c) (Art. 33 GDPR, NIS2 reporting) |
| Balancing test summary (if 6(1)(f)) | |
| Works council / internal agreement checked (DE: § 87(1) No. 6 BetrVG) | yes / no / n.a. |

## 3. Data subjects and data (Art. 30(1)(c))
| Field | Value |
|---|---|
| Categories of data subjects | employees, external users, customers, attackers |
| Log sources and time range | (from `inventory-summary.md`) |
| Categories of personal data | (identifier categories and counts from the inventory) |
| Special categories (Art. 9) possible? | |

## 4. Method
| Field | Value |
|---|---|
| Mode | pseudonymize / anonymize |
| Kept in clear (and why) | e.g. attacker IPs (IOC), external domains, timestamps |
| Redacted | secrets, keys, hashes, card numbers, IBANs, e-mail bodies |
| Config file (path in vault) | |
| Validation result | PASS / REVIEW (accepted items: ...) / FAIL |
| Re-identification risk assessment (singling out, linkability, inference, motivated intruder) | |

## 5. Recipients and transfers (Art. 30(1)(d), (e))
| Field | Value |
|---|---|
| Recipient(s) | |
| Role (processor with DPA Art. 28 / independent controller / authority) | |
| Transfer outside EU/EEA? Safeguard (Art. 44 ff.) | |
| Transfer method (encryption, channel) | |
| Date sent, by whom | |

## 6. Retention and deletion (Art. 30(1)(f))
| Item | Retention | Deleted on / by |
|---|---|---|
| Raw logs | | |
| Pseudonymized dataset | | |
| Mapping + key (vault) | | |
| Recipient's copy (confirmation requested) | | |

## 7. Security measures (Art. 30(1)(g), Art. 32)
- Processing local only, no cloud services, no cloud-synchronised folders.
- Vault restricted to: (names / roles).
- Mapping encrypted (AES-256, PBKDF2-SHA256), passphrase stored in: (password manager / safe).
- Separation of duties: key holder != recipient != analyst sharing the data.

## 8. Re-identification log
| Date | Requested by | Token(s) | Reason / legal basis | Approved by | Result shared with |
|---|---|---|---|---|---|
| | | | | | |
