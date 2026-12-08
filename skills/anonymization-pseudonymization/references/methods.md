# Methods: what happens to each category and why

## Contents
1. Choosing pseudonymize vs. anonymize
2. Token formats
3. Why keyed HMAC and a vault
4. Free-text sweep and file names
5. Re-identification risk tests
6. Keeping the data useful
7. Tuning the configuration

## 1. Choosing pseudonymize vs. anonymize

```
Does anyone legitimately need to map findings back to a person/device?
 |-- yes (DFIR provider, insurer, CERT, HR/legal follow-up) --> pseudonymize (Mode=pseudonymize)
 |                                                             key + mapping in vault, encrypted, access-logged
 `-- no (training, publication, statistics, long-term archive) --> anonymize (Mode=anonymize)
                                                                   ephemeral key, no mapping
                                                                   + run the risk tests (section 5)
                                                                   + consider: drop free-text fields, shift time,
                                                                     PreserveSubnet24=false, aggregate before sharing
```

A pseudonymized set can later be turned into an anonymous one by deleting the key and mapping and checking the residual risk.

## 2. Token formats

| Category | Example output | Notes |
|---|---|---|
| USER | `usr-3fa2c1d0` | same user = same token across all sources (AD, VPN, Linux, mail) |
| HOST | `host-5f002edd`, `host-5f002edd.dom-d5f7d032.invalid` | first label = host, rest = domain; machine accounts keep `$` |
| DOMAIN | `dom-d5f7d032.invalid` | `.invalid` is reserved (RFC 2606) and never resolves |
| NBDOMAIN | `DOM-CE1DC1` | NetBIOS domain in `DOMAIN\user` |
| EMAIL | `mail-dc49be34@evil-phish.example` / `mail-d97ba5f3@dom-3d4552e5.invalid` | local part always pseudonymized, internal domains pseudonymized, external kept (IOC) unless `ExternalDomains=pseudonymize` |
| PERSON / DIRNAME | `person-b5d070a2` / `CN=cn-e947968c,OU=Finance,DC=dom-...,DC=invalid` | display names, AD common names; OU names are kept |
| SID | `S-1-5-21-2599300163-3366452631-2963232691-918931108` | fake domain part; built-in RIDs (< 1000, e.g. 500, 512) kept so roles stay visible |
| IPv4 | private `10.211.214.57`, public `245.42.155.80` | private -> 10/8, public -> 240/4 (reserved, never routable); with `PreserveSubnet24` hosts of one /24 stay in one pseudo /24 and keep their last octet |
| IPv6 | `2001:db8:193c:...` | documentation prefix |
| MAC | `02:f1:b9:2e:ad:ca` | locally administered; `KeepMacOui=true` keeps the vendor prefix |
| PHONE | `phone-88e0d30e` | only numbers with `+` country code |
| SUBJECT | `subj-166525d3` | same subject = same token: phishing campaigns stay recognisable |
| Secrets, keys, hashes, cards, IBANs | `[REDACTED-SECRET]`, `[REDACTED-CARD]`... | never mapped: a mapping of secrets would itself be a secret store |

Pseudonyms never collide with real values present in the input. Collisions between tokens are resolved automatically.

## 3. Why keyed HMAC and a vault

- `token = HMAC-SHA256(secret key, type | value)`, truncated. Without the key nobody can recompute tokens from guessed usernames or IPs. A plain SHA-256 of an IPv4 address can be reversed by trying all 2^32 addresses in minutes.
- The same key yields the same tokens in later runs, so new log batches stay consistent with earlier ones. The mapping files are also re-used to resolve collisions identically.
- The **mapping list** (`mapping-<run>.csv`) is the re-identification table: EntityType, Original, Pseudonym, Occurrences, FirstSeenFileId, KeyFingerprint, RunId. `files-<run>.csv` maps file ids to original and output paths. Both, and `pseudonymization.key`, are "additional information" under Art. 4(5): keep them separately, encrypted (`Protect-LAMapping.ps1`), with access limited to named people, and log every re-identification.
- The vault folder ACL is set to the current user only. Backups of the vault need the same protection.

## 4. Free-text sweep and file names

Pass 1 collects every username, hostname, display name and AD CN seen in structured fields (event XML, JSON, key=value, CSV columns, sshd/sudo phrases, rendered Windows messages in English and German...). Pass 2 replaces these strings anywhere: messages, command lines, URLs, file and folder names. Brute-force usernames (`invalid user oracle`) are pseudonymized where they occur but not swept everywhere, to avoid replacing common words. `SweepExclude` and the keep lists protect generic words; `MinSweepLength` (default 3) avoids replacing very short strings.

Names that never appear in a structured field (e.g. a person named only in a ticket comment) need the `KnownIdentifiersFile`.

## 5. Re-identification risk tests

Run these with the user after validation (the validation report lists them):
- **Singling out**: one token with very rare behaviour (CEO mailbox, only Mac in the company, the only VPN user from a country) can identify the person. Consider generalising or dropping those records.
- **Linkability**: tokens are consistent by design. Could the recipient join the data with data they hold (their own logs of the same incident, OSINT on the company)?
- **Inference**: timestamps + locations + activity reveal working hours, health appointments, private browsing. Drop or truncate what the purpose does not need (proxy URLs, DNS queries of non-suspicious hosts).
- **Motivated intruder**: could a determined outsider with public information (LinkedIn, company website, mail headers) re-identify someone?

For anonymize mode also consider aggregation (counts per hour instead of raw events) and k-anonymity on remaining quasi-identifiers (k >= 5 as a usual minimum, higher for sensitive contexts).

## 6. Keeping the data useful

- Lines and structure are preserved (JSON stays valid, CSV columns stay in place, validator checks both).
- Private/public IP class and /24 neighbourhoods stay visible. Ports, protocols, event IDs, process names, hashes of files (SHA-256 of binaries are not personal data) and external IOCs stay intact.
- Timestamps stay exact by default because timelines are the core of incident analysis. `TimeShiftDays` shifts ISO-8601 and syslog timestamps by a constant (relative order kept, correlation with outside sources lost).

## 7. Tuning the configuration

- `InternalDomains`: always set it. Without it only default internal suffixes (`.local`, `.lan`, `.internal`, `.corp`...) are treated as internal.
- `KeepIPs` / `KeepCIDRs`: attacker infrastructure and public resolvers you want readable.
- `AddUserKeys` / `AddHostKeys` / `AddPersonKeys` / `AddSubjectKeys` / `AddDomainKeys`: field names reported by the inventory as "looks identifying, not covered".
- `AddKeepUsers` / `AddKeepHosts`: service accounts or infrastructure names that are not personal and should stay readable (be conservative: service accounts named after people are personal).
- `ExternalDomains`: `pseudonymize` if external domains could identify individuals (small companies, private domains).
- `MailSubject`: `redact` when subjects are not needed. `EmlBody`: `process` only if bodies are required and reviewed.
