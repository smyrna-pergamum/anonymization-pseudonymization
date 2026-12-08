# Log sources: identifying fields and export commands

Use this during Step 1-2 (inventory) to check that every source is in a text format the scripts can read, and which fields carry identifiers. All export commands run **locally** on the analyst workstation or the source system. None of them sends data anywhere.

Priority for incident response is usually: identity systems -> affected endpoints and servers -> VPN -> firewall/DNS/proxy -> cloud and applications. Narrow the sources and time range to the incident before anonymizing (data minimisation).

## Contents
1. Endpoints (laptops, desktops) and servers
2. Active Directory / Entra ID / LDAP
3. VPN and remote access
4. Firewall, DNS, proxy / secure web gateway, IDS/IPS/NDR
5. E-mail
6. Cloud (AWS, Azure, GCP) and SaaS
7. Web server / WAF / load balancer, application servers
8. Databases, file servers / NAS / SharePoint, backup
9. Containers / Kubernetes, SIEM, network devices
10. German-language content
11. Conversions for unsupported formats

Legend: Det = detected automatically by value pattern anywhere; Key = handled via field name (config `UserKeys`/`HostKeys`/...); Add = add the field name with `Add*Keys` if your export uses it.

## 1. Endpoints and servers

| Logs | Identifying fields | Handling |
|---|---|---|
| Windows Security / System / Sysmon / PowerShell (`.evtx`) | `TargetUserName`, `SubjectUserName`, `TargetDomainName`, `WorkstationName`, `IpAddress`, SIDs, `Computer`, `CommandLine`, `ScriptBlockText`, profile paths `C:\Users\<name>` | `.evtx` read directly on Windows (event XML). Key + Det + free-text sweep |
| EDR / antivirus alerts (Defender, CrowdStrike, SentinelOne, Sophos...) JSON/CSV exports | `DeviceName`, `AccountName`, `AccountUpn`, `InitiatingProcessAccountName`, `RemoteIP`, `FileName`/`FolderPath` with user paths | Key/Det. Add vendor-specific fields (e.g. `InitiatingProcessAccountName`, `ComputerDnsName`) via `AddUserKeys`/`AddHostKeys` |
| USB / device events (Event ID 6416, Sysmon, EDR) | device serial numbers, friendly names ("John's iPhone") | serial numbers are not detected: Add as `AddUserKeys`-like fields if they identify a person, or KnownIdentifiers |
| Linux `auth.log`/`secure`, `syslog`/`messages`, `audit.log` | sshd/sudo/su/pam phrases, `acct=`, `AUID=`, `/home/<user>`, syslog host field | Key + phrase rules + Det |
| Linux `journald` | `_HOSTNAME`, `MESSAGE`, `_UID` | export: `journalctl --file X.journal -o json > X.jsonl` |
| macOS `system.log`, `install.log`, unified log | host in syslog header (`Johns-MacBook-Pro`), `/Users/<name>`, `user 'name'` | unified log export on a Mac: `log show --archive X.logarchive --style ndjson > X.ndjson` (or `log show --last 7d --style ndjson`) |
| Scheduled tasks / services (4698, 7045), file access (4663) | `SubjectUserName`, `ObjectName` paths, `ServiceAccount` | Key + path rules |

Export Windows logs from a live system: `wevtutil epl Security C:\IR\case\raw\HOST-Security.evtx` (needs admin for Security). Optional time filter: `/q:"*[System[TimeCreated[@SystemTime>='2026-11-28T00:00:00']]]"`.

## 2. Active Directory / Entra ID / LDAP

| Logs | Identifying fields | Handling |
|---|---|---|
| DC Security log (4624/4625/4768/4769/4771/4776, 4720-4767 account/group changes, 4724 password reset, 4672 privileges) | user/target names, `MemberName` DN `CN=...,OU=...,DC=...`, `MemberSid`, workstation, IP | Key + DN rules (CN pseudonymized, OU kept, internal DC= components pseudonymized) |
| Entra ID sign-in / audit logs (JSON/CSV export) | `userPrincipalName`, `userDisplayName`, `ipAddress`, `deviceDetail.displayName`, `initiatedBy.user.userPrincipalName`, `targetResources[].userPrincipalName`, `location.city` | UPNs Det (e-mail), display names Key. `location` city/coordinates: Add or drop the column if not needed |
| MFA logs | phone numbers, authenticator device names | `+` numbers Det. Device names: Add |
| LDAP query logs (1644, OpenLDAP) | bind DNs, search filters `(sAMAccountName=jdoe)` | DN rule + free-text sweep. Filters with names only via sweep/KnownIdentifiers |

## 3. VPN and remote access

| Logs | Identifying fields | Handling |
|---|---|---|
| Cisco ASA/FTD, FortiGate SSL-VPN, Palo Alto GlobalProtect, OpenVPN, WireGuard, RADIUS/NPS | user, source IP, assigned/framed IP, device name, MFA result, `Calling-Station-Id` | `user =`, `User-Name =`, `user=` Key; IPs Det (assigned IPs = private -> 10/8); syslog host Det |
| Windows NPS (`IN*.log`) | `User-Name`, `Client-Friendly-Name`, `Calling-Station-Id` | Key/Det; check inventory "not covered" list |
| RDP gateway, Citrix, TeamViewer/AnyDesk | user, client name, client IP | Key (`ClientName`), Det |

## 4. Firewall, DNS, proxy, IDS/IPS/NDR

| Logs | Identifying fields | Handling |
|---|---|---|
| FortiGate key=value | `user`, `unauthuser`, `srcname`, `srcip`, `srcmac`, `devname` | Key + Det |
| Palo Alto (CSV export with header) | `Source User`, `Destination User`, `Source address` | header-aware CSV. **Syslog CSV without header is positional:** only Det (`domain\user`, IPs) |
| Check Point, Sophos, pfSense, Windows Firewall (`pfirewall.log`) | user fields vary, IPs | Det + Add vendor fields |
| Rule changes (admin audit) | admin user | Key |
| DNS (BIND query log, Windows DNS debug log, Infoblox, Pi-hole, Sysmon 22) | client IP, queried names (internal names = host names) | client IP Det; internal FQDNs pseudonymized when `InternalDomains` set; external domains kept (IOCs). Consider dropping non-suspicious queries (inference risk) |
| Proxy / SWG (Squid, Zscaler, Bluecoat, NGINX forward proxy, W3C) | `cs-username`, `user`, client IP, URLs with query strings (`?email=`, `?token=`) | Key + Det; secrets in query strings redacted; personal data in URL paths only via sweep. Drop URL query strings if not needed |
| IDS/IPS/NDR (Suricata EVE JSON, Zeek, Snort, Darktrace...) | src/dst IP, HTTP host, user agents, Kerberos client names (`client` in Zeek kerberos.log), SMB paths, NTLM user (`ntlm.log`) | IPs Det; add `client`, `username`, `domainname` (Zeek) via `AddUserKeys`/`AddDomainKeys` |

## 5. E-mail

| Logs | Identifying fields | Handling |
|---|---|---|
| Exchange message tracking (`MSGTRK*.log`) | sender/recipient addresses, `client-hostname`, `server-hostname`, `message-subject`, IPs | `#Fields` header-aware. Subjects -> `subj-` tokens |
| Exchange Online / M365 message trace, Defender for Office | `SenderAddress`, `RecipientAddress`, `Subject`, URLs, attachment names | e-mail Det, Subject Key. Attachment file names: sweep only |
| Postfix/Exim/Dovecot/sendmail | `from=<>`, `to=<>`, `sasl_username=`, `user=<>`, `client=host[ip]`, `helo=` | Key + Det |
| `.eml` samples (phishing) | headers (From/To/Cc display names), body, attachments | headers pseudonymized; body redacted by default (`EmlBody`) |
| Mailbox rules / admin changes (UAL `New-InboxRule`, `Set-Mailbox`) | `UserId`, rule parameters (forward addresses) | e-mail Det + Key |

## 6. Cloud and SaaS

| Logs | Identifying fields | Handling |
|---|---|---|
| AWS CloudTrail (JSON) | `userIdentity.userName`, `arn` (`...:user/<name>`, `assumed-role/<role>/<session>`), `principalId`, `sourceIPAddress`, access key ids | Key + ARN rule + Det. Access key ids (`AKIA...`) are redacted. Account ids kept (organisation, not person) |
| Azure Activity / Entra audit / Azure resource logs | `caller` (UPN or object id), `claims`, `callerIpAddress`, `identity` | UPN Det; add `caller` via `AddUserKeys` if it holds names |
| GCP Cloud Audit Logs | `protoPayload.authenticationInfo.principalEmail`, `requestMetadata.callerIp` | e-mail Det, IP Det |
| M365 Unified Audit Log, SharePoint/OneDrive | `UserId`, `ClientIP`, `ObjectId` URLs (`/personal/first_last_contoso_com/`), `SourceFileName` | Det + SharePoint personal-site rule; file names via sweep |
| Okta, Google Workspace, Salesforce, Slack, GitHub audit | `actor.alternateId`, `actor.displayName`, `actor_username`, `ip` | Det; add `alternateId`/`actor`/`login` fields with `AddUserKeys` if not e-mails |

Object ids (GUIDs) are kept: they are pseudonymous by nature but can be resolved by anyone with tenant access. Drop them if the recipient has such access.

## 7. Web server / WAF / load balancer, application servers

| Logs | Identifying fields | Handling |
|---|---|---|
| Apache/NGINX access (common/combined), IIS W3C, HAProxy, F5, AWS ALB, Azure Front Door, Cloudflare | client IP, `X-Forwarded-For`, authenticated user, URLs with query parameters, cookies, referer | IP Det, user Key/position (`cs-username`, combined-log user field via sweep), secrets in query strings and `Cookie:` redacted |
| WAF alarms (ModSecurity, AWS WAF, Azure WAF) | client IP, matched request data (may contain form fields with personal data) | Det + secrets; review `matchedData`-type fields. Drop if not needed |
| Application logs (Java/.NET/Node, JSON) | user ids, e-mails, session/request ids, tokens, stack traces with user data | Key/Det, secrets redacted. Request ids kept (not personal). Add custom user fields |

## 8. Databases, file servers / NAS / SharePoint, backup

| Logs | Identifying fields | Handling |
|---|---|---|
| SQL Server audit, Oracle unified audit, PostgreSQL (`log_connections`, pgaudit), MySQL audit | `server_principal_name`, `database_principal_name`, `os_user`, client host/IP, **statement text** (may contain customer data) | Key + Det; statement text only via sweep. Consider redacting statements (custom field -> `SecretColumnKeys`) |
| Windows file server (4663/5145), NetApp/Synology/QNAP audit, SharePoint | user, client IP, **file paths/names** (often personal: `CV_John_Smith.pdf`) | Key + Det + sweep; personal names in file names need KnownIdentifiers |
| Backup (Veeam, Commvault, Veritas, Acronis) | operator accounts, job names with host names, restore targets | Key + sweep; job/host names learned elsewhere are swept |

## 9. Containers / Kubernetes, SIEM, network devices

| Logs | Identifying fields | Handling |
|---|---|---|
| Kubernetes API audit (JSON), EKS/AKS/GKE control plane | `user.username` (e-mail/OIDC), `sourceIPs`, `impersonatedUser`, secret names | e-mail Det, `username` Key; `system:` accounts kept; secret *values* never appear in audit logs (metadata level) - verify policy level |
| Container runtime / image pulls | registry credentials in URLs | URL credential rule |
| SIEM exports (Splunk, Sentinel, QRadar, Elastic) | normalised fields (`user`, `src_user`, `src_ip`, `host`, `user.name`, `source.ip`) | most normalised names are Keys; ECS dotted names (`user.name`, `host.name`) appear in JSON as nested objects and are covered by `name`-less keys only if flattened: check the inventory "not covered" list and add e.g. `user.name` |
| SIEM own audit (searches, exports) | analyst accounts | Key |
| Switches/routers/Wi-Fi controllers (Cisco IOS, Aruba, Meraki, UniFi) | admin login user, client MAC, DHCP host names, SSID, 802.1X identity | `user:`/`User-Name` Key, MAC Det, DHCP host names Det if FQDN in internal domain; bare-hex MACs (`001a2b3c4d5e`) are **not** detected (add to KnownIdentifiers or convert) |
| DHCP (Windows `DhcpSrvLog-*.log`) | IP, host name, MAC (bare hex) | IP Det, host name FQDN Det, MAC: see above |

## 10. German-language content

The scripts handle German exports and messages:
- Rendered Windows messages: `Kontoname:`, `Kontodomäne:`, `Arbeitsstationsname:`, `Quellarbeitsstation:`, `Aufrufender Computername:`, `Anzeigename:` (and English `Account Name:`, `Account Domain:`, `Workstation Name:`...).
- CSV headers/labels: `Benutzer`, `Benutzername`, `Anmeldename`, `Kontoname`, `Computername`, `Gerätename`, `Arbeitsstation`, `Betreff`, `Anzeigename`, `Vorname`, `Nachname`.
- Phrases: `für Benutzer X`, `von Benutzer X`, `Benutzer: X`; secrets `Passwort=`, `Kennwort:`.
- Umlauts and ß in user names (`j.müller`, `Größe.Weiß`).
- German date formats (`30.11.2026 08:15:02`) are kept. `TimeShiftDays` only shifts ISO-8601 and syslog dates.

Excel CSV exports from German systems are often semicolon-separated and Windows-1252 encoded. Encoding is detected automatically; header-aware column handling expects commas. With `;` separators, value patterns and labels still work, but column-based user fields need the free-text sweep or KnownIdentifiers.

## 11. Conversions for unsupported formats

| Format | Convert with (locally) |
|---|---|
| `.zip` / `.7z` / `.tar.gz` | extract into the raw folder first (`Expand-Archive`, 7-Zip, `tar -xzf`) |
| systemd `.journal` | `journalctl --file X.journal -o json > X.jsonl` |
| macOS `.logarchive` / `.tracev3` | `log show --archive X.logarchive --style ndjson > X.ndjson` (on a Mac) |
| legacy `.evt` | `wevtutil epl X.evt X.evtx /lf:true` |
| `.etl` | `tracerpt X.etl -o X.xml -of XML` |
| `.msg` / `.pst` | export to `.eml` (Outlook, `readpst -e`) |
| SQLite / databases | export the audit tables to CSV |
| `.xlsx` | save as CSV (UTF-8) |
| pcaps | out of scope: extract logs (Zeek/Suricata) and anonymize those |
