# GDPR basis for anonymizing / pseudonymizing incident logs

Read this when the user asks *why* something is done, needs wording for a record of processing, or has to decide between anonymization and pseudonymization. This is guidance, not legal advice; the DPO decides.

## Contents
1. Are logs personal data?
2. Pseudonymization vs. anonymization
3. Legal basis for processing incident logs
4. Principles and obligations that drive the technical design
5. Sharing logs with third parties
6. National add-ons (Germany, Turkey)
7. Guidance documents

## 1. Are logs personal data?

Yes, almost always. Art. 4(1) GDPR covers any information relating to an identified or identifiable natural person, including "online identifiers". Recital 30 names IP addresses and cookie identifiers. The CJEU (C-582/14 *Breyer*, 2016) held that a dynamic IP address is personal data for a party that has legal means to identify the subscriber. Usernames, mailbox addresses, device names such as `LAPTOP-JSMITH`, SIDs, MAC addresses, VPN session data, timestamps combined with locations and free-text messages all relate to employees, customers or attackers.

Special categories (Art. 9) can appear by accident: health portal URLs, union mail subjects, religious holiday leave in HR systems. Treat free text as potentially sensitive.

## 2. Pseudonymization vs. anonymization

| | Pseudonymization (Art. 4(5)) | Anonymization (Recital 26) |
|---|---|---|
| Definition | Data can no longer be attributed to a person **without additional information**, which is kept separately under technical and organisational measures | Person is not or no longer identifiable, taking into account **all means reasonably likely to be used** (cost, time, technology) by the controller or anyone else |
| Still personal data? | **Yes**, for the controller. The GDPR applies fully | No. The GDPR no longer applies |
| Re-identification | Intended to be possible for authorised persons (mapping/key) | Must not be reasonably possible |
| Typical incident use | Sharing with DFIR provider, insurer, CERT; internal analysis with need-to-know | Training data, publications, statistics, long-term retention |

Important consequences:
- A pseudonymized dataset stays personal data even if the recipient has no key. The CJEU (C-413/23 P *EDPS v SRB*, 2025) accepted that, *from the recipient's perspective*, pseudonymized data may fall outside the definition when the recipient cannot reasonably re-identify. The disclosing controller's obligations still apply, so plan with the GDPR applying.
- "Anonymous" requires testing against singling out, linkability and inference (WP29 Opinion 05/2014). Consistent tokens keep records **linkable**, so a token dataset is rarely anonymous in the strict sense. Without key and mapping and with low residual risk it can come close. Document the assessment.
- Hashing an identifier without a secret key is not enough. Usernames and IPv4 addresses come from small spaces and can be brute-forced. Hence keyed HMAC-SHA256 with a secret key held separately, as recommended for pseudonymisation by ENISA and the EDPB.

## 3. Legal basis for processing incident logs

- **Art. 6(1)(f) legitimate interest**: Recital 49 states explicitly that processing for network and information security, including preventing unauthorised access and stopping attacks, is a legitimate interest. This covers collecting and analysing incident logs and sharing them with specialised providers, subject to the balancing test. Pseudonymization is a key factor tilting that test in favour of the controller.
- **Art. 6(1)(c) legal obligation**: breach notification (Art. 33/34 GDPR), NIS2 incident reporting (Directive (EU) 2022/2555 and its national implementations), sector rules (DORA for financial entities).
- **Art. 6(1)(c)/(e)** for disclosures to authorities on request.
- Keeping attacker IPs/IOCs in clear also rests on Art. 6(1)(f): the purpose (detection, blocking, threat intel) outweighs the attacker's interest. Record this in the processing record.

## 4. Principles and obligations that drive the technical design

| Provision | What it means for this workflow |
|---|---|
| Art. 5(1)(b) purpose limitation | Logs collected for incident response are used for that purpose. Re-identification only for it |
| Art. 5(1)(c) data minimisation | Share only what the recipient needs: drop irrelevant sources/time ranges, redact secrets and content |
| Art. 5(1)(e) storage limitation | Retention period for raw logs, mapping and key; delete at case closure |
| Art. 5(1)(f), Art. 32 security | Art. 32(1)(a) names pseudonymisation and encryption. Vault ACL, encrypted mapping, no cloud sync, local processing |
| Art. 5(2) accountability | Run manifests, reports and the processing record show what was done and why |
| Art. 25 data protection by design/default | Default policy pseudonymizes all identifiers; keeping something in clear is an explicit, documented choice |
| Art. 11 | If the recipient does not need to identify people, the controller need not keep extra data just to enable that |
| Art. 28 | DFIR providers, MSSPs and cloud tools processing the logs on your behalf need a data processing agreement |
| Art. 30 | Record of processing (see `assets/processing-record-template.md`) |
| Art. 33/34 | The logs often *document* a breach. The 72-hour notification clock does not wait for the anonymization |
| Art. 35 | Large-scale employee monitoring logs may need a DPIA; check with the DPO |
| Art. 44 ff. | Sending logs outside the EU/EEA (including to cloud AI services or non-EU DFIR firms) is a transfer. That is one reason this skill keeps processing local |

## 5. Sharing logs with third parties

Checklist before sending the pseudonymized set:
1. Validation PASS (or REVIEW items checked and accepted).
2. Recipient and purpose recorded; DPA in place if the recipient is a processor; NDA/TLP marking for threat data.
3. Encrypted transfer (e.g. AES-256 encrypted archive with the password sent out-of-band, or SFTP).
4. Mapping and key **not** sent. Re-identification requests go back to the controller and are logged (who, when, which token, why).
5. Retention and deletion obligations agreed with the recipient.

## 6. National add-ons

- **Germany**: § 26 BDSG (employee data) is of limited applicability since CJEU C-34/21 (2023), so employee logs generally rely on Art. 6(1)(f)/(c) GDPR. Technical monitoring of employees needs **works council co-determination** (§ 87(1) No. 6 BetrVG). Check the existing works agreement (Betriebsvereinbarung) for IT security logging before sharing employee logs. Telecommunications/telemedia rules (TDDDG) may apply to traffic data.
- **Turkey (KVKK, Law No. 6698)**: defines anonymization (Art. 3) and requires deletion, destruction or anonymization when processing purposes end (Art. 7 and the regulation on deletion, destruction or anonymization of personal data). Cross-border transfer rules (Art. 9) apply to sending logs abroad.

## 7. Guidance documents

- EDPB Guidelines 01/2025 on Pseudonymisation (adopted January 2025).
- Article 29 Working Party, Opinion 05/2014 on Anonymisation Techniques (WP216): singling out, linkability, inference.
- ENISA: *Pseudonymisation techniques and best practices* (2019); *Data Pseudonymisation: Advanced Techniques and Use Cases* (2021).
- ICO (UK) anonymisation guidance (motivated intruder test).
- NIST SP 800-188 (de-identifying government data sets) and NIST SP 800-92 (log management).
