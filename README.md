<img width="1024" height="1536" alt="image" src="https://github.com/user-attachments/assets/12061d5d-6b79-4448-ad66-590c32acc614" /># ARTEX vs Mizan Chain: An Independent DFIR Investigation

**Evidence-driven intrusion reconstruction | KQL | Microsoft Sentinel and Defender XDR | Azure | Entra ID | Active Directory | Kubernetes**

> This repository documents an independent analysis of a simulated intrusion. Conclusions are separated into confirmed observations, supported assessments, and unresolved questions. All timestamps below are UTC unless otherwise stated; UAE Gulf Standard Time (GST) is UTC+4.

## Overview

This case study reconstructs the ARTEX activity against the fictional Mizan Chain environment using defender-side security telemetry. The focus is on validating the attack chain through repeatable queries and correlating web, endpoint, identity, cloud, Kubernetes, and network evidence rather than accepting an attack narrative without verification.

**Investigation goals**
- Trace initial web activity through execution and credential access.
- Correlate on-premises Active Directory and Azure/Entra activity.
- Distinguish successful actions from attempts and telemetry gaps.
- Quantify observed web-based data transfers.
- Publish sanitized, reusable hunting queries and evidence references.

## Repository navigation

The files are currently stored **at the repository root**, rather than in subfolders. Use the links below to read the investigation in order.

### Investigation chapters

| Order | Chapter | Focus |
|---|---|---|
| 01 | [Web reconnaissance and SQL injection](01-web-and-sql-injection.md) | HTTP activity and injection indicators |
| 02 | [PostgreSQL RCE](02-postgresql-rce.md) | Database-to-shell execution |
| 03 | [Kubernetes secrets](03-kubernetes-secrets.md) | Service account and secret access |
| 04 | [Active Directory credentials](04-active-directory-credentials.md) | Authentication and directory enumeration |
| 05 | [Web shells and IMDS](05-webshells-and-imds.md) | IIS execution and managed identity access |
| 06 | [Key Vault and Run Command](06-key-vault-and-run-command.md) | Azure secrets and VM control-plane activity |
| 07 | [AD CS, Kerberos, and DCSync](07-adcs-kerberos-dcsync.md) | Certificate abuse and credential extraction |
| 08 | [Entra ID and persistence](08-entra-and-persistence.md) | Privileged identity changes and application credentials |
| 09 | [Collection and exfiltration](09-collection-and-exfiltration.md) | Staging and HTTP retrieval |
| 10 | [Impact and limitations](10-impact-and-limitations.md) | Validated outcomes and remaining gaps |

### Evidence and timeline

- [Evidence register](01-evidence-register.md)
- [Attack timeline (CSV)](attack-timeline.csv)

### KQL investigation queries

| Query | Investigation purpose |
|---|---|
| [01](01-web-reconnaissance.kql) | Web reconnaissance |
| [02](02-track-sqli.kql) | Tracking-page SQL injection |
| [03](03-postgres-shell.kql) | PostgreSQL child processes |
| [04](04-kubernetes-secret-gets.kql) | Kubernetes secret retrieval |
| [05](05-domain-logons.kql) | Domain logons |
| [06](06-ldap-enumeration.kql) | LDAP enumeration |
| [07](07-webshell-files.kql) | Web-shell file activity |
| [08](08-iis-child-processes.kql) | IIS child processes |
| [09](09-imds-webshell-requests.kql) | IMDS-related requests |
| [10](10-keyvault-access.kql) | Key Vault access |
| [11](11-azure-run-command.kql) | Azure Run Command |
| [12](12-adcs-certificates.kql) | AD CS certificate activity |
| [13](13-kerberos-tickets.kql) | Kerberos ticket activity |
| [14](14-dcsync-process.kql) | DCSync-related processes |
| [15](15-entra-application-audit.kql) | Entra application changes |
| [16](16-kubernetes-pod-creation.kql) | Kubernetes pod creation |
| [17](17-exfiltration-volume.kql) | HTTP response volume |
| [18](18-largest-transfers.kql) | Largest HTTP responses |

Queries reflect the simulated dataset's available tables and fields. Validate schemas, time filters, and environmental baselines before adapting them to production.

## Key evidence-backed findings

- **Database execution:** PostgreSQL spawned shell processes during the investigated attack window, supporting successful operating-system command execution.
- **Kubernetes:** Audit events recorded secret access by `system:serviceaccount:payments:deployer`. Later pod-creation requests were accepted, but malicious image execution or production image poisoning was **not independently established**.
- **Windows and identity:** The investigation correlated domain activity, Azure Run Command, AD CS certificate issuance, Kerberos authentication, and Mimikatz DCSync output. DCSync telemetry recorded credential material for `krbtgt` and `adm.r.cruz`; secret values are excluded here.
- **Cloud persistence:** Entra audit events showed two password credentials added to an existing application. Their subsequent use was **not confirmed**.
- **Web-based exfiltration:** Application Gateway records associated with `f.ASHX` and attacker-associated IP `37.27.52.19` showed **504 requests**, **502 successful responses**, **483 distinct requested URLs**, and **151,056,727 response bytes (144.06 MiB)** between **2026-12-06 20:16:24 UTC** and **23:56:07 UTC**. The largest individual response was associated with an `ntds.dit` request (**100,663,547 bytes**, approximately **96 MiB**).

**Measurement caution:** Application Gateway `SentBytes` is response traffic, not an exact measure of unique file content. HTTP 200 alone does not prove every requested file was intact or subsequently used. The overall transfer pattern and corroborating artifacts support a high-confidence exfiltration assessment.

## Investigation method

1. Identify telemetry and verify table/field coverage.
2. Establish a UTC event timeline; convert to GST (UTC+4) when presenting UAE local time.
3. Correlate request, process, identity, cloud audit, and network records.
4. Preserve transaction IDs and other event identifiers in sanitized evidence notes.
5. Classify each outcome as **confirmed**, **strongly supported**, **attempted**, or **unresolved**.
6. Document gaps rather than interpreting absent search results as proof that an event did not occur.

## Limitations

- Kubernetes audit logging at the Metadata level may omit pod specifications and image references.
- Successful control-plane operations do not necessarily establish guest-level execution on every targeted VM.
- Credential creation does not prove later authentication with that credential.
- Aggregated HTTP response bytes can include repeated downloads and protocol overhead.
- This repository is a reconstruction from the available simulation telemetry, not a claim of complete visibility into every action.

## Responsible publication

This public repository should contain **sanitized** logs and analysis only. Do not commit passwords, NTLM hashes, Kerberos keys, tokens, private keys, certificate material, sensitive customer/financial content, or working offensive payloads. Review the evidence register and queries before each public commit.

## Source and attribution

- **Dataset:** *AIR-DS-2026-001: ARTEX vs Mizan Chain*, Renzon Cruz (`r3nzsec`), simulation dataset. [Dataset page](https://huggingface.co/datasets/r3nzsec/air-ds-2026-001-artex-mizan-chain)
- [MITRE ATT&CK Enterprise](https://attack.mitre.org/matrices/enterprise/)

This repository is an independent investigation and does not claim authorship of the source simulation or original telemetry. Check the source dataset's applicable license before redistributing its artifacts. The repository's own [LICENSE](LICENSE) governs material to which it applies; it does not override third-party dataset terms.

## Investigator

**Harsh Jeetendra Waghela**  
Digital Forensics & Incident Response | Threat Hunting | Detection Engineering  
GitHub: [legionultramax](https://github.com/legionultramax)

---

**Principle:** Evidence first. Distinguish what happened, what was attempted, and what remains unknown.
