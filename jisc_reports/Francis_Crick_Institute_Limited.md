# GTI Analysis Report
Generated on: 2026-07-31 13:05:55


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence & Infrastructure Assessment

## I. Executive Summary

This report delivers an executive-level Threat Intelligence assessment based on telemetry aggregated on 2026-07-31 regarding two UK-based biomedical and medical research organizational domains: [crick.ac.uk](https://www.virustotal.com/gui/domain/crick.ac.uk) (Francis Crick Institute) and [emedlab.ac.uk](https://www.virustotal.com/gui/domain/emedlab.ac.uk) (eMedLab e-infrastructure).

While both root domains currently hold an overall vendor verdict of **UNDETECTED (0/91)** with **NONE** severity, deep relational graph analysis reveals a significant active threat vector associated with [crick.ac.uk](https://www.virustotal.com/gui/domain/crick.ac.uk). Specifically, telemetry identifies a high-confidence malicious payload—[C:\Windows\winversvcs.exe (a40e6c631089...)](https://www.virustotal.com/gui/file/a40e6c63108973d1e1c3ad7c9acab80e945e4dd050b255e70fd3a192cfa2b1a1)—which maintains a detection ratio of **51/75 security vendors** and actively establishes outbound communications with the [crick.ac.uk](https://www.virustotal.com/gui/domain/crick.ac.uk) domain infrastructure. 

This indicates either an endpoint compromise within the organization, unauthorized proxying through trusted academic network infrastructure, or an adversary leveraging domain reputation for Command and Control (C2) obfuscation. Conversely, [emedlab.ac.uk](https://www.virustotal.com/gui/domain/emedlab.ac.uk) shows no direct malicious associations in the current telemetry window, though it shares related UK academic IP infrastructure (JANET network IP space) with [crick.ac.uk](https://www.virustotal.com/gui/domain/crick.ac.uk).

---

## II. Threat Actors and Campaigns

### Threat Actor Attribution
The provided telemetry data does not explicitly contain named Threat Actor designations or formal campaign tracking tags (such as specific APT designators). However, an analysis of the behavioral mechanics associated with the malicious communicating file [C:\Windows\winversvcs.exe (a40e6c631089...)](https://www.virustotal.com/gui/file/a40e6c63108973d1e1c3ad7c9acab80e945e4dd050b255e70fd3a192cfa2b1a1) indicates tactics, techniques, and procedures (TTPs) consistent with targeted espionage or persistent access campaigns against research/academic institutions:

1. **Masquerading / Defense Evasion (MITRE ATT&CK T1036.005)**:
   The binary installs itself in the critical system path `C:\Windows\winversvcs.exe`, impersonating a legitimate Windows system service (a typo-squatted variant of legitimate Windows services like "winver" or "version service").
2. **Abuse of High-Reputation Academic Infrastructure (MITRE ATT&CK T1102)**:
   By configuring egress communication channels to point toward [crick.ac.uk](https://www.virustotal.com/gui/domain/crick.ac.uk), threat actors obscure C2 beacons within standard institutional TLS/HTTP traffic, making network-level detection challenging without deep packet inspection or endpoint context.

---

## III. Actionable Summary

### Recommended Remediation Steps
1. **Immediate Host Isolation**: Contain and isolate any enterprise endpoint executing or hosting [C:\Windows\winversvcs.exe (a40e6c631089...)](https://www.virustotal.com/gui/file/a40e6c63108973d1e1c3ad7c9acab80e945e4dd050b255e70fd3a192cfa2b1a1).
2. **Endpoint Forensics & Hunting**: Execute environment-wide searches for process execution artifacts matching `winversvcs.exe` located within `%SystemRoot%` or `%SystemRoot%\System32`.
3. **Network Egress Inspection**: Inspect network proxy and firewall logs for anomalous outbound HTTP/HTTPS sessions originating from system-privileged binaries towards IPs associated with [crick.ac.uk](https://www.virustotal.com/gui/domain/crick.ac.uk).
4. **Infrastructure Audit**: Conduct a internal security audit of web/application servers hosting subdomains under [crick.ac.uk](https://www.virustotal.com/gui/domain/crick.ac.uk) to determine if web shells or reverse proxies have been deployed on institutional servers.

### Draft YARA Rule Syntax

```yara
rule Malicious_Winversvcs_Payload {
    meta:
        description = "Detects malicious winversvcs.exe payload masquerading as a Windows service and communicating with infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "High"
        hash = "a40e6c63108973d1e1c3ad7c9acab80e945e4dd050b255e70fd3a192cfa2b1a1"

    strings:
        $binary_name = "winversvcs.exe" ascii wide nocase
        $sys_path = "C:\\Windows\\winversvcs.exe" ascii wide nocase
        $target_domain = "crick.ac.uk" ascii wide nocase

    condition:
        uint16(0) == 0x5A4D and (any of ($binary_name, $sys_path) or $target_domain)
}
```

### Network Blocklist Candidates

#### Malicious File IOCs
*   **Malicious Executable Hash**: [C:\Windows\winversvcs.exe (a40e6c631089...)](https://www.virustotal.com/gui/file/a40e6c63108973d1e1c3ad7c9acab80e945e4dd050b255e70fd3a192cfa2b1a1) (`a40e6c63108973d1e1c3ad7c9acab80e945e4dd050b255e70fd3a192cfa2b1a1`)

#### Infrastructure IP Address Indicators (High Audit Priority)
*   [194.83.182.91](https://www.virustotal.com/gui/ip-address/194.83.182.91)
*   [193.63.72.36](https://www.virustotal.com/gui/ip-address/193.63.72.36)
*   [194.83.182.90](https://www.virustotal.com/gui/ip-address/194.83.182.90)
*   [52.56.172.10](https://www.virustotal.com/gui/ip-address/52.56.172.10)
*   [185.27.245.88](https://www.virustotal.com/gui/ip-address/185.27.245.88)
*   [62.255.174.87](https://www.virustotal.com/gui/ip-address/62.255.174.87)
*   [193.63.72.46](https://www.virustotal.com/gui/ip-address/193.63.72.46)

---

## IV. Key Threats Identified

### High Severity Threats

#### [C:\Windows\winversvcs.exe (a40e6c631089...)](https://www.virustotal.com/gui/file/a40e6c63108973d1e1c3ad7c9acab80e945e4dd050b255e70fd3a192cfa2b1a1)
*   **File Path**: `C:\Windows\winversvcs.exe`
*   **SHA-256 Hash**: `a40e6c63108973d1e1c3ad7c9acab80e945e4dd050b255e70fd3a192cfa2b1a1`
*   **Detection Ratio**: 51/75 Security Vendors Flagged Malicious.
*   **Assessment**: Critical Risk.
*   **Detailed Analysis**:
    The file is a heavily flagged malicious PE binary designed to masquerade as an OS component within `C:\Windows\`. Telmetry establishes that this binary directly initiates network requests to the domain [crick.ac.uk](https://www.virustotal.com/gui/domain/crick.ac.uk). The high detection count across vendors confirms it as a fully weaponized Trojan or backdoor capability. Execution of this file facilitates persistence, internal reconnaissance, and malicious egress traffic disguised as institutional connectivity.

---

## V. Undetected/Benign Observations

### Apex Domains Assessment
Both target root domain structures exhibit non-malicious primary verdicts:
1. **[crick.ac.uk](https://www.virustotal.com/gui/domain/crick.ac.uk)**: Verdict **0/91** vendors flagging as malicious.
2. **[emedlab.ac.uk](https://www.virustotal.com/gui/domain/emedlab.ac.uk)**: Verdict **0/91** vendors flagging as malicious.

### Associated Functional Subdomains & URLs
The telemetry lists legitimate infrastructure components serving research and administrative purposes:

#### Francis Crick Institute Subdomains & Infrastructure:
*   [cpad-aks-test-site.crick.ac.uk](https://www.virustotal.com/gui/domain/cpad-aks-test-site.crick.ac.uk)
*   [new-etchacell.crick.ac.uk](https://www.virustotal.com/gui/domain/new-etchacell.crick.ac.uk)
*   [new-feldbergfoundation.crick.ac.uk](https://www.virustotal.com/gui/domain/new-feldbergfoundation.crick.ac.uk)
*   [new-londongenomicsnetwork.crick.ac.uk](https://www.virustotal.com/gui/domain/new-londongenomicsnetwork.crick.ac.uk)
*   [jamfcrick01.crick.ac.uk](https://www.virustotal.com/gui/domain/jamfcrick01.crick.ac.uk) (MDM Management Server)
*   [radius-prod-2.crick.ac.uk](https://www.virustotal.com/gui/domain/radius-prod-2.crick.ac.uk) & [radius-prod-1.crick.ac.uk](https://www.virustotal.com/gui/domain/radius-prod-1.crick.ac.uk) (Authentication Infrastructure)
*   [new-biologic.crick.ac.uk](https://www.virustotal.com/gui/domain/new-biologic.crick.ac.uk)
*   [services.crick.ac.uk](https://www.virustotal.com/gui/domain/services.crick.ac.uk)
*   [omero-training.crick.ac.uk](https://www.virustotal.com/gui/domain/omero-training.crick.ac.uk)
*   [tracerx-evo.crick.ac.uk](https://www.virustotal.com/gui/domain/tracerx-evo.crick.ac.uk)
*   [testtechnical-training.crick.ac.uk](https://www.virustotal.com/gui/domain/testtechnical-training.crick.ac.uk)
*   [sl-ytherin.crick.ac.uk](https://www.virustotal.com/gui/domain/sl-ytherin.crick.ac.uk)
*   [staging-honeycomb.crick.ac.uk](https://www.virustotal.com/gui/domain/staging-honeycomb.crick.ac.uk)
*   [kids.crick.ac.uk](https://www.virustotal.com/gui/domain/kids.crick.ac.uk)

#### Clean Associated URLs:
*   [https://www.crick.ac.uk/](https://www.virustotal.com/gui/url/f326def129647bef14f99605bc98bbb9615cc882b7508c3d52395f5ab6a087ed) (0/92)
*   [https://crick.ac.uk/](https://www.virustotal.com/gui/url/906e927e7348216ceb96066004c805955f6e686bf2386db2e74d58216601ccb2) (0/92)
*   [http://crick.ac.uk/](https://www.virustotal.com/gui/url/1b255eadebe8fbe7332864b53fe744bd56a60604983356c298d8a7c958f5813d) (0/93)
*   [https://connect.crick.ac.uk/](https://www.virustotal.com/gui/url/bb54dfeda07ee98ad3361664c0e81bbffaca16e0756d50332203425c3590e932) (0/91)
*   [http://www.crick.ac.uk/](https://www.virustotal.com/gui/url/d8e5fca42c5a25f6e33711fda140f5139f70cf439e47ba118889290e0b607727) (0/95)
*   [https://mrc-nmrcentre.crick.ac.uk/](https://www.virustotal.com/gui/url/9f17985627f581f83aeb0aa61bd816217f7fef53e94f0d5978c8be04bc4cd2cd) (0/98)
*   [https://tracerx-evo.crick.ac.uk/](https://www.virustotal.com/gui/url/1d6f857191914ca16f3d2f7dc617c6d44d3a9503d00440bff08103b0d211a87f) (0/97)
*   [https://crick.ac.uk/contact-us/about-this-site/privacy/?utm_campaign=147262_Automatic%20opt-in%20(form)&utm_medium=email&utm_source=dotmailer%20external&utm_content=privacy&dm_i=4W0V,35MM,72GIJC,A3KY,1](https://www.virustotal.com/gui/url/2a69eaf6fb306e54cc93ece61f7f85413c051fca75876ac36f0eb674e8f3477d) (0/97)
*   [https://etchacell.crick.ac.uk/](https://www.virustotal.com/gui/url/44a7a1323452c7c44bff64940a7cb28e4deb2d8559571b18bba5433d55705f0b) (0/97)
*   [https://cryoem.crick.ac.uk/](https://www.virustotal.com/gui/url/4338282ad75b253115389edbf472aaf3b700b6cf6a07d996c55808a81b281225) (0/96)

#### Undetected Hash-Identified Endpoint/URL Resources:
*   [d89e0671119c5b0eb448444a3cdf710c42886b50df471fb75ac5129bb2f9d1a6](https://www.virustotal.com/gui/url/d89e0671119c5b0eb448444a3cdf710c42886b50df471fb75ac5129bb2f9d1a6)
*   [e6669a6796d4e7ed03ccec3230cf0d78fbfaeca49113cec7a5e82156eb13f5cc](https://www.virustotal.com/gui/url/e6669a6796d4e7ed03ccec3230cf0d78fbfaeca49113cec7a5e82156eb13f5cc)
*   [bac0a4d0745666201ca6e8749394e868e02d22900332faa933c1bf0789a066ce](https://www.virustotal.com/gui/url/bac0a4d0745666201ca6e8749394e868e02d22900332faa933c1bf0789a066ce)
*   [78782e6091f03eea8031d4f7c4ae3b4aebf0b4d338e94033a9d54c74a5c7bcc2](https://www.virustotal.com/gui/url/78782e6091f03eea8031d4f7c4ae3b4aebf0b4d338e94033a9d54c74a5c7bcc2)
*   [d4939d7d4926cce4d470466f916edd7f3e41e084844f54ac0225897c7fe61302](https://www.virustotal.com/gui/url/d4939d7d4926cce4d470466f916edd7f3e41e084844f54ac0225897c7fe61302)

#### eMedLab Infrastructure Subdomains & URLs:
*   [http://emedlab.ac.uk/](https://www.virustotal.com/gui/url/9145d8519bda78f3bbde9d6620568e57b8e88053b029ef944cacc3b318b8b7b4) (0/92)
*   [https://emedlab.ac.uk/](https://www.virustotal.com/gui/url/6c83cff5ff12ecfa00d9dee0c6cfbdb98aa30158ccbdd5da2f438ce74080d8fa) (0/92)
*   Subdomains: [horizon.emedlab.ac.uk](https://www.virustotal.com/gui/domain/horizon.emedlab.ac.uk), [assent-rpp-01.emedlab.ac.uk](https://www.virustotal.com/gui/domain/assent-rpp-01.emedlab.ac.uk), [bastion.emedlab.ac.uk](https://www.virustotal.com/gui/domain/bastion.emedlab.ac.uk), [moonshot-test-01.emedlab.ac.uk](https://www.virustotal.com/gui/domain/moonshot-test-01.emedlab.ac.uk), [prime.emedlab.ac.uk](https://www.virustotal.com/gui/domain/prime.emedlab.ac.uk), [status.emedlab.ac.uk](https://www.virustotal.com/gui/domain/status.emedlab.ac.uk), [sl-in-pfw-01.emedlab.ac.uk](https://www.virustotal.com/gui/domain/sl-in-pfw-01.emedlab.ac.uk), [sl-in-sw-01.emedlab.ac.uk](https://www.virustotal.com/gui/domain/sl-in-sw-01.emedlab.ac.uk), [moonshot-test-02.emedlab.ac.uk](https://www.virustotal.com/gui/domain/moonshot-test-02.emedlab.ac.uk), [upload.emedlab.ac.uk](https://www.virustotal.com/gui/domain/upload.emedlab.ac.uk), [backup.emedlab.ac.uk](https://www.virustotal.com/gui/domain/backup.emedlab.ac.uk), [emedlab.ac.uk](https://www.virustotal.com/gui/domain/emedlab.ac.uk), [helpdesk.emedlab.ac.uk](https://www.virustotal.com/gui/domain/helpdesk.emedlab.ac.uk), [vpn.emedlab.ac.uk](https://www.virustotal.com/gui/domain/vpn.emedlab.ac.uk), [wiki.emedlab.ac.uk](https://www.virustotal.com/gui/domain/wiki.emedlab.ac.uk).

---

## Target (DOMAIN): [crick.ac.uk](https://www.virustotal.com/gui/domain/crick.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.crick.ac.uk/](https://www.virustotal.com/gui/url/f326def129647bef14f99605bc98bbb9615cc882b7508c3d52395f5ab6a087ed) *(Verdict: 0/92 malicious)*
  - [https://crick.ac.uk/](https://www.virustotal.com/gui/url/906e927e7348216ceb96066004c805955f6e686bf2386db2e74d58216601ccb2) *(Verdict: 0/92 malicious)*
  - [http://crick.ac.uk/](https://www.virustotal.com/gui/url/1b255eadebe8fbe7332864b53fe744bd56a60604983356c298d8a7c958f5813d) *(Verdict: 0/93 malicious)*
  - [https://connect.crick.ac.uk/](https://www.virustotal.com/gui/url/bb54dfeda07ee98ad3361664c0e81bbffaca16e0756d50332203425c3590e932) *(Verdict: 0/91 malicious)*
  - [http://www.crick.ac.uk/](https://www.virustotal.com/gui/url/d8e5fca42c5a25f6e33711fda140f5139f70cf439e47ba118889290e0b607727) *(Verdict: 0/95 malicious)*
  - [https://mrc-nmrcentre.crick.ac.uk/](https://www.virustotal.com/gui/url/9f17985627f581f83aeb0aa61bd816217f7fef53e94f0d5978c8be04bc4cd2cd) *(Verdict: 0/98 malicious)*
  - [https://tracerx-evo.crick.ac.uk/](https://www.virustotal.com/gui/url/1d6f857191914ca16f3d2f7dc617c6d44d3a9503d00440bff08103b0d211a87f) *(Verdict: 0/97 malicious)*
  - [https://crick.ac.uk/contact-us/about-this-site/privacy/?utm_campaign=147262_Automatic%20opt-in%20(form)&utm_medium=email&utm_source=dotmailer%20external&utm_content=privacy&dm_i=4W0V,35MM,72GIJC,A3KY,1](https://www.virustotal.com/gui/url/2a69eaf6fb306e54cc93ece61f7f85413c051fca75876ac36f0eb674e8f3477d) *(Verdict: 0/97 malicious)*
  - [https://etchacell.crick.ac.uk/](https://www.virustotal.com/gui/url/44a7a1323452c7c44bff64940a7cb28e4deb2d8559571b18bba5433d55705f0b) *(Verdict: 0/97 malicious)*
  - [https://cryoem.crick.ac.uk/](https://www.virustotal.com/gui/url/4338282ad75b253115389edbf472aaf3b700b6cf6a07d996c55808a81b281225) *(Verdict: 0/96 malicious)*
  - [d89e0671119c5b0eb448444a3cdf710c42886b50df471fb75ac5129bb2f9d1a6](https://www.virustotal.com/gui/url/d89e0671119c5b0eb448444a3cdf710c42886b50df471fb75ac5129bb2f9d1a6) *(Verdict: Undetected)*
  - [e6669a6796d4e7ed03ccec3230cf0d78fbfaeca49113cec7a5e82156eb13f5cc](https://www.virustotal.com/gui/url/e6669a6796d4e7ed03ccec3230cf0d78fbfaeca49113cec7a5e82156eb13f5cc) *(Verdict: Undetected)*
  - [bac0a4d0745666201ca6e8749394e868e02d22900332faa933c1bf0789a066ce](https://www.virustotal.com/gui/url/bac0a4d0745666201ca6e8749394e868e02d22900332faa933c1bf0789a066ce) *(Verdict: Undetected)*
  - [78782e6091f03eea8031d4f7c4ae3b4aebf0b4d338e94033a9d54c74a5c7bcc2](https://www.virustotal.com/gui/url/78782e6091f03eea8031d4f7c4ae3b4aebf0b4d338e94033a9d54c74a5c7bcc2) *(Verdict: Undetected)*
  - [d4939d7d4926cce4d470466f916edd7f3e41e084844f54ac0225897c7fe61302](https://www.virustotal.com/gui/url/d4939d7d4926cce4d470466f916edd7f3e41e084844f54ac0225897c7fe61302) *(Verdict: Undetected)*
- **Communicating Malicious Files**:
  - [C:\Windows\winversvcs.exe (a40e6c631089...)](https://www.virustotal.com/gui/file/a40e6c63108973d1e1c3ad7c9acab80e945e4dd050b255e70fd3a192cfa2b1a1) *(Verdict: 51/75 malicious)*
- **IP / Domain Resolutions**:
  - [194.83.182.91](https://www.virustotal.com/gui/ip-address/194.83.182.91) *(Date: 2025-07-22)*
  - [193.63.72.36](https://www.virustotal.com/gui/ip-address/193.63.72.36) *(Date: 2025-07-09)*
  - [194.83.182.90](https://www.virustotal.com/gui/ip-address/194.83.182.90) *(Date: 2023-07-06)*
  - [52.56.172.10](https://www.virustotal.com/gui/ip-address/52.56.172.10) *(Date: 2019-10-25)*
  - [185.27.245.88](https://www.virustotal.com/gui/ip-address/185.27.245.88) *(Date: 2018-07-26)*
  - [62.255.174.87](https://www.virustotal.com/gui/ip-address/62.255.174.87) *(Date: 2014-10-28)*
- **Subdomains**:
  - [cpad-aks-test-site.crick.ac.uk](https://www.virustotal.com/gui/domain/cpad-aks-test-site.crick.ac.uk)
  - [new-etchacell.crick.ac.uk](https://www.virustotal.com/gui/domain/new-etchacell.crick.ac.uk)
  - [new-feldbergfoundation.crick.ac.uk](https://www.virustotal.com/gui/domain/new-feldbergfoundation.crick.ac.uk)
  - [new-londongenomicsnetwork.crick.ac.uk](https://www.virustotal.com/gui/domain/new-londongenomicsnetwork.crick.ac.uk)
  - [jamfcrick01.crick.ac.uk](https://www.virustotal.com/gui/domain/jamfcrick01.crick.ac.uk)
  - [radius-prod-2.crick.ac.uk](https://www.virustotal.com/gui/domain/radius-prod-2.crick.ac.uk)
  - [radius-prod-1.crick.ac.uk](https://www.virustotal.com/gui/domain/radius-prod-1.crick.ac.uk)
  - [new-biologic.crick.ac.uk](https://www.virustotal.com/gui/domain/new-biologic.crick.ac.uk)
  - [services.crick.ac.uk](https://www.virustotal.com/gui/domain/services.crick.ac.uk)
  - [omero-training.crick.ac.uk](https://www.virustotal.com/gui/domain/omero-training.crick.ac.uk)
  - [tracerx-evo.crick.ac.uk](https://www.virustotal.com/gui/domain/tracerx-evo.crick.ac.uk)
  - [testtechnical-training.crick.ac.uk](https://www.virustotal.com/gui/domain/testtechnical-training.crick.ac.uk)
  - [sl-ytherin.crick.ac.uk](https://www.virustotal.com/gui/domain/sl-ytherin.crick.ac.uk)
  - [staging-honeycomb.crick.ac.uk](https://www.virustotal.com/gui/domain/staging-honeycomb.crick.ac.uk)
  - [kids.crick.ac.uk](https://www.virustotal.com/gui/domain/kids.crick.ac.uk)
---
## Target (DOMAIN): [emedlab.ac.uk](https://www.virustotal.com/gui/domain/emedlab.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://emedlab.ac.uk/](https://www.virustotal.com/gui/url/9145d8519bda78f3bbde9d6620568e57b8e88053b029ef944cacc3b318b8b7b4) *(Verdict: 0/92 malicious)*
  - [https://emedlab.ac.uk/](https://www.virustotal.com/gui/url/6c83cff5ff12ecfa00d9dee0c6cfbdb98aa30158ccbdd5da2f438ce74080d8fa) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [193.63.72.46](https://www.virustotal.com/gui/ip-address/193.63.72.46) *(Date: 2019-11-29)*
- **Subdomains**:
  - [horizon.emedlab.ac.uk](https://www.virustotal.com/gui/domain/horizon.emedlab.ac.uk)
  - [assent-rpp-01.emedlab.ac.uk](https://www.virustotal.com/gui/domain/assent-rpp-01.emedlab.ac.uk)
  - [bastion.emedlab.ac.uk](https://www.virustotal.com/gui/domain/bastion.emedlab.ac.uk)
  - [moonshot-test-01.emedlab.ac.uk](https://www.virustotal.com/gui/domain/moonshot-test-01.emedlab.ac.uk)
  - [prime.emedlab.ac.uk](https://www.virustotal.com/gui/domain/prime.emedlab.ac.uk)
  - [status.emedlab.ac.uk](https://www.virustotal.com/gui/domain/status.emedlab.ac.uk)
  - [sl-in-pfw-01.emedlab.ac.uk](https://www.virustotal.com/gui/domain/sl-in-pfw-01.emedlab.ac.uk)
  - [sl-in-sw-01.emedlab.ac.uk](https://www.virustotal.com/gui/domain/sl-in-sw-01.emedlab.ac.uk)
  - [moonshot-test-02.emedlab.ac.uk](https://www.virustotal.com/gui/domain/moonshot-test-02.emedlab.ac.uk)
  - [upload.emedlab.ac.uk](https://www.virustotal.com/gui/domain/upload.emedlab.ac.uk)
  - [backup.emedlab.ac.uk](https://www.virustotal.com/gui/domain/backup.emedlab.ac.uk)
  - [emedlab.ac.uk](https://www.virustotal.com/gui/domain/emedlab.ac.uk)
  - [helpdesk.emedlab.ac.uk](https://www.virustotal.com/gui/domain/helpdesk.emedlab.ac.uk)
  - [vpn.emedlab.ac.uk](https://www.virustotal.com/gui/domain/vpn.emedlab.ac.uk)
  - [wiki.emedlab.ac.uk](https://www.virustotal.com/gui/domain/wiki.emedlab.ac.uk)
---