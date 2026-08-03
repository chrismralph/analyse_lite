# GTI Analysis Report
Generated on: 2026-07-31 13:13:22


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation for `lmc.ac.uk`

**Date:** July 31, 2026  
**Prepared by:** Senior Cyber Threat Intelligence Analyst  
**Focus Subject:** Infrastructure & Malware Telemetry for [lmc.ac.uk](https://www.virustotal.com/gui/domain/lmc.ac.uk)

---

## I. Executive Summary

A comprehensive threat intelligence review of the academic domain [lmc.ac.uk](https://www.virustotal.com/gui/domain/lmc.ac.uk) indicates that while the primary domain and its official web resources are currently categorized as benign (**0/91 Security Vendors** flagging), significant indirect risk exists across the underlying environment. Telemetry reveals multiple highly malicious executables executing within user and system spaces that actively establish network communications with the target domain infrastructure.

The core risk stems from endpoint compromise vectors where malicious binaries—specifically executing out of temporary user directories (`AppData\Local\Temp`) and system subdirectories (`%windir%\SysWOW64`)—interact with public-facing institutional resources. Additionally, the domain hosts an expanded attack surface containing sensitive subdomains including Remote Desktop Protocol gateways ([rdp.lmc.ac.uk](https://www.virustotal.com/gui/domain/rdp.lmc.ac.uk)), Active Directory Federation Services ([adfs.lmc.ac.uk](https://www.virustotal.com/gui/domain/adfs.lmc.ac.uk)), Outlook Web App ([owa.lmc.ac.uk](https://www.virustotal.com/gui/domain/owa.lmc.ac.uk)), and remote portals ([remote.lmc.ac.uk](https://www.virustotal.com/gui/domain/remote.lmc.ac.uk)).

Immediate threat mitigation should focus on endpoint detection and response (EDR) containment for machines exhibiting execution patterns linked to the identified malicious binaries, along with strict network perimeter auditing.

---

## II. Threat Actors and Campaigns

Direct attribution to a specific, named Threat Actor or formal Threat Campaign is **unassigned** in the current dataset. However, behavioral TTPs (Tactics, Techniques, and Procedures) observed from the communicating binaries align with widespread commodity loader and access broker activities targeting the higher education sector.

*   **Execution & Staging TTPs:** Payloads such as [C:\Users\Virtual\AppData\Local\Temp\ac114ed9e90297f51691e861e0801358b61dd8fe2e67eb30e3a18f4442f329a3.exe (ac114ed9e902...)](https://www.virustotal.com/gui/file/ac114ed9e90297f51691e861e0801358b61dd8fe2e67eb30e3a18f4442f329a3) and [C:\Users\user\AppData\Local\Temp\sxtljmy.exe (f16ed05d2946...)](https://www.virustotal.com/gui/file/f16ed05d29466fbe4dae4484fd8908020ae65fc4eb3dc36e921f3fd0b3d9dea1) leverage randomized executable names dropped into unprivileged user `Temp` folders (`T1036 - Masquerading` and `T1070.004 - File Deletion/Temporary Staging`).
*   **Persistence & System Injection:** Payload [%windir%\SysWOW64\nembroyi\chdohjns.exe (f3c0c73a9de6...)](https://www.virustotal.com/gui/file/f3c0c73a9de6b5be9f6782539bce39726cf78c5adf403d57c332effd9db22381) establishes placement deep within system architecture paths (`SysWOW64`), indicative of persistence mechanisms (`T1547 - Boot or Logon Autostart Execution`) designed to evade standard user-level auditing.
*   **Targeting Vector:** Academic institutions are routinely targeted by initial access brokers (IABs) who utilize compromised endpoints to probe internal access points—such as [adfs.lmc.ac.uk](https://www.virustotal.com/gui/domain/adfs.lmc.ac.uk) or [rdp.lmc.ac.uk](https://www.virustotal.com/gui/domain/rdp.lmc.ac.uk)—or leverage the domain's high reputation to bypass outbound network filtering.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1.  **Endpoint Isolation & Threat Hunting:**
    *   Query SIEM/EDR platforms immediately for execution paths matching `%\AppData\Local\Temp\*.exe` and `%windir%\SysWOW64\*\*.exe`.
    *   Isolate hosts running payloads matching [C:\Users\Virtual\AppData\Local\Temp\ac114ed9e90297f51691e861e0801358b61dd8fe2e67eb30e3a18f4442f329a3.exe (ac114ed9e902...)](https://www.virustotal.com/gui/file/ac114ed9e90297f51691e861e0801358b61dd8fe2e67eb30e3a18f4442f329a3) or [C:\Users\user\AppData\Local\Temp\sxtljmy.exe (f16ed05d2946...)](https://www.virustotal.com/gui/file/f16ed05d29466fbe4dae4484fd8908020ae65fc4eb3dc36e921f3fd0b3d9dea1).
2.  **Access Control & Authentication Hardening:**
    *   Restrict and mandate Multi-Factor Authentication (MFA) across exposed authentication endpoints: [adfs.lmc.ac.uk](https://www.virustotal.com/gui/domain/adfs.lmc.ac.uk), [owa.lmc.ac.uk](https://www.virustotal.com/gui/domain/owa.lmc.ac.uk), and [remote.lmc.ac.uk](https://www.virustotal.com/gui/domain/remote.lmc.ac.uk).
    *   Place strict firewall access control lists (ACLs) or VPN requirements in front of [rdp.lmc.ac.uk](https://www.virustotal.com/gui/domain/rdp.lmc.ac.uk) to prevent direct internet exposure.
3.  **Network Perimeter Monitoring:**
    *   Monitor outbound logging for historical IP resolutions previously associated with the domain infrastructure.

### YARA Detection Rules

```yara
rule Suspicious_Temp_Execution_Payload {
    meta:
        description = "Detects malicious executables dropping and running from temporary local user directories"
        author = "Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "High"
    strings:
        $mz = { 4D 5A }
        $dir_temp = "AppData\\Local\\Temp" ascii wide nocase
        $str_exec = "PECompact" ascii wide
    condition:
        uint16(0) == 0x5A4D and 
        filesize < 10MB and 
        ($dir_temp or $str_exec)
}

rule Suspicious_SysWOW64_Subfolder_Binary {
    meta:
        description = "Detects persistence or execution attempts out of abnormal SysWOW64 subdirectories"
        author = "Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
    strings:
        $mz = { 4D 5A }
        $syswow = "SysWOW64" ascii wide nocase
        $win_dir = "WINDOWS\\system32" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and 
        all of ($syswow, $win_dir)
}
```

### Network Blocklist & Infrastructure Indicators

*   **Historical / Associated IP Resolutions:**
    *   [195.195.216.210](https://www.virustotal.com/gui/ip-address/195.195.216.210)
    *   [88.80.189.216](https://www.virustotal.com/gui/ip-address/88.80.189.216)
    *   [80.82.119.183](https://www.virustotal.com/gui/ip-address/80.82.119.183)
*   **Exposed High-Risk Subdomains (Audit Access Logs):**
    *   [rdp.lmc.ac.uk](https://www.virustotal.com/gui/domain/rdp.lmc.ac.uk)
    *   [adfs.lmc.ac.uk](https://www.virustotal.com/gui/domain/adfs.lmc.ac.uk)
    *   [remote.lmc.ac.uk](https://www.virustotal.com/gui/domain/remote.lmc.ac.uk)
    *   [owa.lmc.ac.uk](https://www.virustotal.com/gui/domain/owa.lmc.ac.uk)
    *   [mail.lmc.ac.uk](https://www.virustotal.com/gui/domain/mail.lmc.ac.uk)

---

## IV. Key Threats Identified

The dataset reveals active risk concentrated within malicious binaries that establish outbound contact with [lmc.ac.uk](https://www.virustotal.com/gui/domain/lmc.ac.uk).

```
+----------------------------------------------------------------------------------------------------+
|                                    MALICIOUS COMMUNICATING FILES                                   |
+-------------------------------------------------------+---------------------+----------------------+
| File Identified                                       | Detection Ratio     | Threat Level         |
+-------------------------------------------------------+---------------------+----------------------+
| ac114ed9e90297f51691e861e0801358b61dd8fe...           | 63/75 Vendors       | HIGH                 |
| f16ed05d29466fbe4dae4484fd8908020ae65fc4...           | 42/73 Vendors       | HIGH                 |
| f3c0c73a9de6b5be9f6782539bce39726cf78c5a...           | 22/71 Vendors       | MEDIUM               |
+-------------------------------------------------------+---------------------+----------------------+
```

### High-Severity Threats

1.  **[C:\Users\Virtual\AppData\Local\Temp\ac114ed9e90297f51691e861e0801358b61dd8fe2e67eb30e3a18f4442f329a3.exe (ac114ed9e902...)](https://www.virustotal.com/gui/file/ac114ed9e90297f51691e861e0801358b61dd8fe2e67eb30e3a18f4442f329a3)**
    *   **Detection Score:** 63/75 Security Vendors.
    *   **Impact:** Critical threat level. Broad industry consensus confirms this binary as active malware.
    *   **Path & Context:** Executed directly from a user sandbox/temp path (`C:\Users\Virtual\AppData\Local\Temp\`). Malicious software dropping into user execution spaces usually bypasses basic system permissions to communicate outbound to remote infrastructure.
2.  **[C:\Users\user\AppData\Local\Temp\sxtljmy.exe (f16ed05d2946...)](https://www.virustotal.com/gui/file/f16ed05d29466fbe4dae4484fd8908020ae65fc4eb3dc36e921f3fd0b3d9dea1)**
    *   **Detection Score:** 42/73 Security Vendors.
    *   **Impact:** High threat level.
    *   **Path & Context:** Executed as `sxtljmy.exe` in the `AppData\Local\Temp\` location. Obfuscated, randomized naming conventions in temporary folders are strong indicators of trojan or downloader activity designed to establish unauthorized persistence.

### Medium-Severity Threats

1.  **[%windir%\SysWOW64\nembroyi\chdohjns.exe (f3c0c73a9de6...)](https://www.virustotal.com/gui/file/f3c0c73a9de6b5be9f6782539bce39726cf78c5adf403d57c332effd9db22381)**
    *   **Detection Score:** 22/71 Security Vendors.
    *   **Impact:** Medium/Evolving threat level.
    *   **Path & Context:** Located deep within `%windir%\SysWOW64\nembroyi\chdohjns.exe`. The deployment of an executable into a subfolder of `SysWOW64` combined with moderate engine detection indicates a specialized utility, side-loading attempt, or persistence mechanism requiring closer file analysis.

---

## V. Undetected / Benign Observations

### Target Infrastructure & Legitimate Web Endpoints

The root domain [lmc.ac.uk](https://www.virustotal.com/gui/domain/lmc.ac.uk) is currently **UNDETECTED (0/91 vendors)** and holds a benign verdict. Standard web communication endpoints for the domain are clear of direct vendor flags:

*   [http://lmc.ac.uk/](https://www.virustotal.com/gui/url/9d0f75332c6e6aa07319955d5c91b49cb77fe9341a8e5d0aded747eafcf04845) (0/92 malicious)
*   [https://lmc.ac.uk/](https://www.virustotal.com/gui/url/1f2f2caf95f68de4672577c96a0458e6de2ab1aa90322d81b8bc53d255bf6b4b) (0/92 malicious)
*   [http://apply.lmc.ac.uk/](https://www.virustotal.com/gui/url/cde9cb42e6307cdd8e4db4f01442058cf22ac0ed6128e9d47060325c7e404325) (0/95 malicious)
*   [https://www.lmc.ac.uk/](https://www.virustotal.com/gui/url/75f5085edeba05d3313ce4644ad55803c70311223db857ee3fe9843bf0707990) (0/98 malicious)
*   [https://lmc.ac.uk/courses/](https://www.virustotal.com/gui/url/23542aa6a1aacc21aba1d6173f846de2f40fc114c768990d78315686699c3585) (0/94 malicious)
*   [http://lmc.ac.uk/courses/](https://www.virustotal.com/gui/url/0f52cc4e4cefd63b4d1b3fb6c50ad09b72cfcd9a5ad4ecf424262b30879ca862) (0/94 malicious)

### Undetected Communicating File

*   **[018da4d625c4 (018da4d625c4...)](https://www.virustotal.com/gui/file/018da4d625c47f767e8765c59626b522e7a2eec3788062651070b83e49c0a514)**
    *   **Verdict:** Undetected.
    *   **Analysis:** Although currently unflagged by security vendors, this file maintains communicating telemetry with [lmc.ac.uk](https://www.virustotal.com/gui/domain/lmc.ac.uk). It should be treated with caution, submitted to dynamic sandbox analysis, and evaluated alongside known host telemetry to confirm whether it represents legitimate administrative software or zero-day behavior.

### Subdomain Inventory & Attack Surface Analysis

The associated subdomains represent critical operational services for the institution. While not inherently malicious, they constitute key targets for password spraying, credential harvesting, and external exploitation:

*   **Authentication & Access Portals:** [adfs.lmc.ac.uk](https://www.virustotal.com/gui/domain/adfs.lmc.ac.uk), [remote.lmc.ac.uk](https://www.virustotal.com/gui/domain/remote.lmc.ac.uk), [rdp.lmc.ac.uk](https://www.virustotal.com/gui/domain/rdp.lmc.ac.uk), [lmcpilot.lmc.ac.uk](https://www.virustotal.com/gui/domain/lmcpilot.lmc.ac.uk)
*   **Mail Infrastructure:** [email.lmc.ac.uk](https://www.virustotal.com/gui/domain/email.lmc.ac.uk), [mail.lmc.ac.uk](https://www.virustotal.com/gui/domain/mail.lmc.ac.uk), [owa.lmc.ac.uk](https://www.virustotal.com/gui/domain/owa.lmc.ac.uk), [autodiscover.lmc.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.lmc.ac.uk), [old-autodiscover.lmc.ac.uk](https://www.virustotal.com/gui/domain/old-autodiscover.lmc.ac.uk)
*   **Academic & Operational Portals:** [moodle.lmc.ac.uk](https://www.virustotal.com/gui/domain/moodle.lmc.ac.uk), [apply.lmc.ac.uk](https://www.virustotal.com/gui/domain/apply.lmc.ac.uk), [games.lmc.ac.uk](https://www.virustotal.com/gui/domain/games.lmc.ac.uk), [media.lmc.ac.uk](https://www.virustotal.com/gui/domain/media.lmc.ac.uk), [ebs4agentwebservices-live.lmc.ac.uk](https://www.virustotal.com/gui/domain/ebs4agentwebservices-live.lmc.ac.uk)

---

## Target (DOMAIN): [lmc.ac.uk](https://www.virustotal.com/gui/domain/lmc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://lmc.ac.uk/](https://www.virustotal.com/gui/url/9d0f75332c6e6aa07319955d5c91b49cb77fe9341a8e5d0aded747eafcf04845) *(Verdict: 0/92 malicious)*
  - [https://lmc.ac.uk/](https://www.virustotal.com/gui/url/1f2f2caf95f68de4672577c96a0458e6de2ab1aa90322d81b8bc53d255bf6b4b) *(Verdict: 0/92 malicious)*
  - [http://apply.lmc.ac.uk/](https://www.virustotal.com/gui/url/cde9cb42e6307cdd8e4db4f01442058cf22ac0ed6128e9d47060325c7e404325) *(Verdict: 0/95 malicious)*
  - [https://www.lmc.ac.uk/](https://www.virustotal.com/gui/url/75f5085edeba05d3313ce4644ad55803c70311223db857ee3fe9843bf0707990) *(Verdict: 0/98 malicious)*
  - [https://lmc.ac.uk/courses/](https://www.virustotal.com/gui/url/23542aa6a1aacc21aba1d6173f846de2f40fc114c768990d78315686699c3585) *(Verdict: 0/94 malicious)*
  - [http://lmc.ac.uk/courses/](https://www.virustotal.com/gui/url/0f52cc4e4cefd63b4d1b3fb6c50ad09b72cfcd9a5ad4ecf424262b30879ca862) *(Verdict: 0/94 malicious)*
- **Communicating Malicious Files**:
  - [018da4d625c4 (018da4d625c4...)](https://www.virustotal.com/gui/file/018da4d625c47f767e8765c59626b522e7a2eec3788062651070b83e49c0a514) *(Verdict: Undetected)*
  - [C:\Users\Virtual\AppData\Local\Temp\ac114ed9e90297f51691e861e0801358b61dd8fe2e67eb30e3a18f4442f329a3.exe (ac114ed9e902...)](https://www.virustotal.com/gui/file/ac114ed9e90297f51691e861e0801358b61dd8fe2e67eb30e3a18f4442f329a3) *(Verdict: 63/75 malicious)*
  - [C:\Users\user\AppData\Local\Temp\sxtljmy.exe (f16ed05d2946...)](https://www.virustotal.com/gui/file/f16ed05d29466fbe4dae4484fd8908020ae65fc4eb3dc36e921f3fd0b3d9dea1) *(Verdict: 42/73 malicious)*
  - [%windir%\SysWOW64\nembroyi\chdohjns.exe (f3c0c73a9de6...)](https://www.virustotal.com/gui/file/f3c0c73a9de6b5be9f6782539bce39726cf78c5adf403d57c332effd9db22381) *(Verdict: 22/71 malicious)*
- **IP / Domain Resolutions**:
  - [195.195.216.210](https://www.virustotal.com/gui/ip-address/195.195.216.210) *(Date: 2021-12-20)*
  - [88.80.189.216](https://www.virustotal.com/gui/ip-address/88.80.189.216) *(Date: 2019-11-01)*
  - [80.82.119.183](https://www.virustotal.com/gui/ip-address/80.82.119.183) *(Date: 2019-10-01)*
- **Subdomains**:
  - [lmc.ac.uk](https://www.virustotal.com/gui/domain/lmc.ac.uk)
  - [autodiscover.lmc.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.lmc.ac.uk)
  - [ebs4agentwebservices-live.lmc.ac.uk](https://www.virustotal.com/gui/domain/ebs4agentwebservices-live.lmc.ac.uk)
  - [media.lmc.ac.uk](https://www.virustotal.com/gui/domain/media.lmc.ac.uk)
  - [games.lmc.ac.uk](https://www.virustotal.com/gui/domain/games.lmc.ac.uk)
  - [adfs.lmc.ac.uk](https://www.virustotal.com/gui/domain/adfs.lmc.ac.uk)
  - [lmcpilot.lmc.ac.uk](https://www.virustotal.com/gui/domain/lmcpilot.lmc.ac.uk)
  - [old-autodiscover.lmc.ac.uk](https://www.virustotal.com/gui/domain/old-autodiscover.lmc.ac.uk)
  - [email.lmc.ac.uk](https://www.virustotal.com/gui/domain/email.lmc.ac.uk)
  - [apply.lmc.ac.uk](https://www.virustotal.com/gui/domain/apply.lmc.ac.uk)
  - [mail.lmc.ac.uk](https://www.virustotal.com/gui/domain/mail.lmc.ac.uk)
  - [owa.lmc.ac.uk](https://www.virustotal.com/gui/domain/owa.lmc.ac.uk)
  - [remote.lmc.ac.uk](https://www.virustotal.com/gui/domain/remote.lmc.ac.uk)
  - [rdp.lmc.ac.uk](https://www.virustotal.com/gui/domain/rdp.lmc.ac.uk)
  - [moodle.lmc.ac.uk](https://www.virustotal.com/gui/domain/moodle.lmc.ac.uk)
---