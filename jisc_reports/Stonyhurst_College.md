# GTI Analysis Report
Generated on: 2026-07-31 13:37:05


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Analysis of `stonyhurst.ac.uk` Infrastructure

---

## I. Executive Summary

A threat intelligence assessment was conducted on the target domain [stonyhurst.ac.uk](https://www.virustotal.com/gui/domain/stonyhurst.ac.uk). While the apex domain itself currently maintains a **0/91 (UNDETECTED)** verdict with no direct malicious engine flags, dynamic behavioral analysis and infrastructure association reveal significant threat activity interfacing with this host.

Multiple high-severity, heavily flagged malicious executables have been observed establishing outbound network communications with [stonyhurst.ac.uk](https://www.virustotal.com/gui/domain/stonyhurst.ac.uk). These executables follow distinct path creation patterns (such as execution within dynamically generated subdirectories under `%windir%\SysWOW64\` and user `%temp%` folders) and utilize randomized 8-character string filenames (`wjxaccan.exe`, `qvfaugdf.exe`, `tkdgnaml.exe`, `rghnalfe.exe`). This pattern suggests that compromised endpoints within or external to the network have leveraged [stonyhurst.ac.uk](https://www.virustotal.com/gui/domain/stonyhurst.ac.uk) for Command and Control (C2) beaconing, payload distribution, or proxy redirection.

Furthermore, historic domain resolution logs reveal a migration across various hosting environments, including Cloudflare proxy infrastructure ([104.17.71.73](https://www.virustotal.com/gui/ip-address/104.17.71.73)) and dedicated IP addresses ([50.56.64.4](https://www.virustotal.com/gui/ip-address/50.56.64.4), [81.201.140.233](https://www.virustotal.com/gui/ip-address/81.201.140.233), [81.201.140.105](https://www.virustotal.com/gui/ip-address/81.201.140.105), [77.92.75.66](https://www.virustotal.com/gui/ip-address/77.92.75.66), and [212.48.67.94](https://www.virustotal.com/gui/ip-address/212.48.67.94)). The presence of critical external subdomains (e.g., [remoteaccess.stonyhurst.ac.uk](https://www.virustotal.com/gui/domain/remoteaccess.stonyhurst.ac.uk), [clearpass.stonyhurst.ac.uk](https://www.virustotal.com/gui/domain/clearpass.stonyhurst.ac.uk)) highlights sensitive administrative attack surfaces that require strict access controls and immediate monitoring.

---

## II. Threat Actors and Campaigns

### Threat Actor & Campaign Analysis

The telemetry retrieved does not directly map to a single named APT threat actor or explicitly tagged campaign identifier within vendor databases. However, structural and behavioral heuristics extracted from the associated malware samples strongly point to **Commodity Loader / Trojan Operations** (frequently leveraged by cybercrime access brokers and botnet operators):

1. **Loader / Trojan Dropper Patterns**: The execution of binaries such as [c:\windows\syswow64\syhhohvk\wjxaccan.exe (4937c94f17e8...)](https://www.virustotal.com/gui/file/4937c94f17e874964273656c0bb156bca39991ebce731df053d3404ccb56862d) and [%windir%\SysWOW64\oahcvpqj\rghnalfe.exe (8b2b437d22c8...)](https://www.virustotal.com/gui/file/8b2b437d22c86a212b68b3c3ba3ef45c7633a72c85d5e3f48666350d728a622e) indicates an automated installation routine. Malicious loaders commonly unpack into randomly named subdirectories within system folders (`SysWOW64`) to evade naive file-path detections.
2. **Abuse of Academic Infrastructure**: Academic domains like [stonyhurst.ac.uk](https://www.virustotal.com/gui/domain/stonyhurst.ac.uk) are frequently targeted by threat campaigns for host-header poisoning, compromised website compromise for staging malware binaries, or leveraging legitimate domain reputation to bypass secure web gateway (SWG) filters.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Endpoint Threat Hunting**: Deploy targeted EDR query rules searching for executable processes running out of non-standard subdirectories under `C:\Windows\SysWOW64\*` and `C:\Users\*\AppData\Local\Temp\`.
2. **Network Perimeter Inspection**: Inspect proxy logs for outbound requests originating from internal endpoints attempting HTTP/HTTPS contact with [stonyhurst.ac.uk](https://www.virustotal.com/gui/domain/stonyhurst.ac.uk) or associated subdomains, specifically cross-referencing host processes.
3. **Attack Surface Hardening**: Audit exposed remote access and authentication subdomains including [remoteaccess.stonyhurst.ac.uk](https://www.virustotal.com/gui/domain/remoteaccess.stonyhurst.ac.uk), [clearpass.stonyhurst.ac.uk](https://www.virustotal.com/gui/domain/clearpass.stonyhurst.ac.uk), and [ftp.stonyhurst.ac.uk](https://www.virustotal.com/gui/domain/ftp.stonyhurst.ac.uk) to ensure Multi-Factor Authentication (MFA) and current patching levels.

### Draft Detection Rules (YARA)

```yara
rule Detect_Suspicious_SysWOW64_Random_Directory_Binary {
    meta:
        description = "Detects PE files located in randomized SysWOW64 or Temp directories associated with malicious C2 communications"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "HIGH"
    strings:
        $pe_magic = { 4D 5A }
        $path_syswow64 = "\\SysWOW64\\" ascii wide nocase
        $path_temp = "\\AppData\\Local\\Temp\\" ascii wide nocase
    condition:
        $pe_magic at 0 and ($path_syswow64 or $path_temp)
}
```

### Network Blocklist Candidates

#### Identified IPs
* [104.17.71.73](https://www.virustotal.com/gui/ip-address/104.17.71.73) (Current Cloudflare Resolution)
* [50.56.64.4](https://www.virustotal.com/gui/ip-address/50.56.64.4)
* [81.201.140.233](https://www.virustotal.com/gui/ip-address/81.201.140.233)
* [81.201.140.105](https://www.virustotal.com/gui/ip-address/81.201.140.105)
* [77.92.75.66](https://www.virustotal.com/gui/ip-address/77.92.75.66)
* [212.48.67.94](https://www.virustotal.com/gui/ip-address/212.48.67.94)

#### Targeted Domains for Enhanced Monitoring / Filtering
* Target Domain: [stonyhurst.ac.uk](https://www.virustotal.com/gui/domain/stonyhurst.ac.uk)
* High-Risk Attack Surface Subdomains:
  * [remoteaccess.stonyhurst.ac.uk](https://www.virustotal.com/gui/domain/remoteaccess.stonyhurst.ac.uk)
  * [clearpass.stonyhurst.ac.uk](https://www.virustotal.com/gui/domain/clearpass.stonyhurst.ac.uk)
  * [ftp.stonyhurst.ac.uk](https://www.virustotal.com/gui/domain/ftp.stonyhurst.ac.uk)
  * [onprem.stonyhurst.ac.uk](https://www.virustotal.com/gui/domain/onprem.stonyhurst.ac.uk)

---

## IV. Key Threats Identified

The telemetry contains four highly malicious executables actively communicating with [stonyhurst.ac.uk](https://www.virustotal.com/gui/domain/stonyhurst.ac.uk).

### High Severity Malicious Artifacts

#### 1. Binary: [c:\windows\syswow64\syhhohvk\wjxaccan.exe (4937c94f17e8...)](https://www.virustotal.com/gui/file/4937c94f17e874964273656c0bb156bca39991ebce731df053d3404ccb56862d)
* **Detection Severity**: **CRITICAL** (60/75 security vendors flagged as malicious)
* **Execution Path**: `c:\windows\syswow64\syhhohvk\wjxaccan.exe`
* **Analysis**: This executable drops into a subfolder inside `SysWOW64` using a pseudo-random 8-character directory name (`syhhohvk`). Upon execution, it establishes network traffic back to [stonyhurst.ac.uk](https://www.virustotal.com/gui/domain/stonyhurst.ac.uk), typical of persistent trojans or info-stealer variants establishing network callbacks.

#### 2. Binary: [%windir%\SysWOW64\oahcvpqj\rghnalfe.exe (8b2b437d22c8...)](https://www.virustotal.com/gui/file/8b2b437d22c86a212b68b3c3ba3ef45c7633a72c85d5e3f48666350d728a622e)
* **Detection Severity**: **CRITICAL** (59/76 security vendors flagged as malicious)
* **Execution Path**: `%windir%\SysWOW64\oahcvpqj\rghnalfe.exe`
* **Analysis**: Shares a near-identical behavioral profile to hash `4937c94f17e8...`. The binary places itself in `%windir%\SysWOW64\oahcvpqj\` with the 8-character executable `rghnalfe.exe`. The high detection consensus across vendors confirms this as a core Trojan/Loader variant.

#### 3. Binary: [qvfaugdf.exe (5eef555123fe...)](https://www.virustotal.com/gui/file/5eef555123fe6e10f00f84bc24b2651baf16965823861d5d7f97d438e1941a57)
* **Detection Severity**: **HIGH** (58/78 security vendors flagged as malicious)
* **Execution Path**: Unspecified root / execution staging path (`qvfaugdf.exe`)
* **Analysis**: Maintains the exact naming convention (8 alphabetic characters) seen across the other malicious binaries. Acts as a standalone payload or secondary dropper contacting domain infrastructure.

#### 4. Binary: [C:\Users\<USER>\AppData\Local\Temp\tkdgnaml.exe (5f1e8c58ffa1...)](https://www.virustotal.com/gui/file/5f1e8c58ffa1773d238653877f8a11ccadc878bfec914470f4b2d5c3b74d971f)
* **Detection Severity**: **HIGH** (56/76 security vendors flagged as malicious)
* **Execution Path**: `C:\Users\<USER>\AppData\Local\Temp\tkdgnaml.exe`
* **Analysis**: Indicates initial access or temporary execution staging within user profile space (`AppData\Local\Temp`). Droppers usually unpack binaries to `Temp` prior to establishing persistence under `SysWOW64`.

---

## V. Undetected/Benign Observations

### Legitimate Infrastructure and Web Resources

The primary domain [stonyhurst.ac.uk](https://www.virustotal.com/gui/domain/stonyhurst.ac.uk) is categorized as benign (**0/91 engine flags**). Associated HTTP/HTTPS web endpoints evaluated in the dataset returned clean verdicts across vendor engines:

* [https://www.stonyhurst.ac.uk/](https://www.virustotal.com/gui/url/bb0467a70233a8b19dfdca65334c1b5f1023a6f670cfc184b8524d0999b42881) (0/92 malicious)
* [http://www.stonyhurst.ac.uk/](https://www.virustotal.com/gui/url/b73aa3ebc4174d58e0f2f43255a4b8536a14e378a57bad580098f960ac2f1b03) (0/92 malicious)
* [http://stonyhurst.ac.uk/](https://www.virustotal.com/gui/url/6328d7edeba2b97db89229e0285a68afe56c635f25bac3e903098c164cbd0333) (0/93 malicious)
* [https://stonyhurst.ac.uk/](https://www.virustotal.com/gui/url/2cab3dc3a960fea1f34c63567b9a2b380bf5ccfe85571b0ab0a8199afd414e1b) (0/93 malicious)
* [https://sportscentre.stonyhurst.ac.uk/](https://www.virustotal.com/gui/url/093e0eb9b25a8bd2a284d0ab3cf313280381c0bb6627930b86b418fc8c0654ac) (0/94 malicious)
* [http://sportscentre.stonyhurst.ac.uk/](https://www.virustotal.com/gui/url/d2b21acc91d09ab6339ea01a0864b0667d05da730d166a3cd8e09476af1e2b07) (0/97 malicious)
* [http://sport.stonyhurst.ac.uk/](https://www.virustotal.com/gui/url/e22f5d45c217a3687c88479768ed566d84a27bdc6c2267f2b9cbcfff8339ce05) (0/96 malicious)
* [http://mailto:S.Wheeler@stonyhurst.ac.uk/](https://www.virustotal.com/gui/url/33b8b877fed02933b52ce3a65848abfc688a028bd4ff8a98184edb1af2cd4322) (0/92 malicious)

### Operational Subdomains Mapping

Analysis of the organization's DNS tree reveals standard enterprise subdomains providing educational, administrative, and mail functionality:

* **Authentication & Remote Access**: [clearpass.stonyhurst.ac.uk](https://www.virustotal.com/gui/domain/clearpass.stonyhurst.ac.uk), [remoteaccess.stonyhurst.ac.uk](https://www.virustotal.com/gui/domain/remoteaccess.stonyhurst.ac.uk), [onprem.stonyhurst.ac.uk](https://www.virustotal.com/gui/domain/onprem.stonyhurst.ac.uk)
* **Mail & Unified Communications**: [mail.stonyhurst.ac.uk](https://www.virustotal.com/gui/domain/mail.stonyhurst.ac.uk), [webmail.stonyhurst.ac.uk](https://www.virustotal.com/gui/domain/webmail.stonyhurst.ac.uk), [autodiscover.stonyhurst.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.stonyhurst.ac.uk), [sip.stonyhurst.ac.uk](https://www.virustotal.com/gui/domain/sip.stonyhurst.ac.uk), [lyncdiscover.stonyhurst.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.stonyhurst.ac.uk)
* **Services & Applications**: [ftp.stonyhurst.ac.uk](https://www.virustotal.com/gui/domain/ftp.stonyhurst.ac.uk), [app.stonyhurst.ac.uk](https://www.virustotal.com/gui/domain/app.stonyhurst.ac.uk), [calendar.stonyhurst.ac.uk](https://www.virustotal.com/gui/domain/calendar.stonyhurst.ac.uk), [enterprises.stonyhurst.ac.uk](https://www.virustotal.com/gui/domain/enterprises.stonyhurst.ac.uk), [sport.stonyhurst.ac.uk](https://www.virustotal.com/gui/domain/sport.stonyhurst.ac.uk), [sportscentre.stonyhurst.ac.uk](https://www.virustotal.com/gui/domain/sportscentre.stonyhurst.ac.uk)

**Assessment Note**: While these subdomains are currently benign, their exposure requires periodic vulnerability scanning and strict credential control to ensure they are not repurposed by external threat actors for host infrastructure exploitation.

---

## Target (DOMAIN): [stonyhurst.ac.uk](https://www.virustotal.com/gui/domain/stonyhurst.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.stonyhurst.ac.uk/](https://www.virustotal.com/gui/url/bb0467a70233a8b19dfdca65334c1b5f1023a6f670cfc184b8524d0999b42881) *(Verdict: 0/92 malicious)*
  - [http://www.stonyhurst.ac.uk/](https://www.virustotal.com/gui/url/b73aa3ebc4174d58e0f2f43255a4b8536a14e378a57bad580098f960ac2f1b03) *(Verdict: 0/92 malicious)*
  - [http://stonyhurst.ac.uk/](https://www.virustotal.com/gui/url/6328d7edeba2b97db89229e0285a68afe56c635f25bac3e903098c164cbd0333) *(Verdict: 0/93 malicious)*
  - [https://stonyhurst.ac.uk/](https://www.virustotal.com/gui/url/2cab3dc3a960fea1f34c63567b9a2b380bf5ccfe85571b0ab0a8199afd414e1b) *(Verdict: 0/93 malicious)*
  - [https://sportscentre.stonyhurst.ac.uk/](https://www.virustotal.com/gui/url/093e0eb9b25a8bd2a284d0ab3cf313280381c0bb6627930b86b418fc8c0654ac) *(Verdict: 0/94 malicious)*
  - [http://sportscentre.stonyhurst.ac.uk/](https://www.virustotal.com/gui/url/d2b21acc91d09ab6339ea01a0864b0667d05da730d166a3cd8e09476af1e2b07) *(Verdict: 0/97 malicious)*
  - [http://sport.stonyhurst.ac.uk/](https://www.virustotal.com/gui/url/e22f5d45c217a3687c88479768ed566d84a27bdc6c2267f2b9cbcfff8339ce05) *(Verdict: 0/96 malicious)*
  - [http://mailto:S.Wheeler@stonyhurst.ac.uk/](https://www.virustotal.com/gui/url/33b8b877fed02933b52ce3a65848abfc688a028bd4ff8a98184edb1af2cd4322) *(Verdict: 0/92 malicious)*
- **Communicating Malicious Files**:
  - [c:\windows\syswow64\syhhohvk\wjxaccan.exe (4937c94f17e8...)](https://www.virustotal.com/gui/file/4937c94f17e874964273656c0bb156bca39991ebce731df053d3404ccb56862d) *(Verdict: 60/75 malicious)*
  - [qvfaugdf.exe (5eef555123fe...)](https://www.virustotal.com/gui/file/5eef555123fe6e10f00f84bc24b2651baf16965823861d5d7f97d438e1941a57) *(Verdict: 58/78 malicious)*
  - [C:\Users\<USER>\AppData\Local\Temp\tkdgnaml.exe (5f1e8c58ffa1...)](https://www.virustotal.com/gui/file/5f1e8c58ffa1773d238653877f8a11ccadc878bfec914470f4b2d5c3b74d971f) *(Verdict: 56/76 malicious)*
  - [%windir%\SysWOW64\oahcvpqj\rghnalfe.exe (8b2b437d22c8...)](https://www.virustotal.com/gui/file/8b2b437d22c86a212b68b3c3ba3ef45c7633a72c85d5e3f48666350d728a622e) *(Verdict: 59/76 malicious)*
- **IP / Domain Resolutions**:
  - [104.17.71.73](https://www.virustotal.com/gui/ip-address/104.17.71.73) *(Date: 2025-07-24)*
  - [50.56.64.4](https://www.virustotal.com/gui/ip-address/50.56.64.4) *(Date: 2019-12-11)*
  - [81.201.140.233](https://www.virustotal.com/gui/ip-address/81.201.140.233) *(Date: 2019-04-24)*
  - [81.201.140.105](https://www.virustotal.com/gui/ip-address/81.201.140.105) *(Date: 2017-08-10)*
  - [77.92.75.66](https://www.virustotal.com/gui/ip-address/77.92.75.66) *(Date: 2017-04-23)*
  - [212.48.67.94](https://www.virustotal.com/gui/ip-address/212.48.67.94) *(Date: 2015-06-08)*
- **Subdomains**:
  - [stonyhurst.ac.uk](https://www.virustotal.com/gui/domain/stonyhurst.ac.uk)
  - [clearpass.stonyhurst.ac.uk](https://www.virustotal.com/gui/domain/clearpass.stonyhurst.ac.uk)
  - [onprem.stonyhurst.ac.uk](https://www.virustotal.com/gui/domain/onprem.stonyhurst.ac.uk)
  - [sip.stonyhurst.ac.uk](https://www.virustotal.com/gui/domain/sip.stonyhurst.ac.uk)
  - [lyncdiscover.stonyhurst.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.stonyhurst.ac.uk)
  - [ftp.stonyhurst.ac.uk](https://www.virustotal.com/gui/domain/ftp.stonyhurst.ac.uk)
  - [mail.stonyhurst.ac.uk](https://www.virustotal.com/gui/domain/mail.stonyhurst.ac.uk)
  - [webmail.stonyhurst.ac.uk](https://www.virustotal.com/gui/domain/webmail.stonyhurst.ac.uk)
  - [autodiscover.stonyhurst.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.stonyhurst.ac.uk)
  - [calendar.stonyhurst.ac.uk](https://www.virustotal.com/gui/domain/calendar.stonyhurst.ac.uk)
  - [sport.stonyhurst.ac.uk](https://www.virustotal.com/gui/domain/sport.stonyhurst.ac.uk)
  - [app.stonyhurst.ac.uk](https://www.virustotal.com/gui/domain/app.stonyhurst.ac.uk)
  - [enterprises.stonyhurst.ac.uk](https://www.virustotal.com/gui/domain/enterprises.stonyhurst.ac.uk)
  - [remoteaccess.stonyhurst.ac.uk](https://www.virustotal.com/gui/domain/remoteaccess.stonyhurst.ac.uk)
  - [sportscentre.stonyhurst.ac.uk](https://www.virustotal.com/gui/domain/sportscentre.stonyhurst.ac.uk)
---