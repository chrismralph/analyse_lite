# GTI Analysis Report
Generated on: 2026-07-31 12:47:14


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation of `arcom.ac.uk`

**Prepared by:** Senior Cyber Threat Intelligence Analyst  
**Date of Report:** July 31, 2026  
**Target Domain:** [arcom.ac.uk](https://www.virustotal.com/gui/domain/arcom.ac.uk)  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the target domain [arcom.ac.uk](https://www.virustotal.com/gui/domain/arcom.ac.uk) and its associated technical infrastructure using aggregated global threat telemetry from VirusTotal and Google Threat Intelligence (GTI).

The overall risk verdict for [arcom.ac.uk](https://www.virustotal.com/gui/domain/arcom.ac.uk) is **UNDETECTED / BENIGN** with a overall **Severity Assessment of NONE**. Out of **91 security vendors**, 0 flagged the primary domain as malicious or suspicious. Furthermore, analysis of associated URLs, subdomains, and historical IP resolutions reveals no current indication of compromised infrastructure, command-and-control (C2) hosting, malware distribution, or active phishing campaigns.

The domain primarily serves academic functions (Association of Researchers in Construction Management, operating under the UK academic `.ac.uk` top-level domain). Infrastructure telemetry indicates standard web endpoints, administrative subdomains, and legitimate webmail/cPanel services (e.g., SSL webmail on TCP port 2096).

---

## II. Threat Actors and Campaigns

Based on current multi-vendor telemetry and cross-correlation with GTI databases:

*   **Threat Actors:** **No explicit threat actors** (e.g., APT groups, ransomware affiliates, or cybercrime syndicates) have been attributed to or linked with [arcom.ac.uk](https://www.virustotal.com/gui/domain/arcom.ac.uk) or its subdomains.
*   **Campaigns:** **No active or historical threat campaigns** have been identified targeting or utilizing this infrastructure.

### Analytical Assessment
The absence of threat actor overlap or campaign attribution indicates that [arcom.ac.uk](https://www.virustotal.com/gui/domain/arcom.ac.uk) is not currently operating as a malicious node or known compromised proxy within established adversary infrastructure networks. However, because academic domains often host administrative subdomains like [admin.arcom.ac.uk](https://www.virustotal.com/gui/domain/admin.arcom.ac.uk) and secure services such as [secdev.arcom.ac.uk](https://www.virustotal.com/gui/domain/secdev.arcom.ac.uk), ongoing monitoring is recommended to prevent opportunistic credential harvesting or web shell deployment.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Maintain Subdomain Hardening:** Ensure that high-risk administrative subdomains ([admin.arcom.ac.uk](https://www.virustotal.com/gui/domain/admin.arcom.ac.uk), [secdev.arcom.ac.uk](https://www.virustotal.com/gui/domain/secdev.arcom.ac.uk), and [secure.arcom.ac.uk](https://www.virustotal.com/gui/domain/secure.arcom.ac.uk)) enforce strict multi-factor authentication (MFA) and access control lists (ACLs).
2. **Exposed Service Audit:** Verify secure configuration on Webmail/cPanel services hosted on port 2096 ([https://arcom.ac.uk:2096/](https://www.virustotal.com/gui/url/8f2842a7bf912cd275d23fa6b6c626039e27fcf58f035755b74deb85aa0bacd1)) to mitigate brute-force and credential-stuffing risks.
3. **Continuous Asset Inventory:** Regularly monitor historical IP resolutions—specifically [77.72.2.97](https://www.virustotal.com/gui/ip-address/77.72.2.97) and [45.157.42.3](https://www.virustotal.com/gui/ip-address/45.157.42.3)—for unauthorized DNS changes or hosting provider migrations.

### YARA Detection Rule
While no malicious payloads were identified in this evaluation, the following proactive hunting YARA rule is provided to detect potential webshells or malicious script injection within PHP-based academic endpoints (such as those hosted on `conf-next_2020.php` paths).

```yara
rule Web_Academic_Endpoint_Suspicious_PHP {
    meta:
        description = "Detects generic PHP web shell or code injection patterns in web application endpoints"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
    strings:
        $php_tag = "<?php" ascii
        $eval = "eval(" ascii
        $base64_decode = "base64_decode(" ascii
        $system = "system(" ascii
        $shell_exec = "shell_exec(" ascii
        $passthru = "passthru(" ascii
    condition:
        $php_tag at 0 and ($eval or $base64_decode) and 1 of ($system, $shell_exec, $passthru)
}
```

### Network Blocklist Candidates
*   **Malicious Domain Blocklist Candidates:** **None**. Domain [arcom.ac.uk](https://www.virustotal.com/gui/domain/arcom.ac.uk) and associated subdomains show **0 detection vendor flags** and should **not** be blocked on perimeter firewalls.
*   **Malicious IP Blocklist Candidates:** **None**. Current and historical IPs—[77.72.2.97](https://www.virustotal.com/gui/ip-address/77.72.2.97), [45.157.42.3](https://www.virustotal.com/gui/ip-address/45.157.42.3), [81.201.140.247](https://www.virustotal.com/gui/ip-address/81.201.140.247), and [81.201.140.251](https://www.virustotal.com/gui/ip-address/81.201.140.251)—are clean in GTI telemetry.

---

## IV. Key Threats Identified

### Malicious Files Categorization
* **Critical Severity:** **None Identified**
* **High Severity:** **None Identified**
* **Medium / Low Severity:** **None Identified**

No malicious binaries, scripts, or weaponized documents were associated with [arcom.ac.uk](https://www.virustotal.com/gui/domain/arcom.ac.uk) within the dataset provided.

---

## V. Undetected/Benign Observations

All evaluated telemetry components associated with [arcom.ac.uk](https://www.virustotal.com/gui/domain/arcom.ac.uk) are confirmed as benign or undetected by security vendors.

### 1. Evaluated Domain & Subdomains
The domain structure reflects standard institutional hosting setups with distinct administrative, mail, and development channels:

*   [arcom.ac.uk](https://www.virustotal.com/gui/domain/arcom.ac.uk) — Primary apex domain (0/91 vendor detections).
*   [www.arcom.ac.uk](https://www.virustotal.com/gui/domain/www.arcom.ac.uk) — Primary web presentation layer.
*   [secdev.arcom.ac.uk](https://www.virustotal.com/gui/domain/secdev.arcom.ac.uk) — Development/security endpoint.
*   [admin.arcom.ac.uk](https://www.virustotal.com/gui/domain/admin.arcom.ac.uk) — Administrative portal.
*   [mail.arcom.ac.uk](https://www.virustotal.com/gui/domain/mail.arcom.ac.uk) — Mail server infrastructure.
*   [secure.arcom.ac.uk](https://www.virustotal.com/gui/domain/secure.arcom.ac.uk) — Secure web services.

### 2. Communicating Infrastructure & URLs
All contacted URLs return benign scores across evaluated vendors:

*   [http://arcom.ac.uk/](https://www.virustotal.com/gui/url/ce948ba420b05391a3f7e07582f67475f6231031509e37f81be04814af19ac20) *(Verdict: 0/92 malicious)*
*   [https://arcom.ac.uk/](https://www.virustotal.com/gui/url/e89f8aa58842750d3b2a7f6b3cb08915ad3cd729d1c3ed512829b6a1293ffca9) *(Verdict: 0/92 malicious)*
*   [http://secure.arcom.ac.uk/](https://www.virustotal.com/gui/url/488c9016f1d0b00d04b9906cf27c75222aa54802cde3827b42548a384ecb2e6e) *(Verdict: 0/92 malicious)*
*   [https://www.arcom.ac.uk/](https://www.virustotal.com/gui/url/a906aee8169b7c9fe2cdf5cec0253f66a8156a0afd4ba2827374485182361764) *(Verdict: 0/95 malicious)*
*   [https://arcom.ac.uk/-](https://www.virustotal.com/gui/url/69253897170ec1f10658cb5642559421e50c042e19365464de87ecac47be76c0) *(Verdict: 0/97 malicious)*
*   [http://arcom.ac.uk/-docs/proceedings/ar2008-891-900_Manley_and_de%20Graft-Johnson.pdf](https://www.virustotal.com/gui/url/052f23cf1290aa190bad438f88645d9abee7be3b4ccea681afcc4b69965b209a) *(Verdict: 0/90 malicious)* — Legitimate academic publication PDF download.
*   [https://arcom.ac.uk:2096/](https://www.virustotal.com/gui/url/8f2842a7bf912cd275d23fa6b6c626039e27fcf58f035755b74deb85aa0bacd1) *(Verdict: 0/88 malicious)* — cPanel/Webmail HTTPS interface.
*   [http://arcom.ac.uk/conf-next_2020.php](https://www.virustotal.com/gui/url/f112146ab0429ec0a0fb96f95d17c7797e73c6682b1c2ca619308517965084d4) *(Verdict: 0/79 malicious)* — Conference information PHP page.

### 3. IP Resolution History
Historical IP resolution logs demonstrate static hosting patterns:
*   [77.72.2.97](https://www.virustotal.com/gui/ip-address/77.72.2.97) — Most recent resolution recorded on 2024-08-15.
*   [45.157.42.3](https://www.virustotal.com/gui/ip-address/45.157.42.3) — Resolution recorded on 2023-08-07.
*   [81.201.140.247](https://www.virustotal.com/gui/ip-address/81.201.140.247) — Resolution recorded on 2019-08-16.
*   [81.201.140.251](https://www.virustotal.com/gui/ip-address/81.201.140.251) — Resolution recorded on 2018-05-31.

### Strategic Conclusion
The domain [arcom.ac.uk](https://www.virustotal.com/gui/domain/arcom.ac.uk) poses **no current threat** to the operational environment. Standard security maintenance and baseline telemetry logging are sufficient to maintain visibility over these assets.

---

## Target (DOMAIN): [arcom.ac.uk](https://www.virustotal.com/gui/domain/arcom.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://arcom.ac.uk/](https://www.virustotal.com/gui/url/ce948ba420b05391a3f7e07582f67475f6231031509e37f81be04814af19ac20) *(Verdict: 0/92 malicious)*
  - [https://arcom.ac.uk/](https://www.virustotal.com/gui/url/e89f8aa58842750d3b2a7f6b3cb08915ad3cd729d1c3ed512829b6a1293ffca9) *(Verdict: 0/92 malicious)*
  - [http://secure.arcom.ac.uk/](https://www.virustotal.com/gui/url/488c9016f1d0b00d04b9906cf27c75222aa54802cde3827b42548a384ecb2e6e) *(Verdict: 0/92 malicious)*
  - [https://www.arcom.ac.uk/](https://www.virustotal.com/gui/url/a906aee8169b7c9fe2cdf5cec0253f66a8156a0afd4ba2827374485182361764) *(Verdict: 0/95 malicious)*
  - [https://arcom.ac.uk/-](https://www.virustotal.com/gui/url/69253897170ec1f10658cb5642559421e50c042e19365464de87ecac47be76c0) *(Verdict: 0/97 malicious)*
  - [http://arcom.ac.uk/-docs/proceedings/ar2008-891-900_Manley_and_de%20Graft-Johnson.pdf](https://www.virustotal.com/gui/url/052f23cf1290aa190bad438f88645d9abee7be3b4ccea681afcc4b69965b209a) *(Verdict: 0/90 malicious)*
  - [https://arcom.ac.uk:2096/](https://www.virustotal.com/gui/url/8f2842a7bf912cd275d23fa6b6c626039e27fcf58f035755b74deb85aa0bacd1) *(Verdict: 0/88 malicious)*
  - [http://arcom.ac.uk/conf-next_2020.php](https://www.virustotal.com/gui/url/f112146ab0429ec0a0fb96f95d17c7797e73c6682b1c2ca619308517965084d4) *(Verdict: 0/79 malicious)*
- **IP / Domain Resolutions**:
  - [77.72.2.97](https://www.virustotal.com/gui/ip-address/77.72.2.97) *(Date: 2024-08-15)*
  - [45.157.42.3](https://www.virustotal.com/gui/ip-address/45.157.42.3) *(Date: 2023-08-07)*
  - [81.201.140.247](https://www.virustotal.com/gui/ip-address/81.201.140.247) *(Date: 2019-08-16)*
  - [81.201.140.251](https://www.virustotal.com/gui/ip-address/81.201.140.251) *(Date: 2018-05-31)*
- **Subdomains**:
  - [arcom.ac.uk](https://www.virustotal.com/gui/domain/arcom.ac.uk)
  - [secdev.arcom.ac.uk](https://www.virustotal.com/gui/domain/secdev.arcom.ac.uk)
  - [admin.arcom.ac.uk](https://www.virustotal.com/gui/domain/admin.arcom.ac.uk)
  - [mail.arcom.ac.uk](https://www.virustotal.com/gui/domain/mail.arcom.ac.uk)
  - [secure.arcom.ac.uk](https://www.virustotal.com/gui/domain/secure.arcom.ac.uk)
  - [www.arcom.ac.uk](https://www.virustotal.com/gui/domain/www.arcom.ac.uk)
---