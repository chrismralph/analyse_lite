# GTI Analysis Report
Generated on: 2026-07-31 13:00:30


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Domain Telemetry & Infrastructure Analysis

**Target Domain:** [cornwall-acl.ac.uk](https://www.virustotal.com/gui/domain/cornwall-acl.ac.uk)  
**Report Date:** July 31, 2026  
**Prepared By:** Senior Cyber Threat Intelligence (CTI) Analyst  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the educational institution domain [cornwall-acl.ac.uk](https://www.virustotal.com/gui/domain/cornwall-acl.ac.uk) and its associated infrastructure based on threat telemetry aggregated from VirusTotal and Google Threat Intelligence (GTI). 

Currently, the primary domain [cornwall-acl.ac.uk](https://www.virustotal.com/gui/domain/cornwall-acl.ac.uk) maintains a **CLEAN / UNDETECTED** security posture, with **0 out of 91** security vendors flagging the domain as malicious. Furthermore, associated web endpoints such as [http://cornwall-acl.ac.uk/](https://www.virustotal.com/gui/url/d47cc7b2482c71512c6470245ee14c5914fab5ddf79912d7b34b23eb4b5d0f34) show zero malicious detections across **71 security vendors**.

Despite the absence of active malware alerts or domain blacklisting, the technical attack surface reveals several exposed subdomains hosting administrative, wireless infrastructure management, staff access, and learning management systems. These subdomains represent high-value targets for credential harvesting, social engineering, and potential initial access vectors if left unmonitored or inadequately secured.

---

## II. Threat Actors and Campaigns

Based on current telemetry and GTI engine correlation, **no specific Advanced Persistent Threat (APT) groups or active adversary campaigns** are currently linked to [cornwall-acl.ac.uk](https://www.virustotal.com/gui/domain/cornwall-acl.ac.uk) or its resolved IP infrastructure ([212.219.113.17](https://www.virustotal.com/gui/ip-address/212.219.113.17)).

### Opportunistic Target Profile & Threat Vectors
While explicit threat actor attribution is absent:
1. **Academic & Local Authority Targeting:** Academic domains (`.ac.uk`) are frequently targeted by opportunistic threat actors (e.g., Initial Access Brokers, Ransomware Affiliates) seeking to leverage educational infrastructure for phishing campaigns or compromised network pivoting.
2. **Credential Harvesting Risk:** Subdomains designated for authentication, such as [staff.cornwall-acl.ac.uk](https://www.virustotal.com/gui/domain/staff.cornwall-acl.ac.uk), [mail.cornwall-acl.ac.uk](https://www.virustotal.com/gui/domain/mail.cornwall-acl.ac.uk), and [moodle.cornwall-acl.ac.uk](https://www.virustotal.com/gui/domain/moodle.cornwall-acl.ac.uk), present prime vectors for Evilginx2/Adversary-in-the-Middle (AiTM) phishing kits designed to bypass standard multi-factor authentication.

---

## III. Actionable Summary

To ensure proactive protection and maintain a low-risk posture across the institutional attack surface, the security team should implement the following mitigation steps:

### Prioritized Remediation Steps
1. **Enforce Strict Multi-Factor Authentication (MFA):** Mandate FIDO2/WebAuthn hardware-based or phishing-resistant MFA across exposed administrative portals, specifically [staff.cornwall-acl.ac.uk](https://www.virustotal.com/gui/domain/staff.cornwall-acl.ac.uk), [mail.cornwall-acl.ac.uk](https://www.virustotal.com/gui/domain/mail.cornwall-acl.ac.uk), and [moodle.cornwall-acl.ac.uk](https://www.virustotal.com/gui/domain/moodle.cornwall-acl.ac.uk).
2. **Restrict Administrative Access:** Restrict access to management subdomains like [unifi.cornwall-acl.ac.uk](https://www.virustotal.com/gui/domain/unifi.cornwall-acl.ac.uk) and development endpoints like [test.cornwall-acl.ac.uk](https://www.virustotal.com/gui/domain/test.cornwall-acl.ac.uk) via IP allowlists, VPN access controls, or zero-trust network access (ZTNA) solutions.
3. **Continuous Domain & Subdomain Monitoring:** Establish automated certificate transparency (CT) log monitoring to detect unauthorized subdomain creations or lookalike typosquatting domains.

### Detection Engineering: YARA Rule
Below is a draft YARA rule designed to identify malicious HTML/JavaScript files that spoof or reference the target domain infrastructure for credential theft or malicious redirection:

```yara
rule Suspicious_CornwallACL_Phishing_Artifact {
    meta:
        description = "Detects phishing templates or malicious scripts attempting to spoof or leverage cornwall-acl.ac.uk infrastructure"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        severity = "Medium"
        reference = "Internal CTI Assessment"

    strings:
        $domain = "cornwall-acl.ac.uk" ascii wide nocase
        $sub_moodle = "moodle.cornwall-acl.ac.uk" ascii wide nocase
        $sub_staff = "staff.cornwall-acl.ac.uk" ascii wide nocase
        $sub_mail = "mail.cornwall-acl.ac.uk" ascii wide nocase
        
        // Indicators of credential harvest forms or redirection
        $form_pass = "type=\"password\"" ascii wide nocase
        $phish_pattern1 = "login_submit" ascii wide nocase
        $phish_pattern2 = "redirect_uri" ascii wide nocase

    condition:
        uint16(0) != 0x5A4D and // Exclude standard PE executables
        $domain and
        any of ($sub_moodle, $sub_staff, $sub_mail) and
        $form_pass and
        any of ($phish_pattern1, $phish_pattern2)
}
```

### Network Blocklist Candidates & Infrastructure to Monitor
While currently clean, the following domains and historical IP addresses should be monitored within SIEM/DNS logs for unusual outbound connections or anomalous login attempts:

*   **Primary Domain:** [cornwall-acl.ac.uk](https://www.virustotal.com/gui/domain/cornwall-acl.ac.uk)
*   **Historical IP Address:** [212.219.113.17](https://www.virustotal.com/gui/ip-address/212.219.113.17) *(JANET / UK Academic Network)*
*   **Infrastructure Subdomains:**
    *   [test.cornwall-acl.ac.uk](https://www.virustotal.com/gui/domain/test.cornwall-acl.ac.uk)
    *   [mail.cornwall-acl.ac.uk](https://www.virustotal.com/gui/domain/mail.cornwall-acl.ac.uk)
    *   [staff.cornwall-acl.ac.uk](https://www.virustotal.com/gui/domain/staff.cornwall-acl.ac.uk)
    *   [unifi.cornwall-acl.ac.uk](https://www.virustotal.com/gui/domain/unifi.cornwall-acl.ac.uk)
    *   [www.cornwall-acl.ac.uk](https://www.virustotal.com/gui/domain/www.cornwall-acl.ac.uk)
    *   [moodle.cornwall-acl.ac.uk](https://www.virustotal.com/gui/domain/moodle.cornwall-acl.ac.uk)

---

## IV. Key Threats Identified

A granular analysis of potential threat categories associated with the evaluated environment shows no direct malware payload associations. However, operational risk is categorized below:

### 1. Critical Severity Threats
*   *No Critical file hashes, active C2 channels, or ransomware components detected in current telemetry.*

### 2. High Severity Threats
*   *No High-severity malware families detected.*

### 3. Medium Severity Vulnerability / Attack Surface Exposures
*   **Network Infrastructure Control Exposure:**  
    The presence of [unifi.cornwall-acl.ac.uk](https://www.virustotal.com/gui/domain/unifi.cornwall-acl.ac.uk) suggests an externally facing Ubiquiti UniFi network management controller interface. Exposed controllers are often targeted for vulnerability exploitation (e.g., unpatched log4j or controller bypass CVEs) to compromise underlying network access points.
*   **Development / Test Instance Exposure:**  
    The domain [test.cornwall-acl.ac.uk](https://www.virustotal.com/gui/domain/test.cornwall-acl.ac.uk) indicates an exposed test/development site. Staging environments frequently lack production-level security controls, SSL/TLS enforcement, or strict access permissions, making them vulnerable to web application security risks.

### 4. Low Severity Exposures
*   **Public Authentication Portals:**  
    The public exposure of [moodle.cornwall-acl.ac.uk](https://www.virustotal.com/gui/domain/moodle.cornwall-acl.ac.uk), [staff.cornwall-acl.ac.uk](https://www.virustotal.com/gui/domain/staff.cornwall-acl.ac.uk), and [mail.cornwall-acl.ac.uk](https://www.virustotal.com/gui/domain/mail.cornwall-acl.ac.uk) presents standard administrative surface area susceptible to password spraying and automated vulnerability scanning.

---

## V. Undetected / Benign Observations

The current dataset reflects benign health markers across all queried items:

*   **Primary Apex Domain:** [cornwall-acl.ac.uk](https://www.virustotal.com/gui/domain/cornwall-acl.ac.uk) is marked as completely benign (0/91 vendor detections).
*   **Active URL Resolution:** The baseline web URL [http://cornwall-acl.ac.uk/](https://www.virustotal.com/gui/url/d47cc7b2482c71512c6470245ee14c5914fab5ddf79912d7b34b23eb4b5d0f34) holds a 0/71 clean score, indicating no malicious injections or active web-based malware hosting.
*   **Historical IP Address:** The IP resolution [212.219.113.17](https://www.virustotal.com/gui/ip-address/212.219.113.17) (recorded 2019-08-23) belongs to standard JANET (UK Higher Education & Research Network) IP space, aligning with standard UK educational domain routing practices.
*   **Enumerated Subdomains:** All subdomains ([www.cornwall-acl.ac.uk](https://www.virustotal.com/gui/domain/www.cornwall-acl.ac.uk), [moodle.cornwall-acl.ac.uk](https://www.virustotal.com/gui/domain/moodle.cornwall-acl.ac.uk), [staff.cornwall-acl.ac.uk](https://www.virustotal.com/gui/domain/staff.cornwall-acl.ac.uk), [mail.cornwall-acl.ac.uk](https://www.virustotal.com/gui/domain/mail.cornwall-acl.ac.uk), [unifi.cornwall-acl.ac.uk](https://www.virustotal.com/gui/domain/unifi.cornwall-acl.ac.uk), and [test.cornwall-acl.ac.uk](https://www.virustotal.com/gui/domain/test.cornwall-acl.ac.uk)) currently exhibit no malicious flags or negative reputation scores across major security feeds.

---

## Target (DOMAIN): [cornwall-acl.ac.uk](https://www.virustotal.com/gui/domain/cornwall-acl.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://cornwall-acl.ac.uk/](https://www.virustotal.com/gui/url/d47cc7b2482c71512c6470245ee14c5914fab5ddf79912d7b34b23eb4b5d0f34) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [212.219.113.17](https://www.virustotal.com/gui/ip-address/212.219.113.17) *(Date: 2019-08-23)*
- **Subdomains**:
  - [test.cornwall-acl.ac.uk](https://www.virustotal.com/gui/domain/test.cornwall-acl.ac.uk)
  - [mail.cornwall-acl.ac.uk](https://www.virustotal.com/gui/domain/mail.cornwall-acl.ac.uk)
  - [staff.cornwall-acl.ac.uk](https://www.virustotal.com/gui/domain/staff.cornwall-acl.ac.uk)
  - [unifi.cornwall-acl.ac.uk](https://www.virustotal.com/gui/domain/unifi.cornwall-acl.ac.uk)
  - [www.cornwall-acl.ac.uk](https://www.virustotal.com/gui/domain/www.cornwall-acl.ac.uk)
  - [moodle.cornwall-acl.ac.uk](https://www.virustotal.com/gui/domain/moodle.cornwall-acl.ac.uk)
---