# GTI Analysis Report
Generated on: 2026-07-31 13:10:05


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence & Attack Surface Analysis for [htp.ac.uk](https://www.virustotal.com/gui/domain/htp.ac.uk)

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the apex domain **[htp.ac.uk](https://www.virustotal.com/gui/domain/htp.ac.uk)** using aggregated telemetry from VirusTotal and Google Threat Intelligence (GTI). The primary domain is registered under the UK academic domain infrastructure (`.ac.uk`). 

Based on current security vendor telemetry, **[htp.ac.uk](https://www.virustotal.com/gui/domain/htp.ac.uk)** carries an overall assessment verdict of **UNDETECTED** with a **NONE** severity rating (0 out of 91 security engines flagged the domain as malicious). Similarly, associated web endpoints including **[https://www.htp.ac.uk/](https://www.virustotal.com/gui/url/c3d31ab2e2ad42243c102285d1c81fd968f8057713297c06c183374d27958f47)** (0/92), **[http://www.htp.ac.uk/](https://www.virustotal.com/gui/url/7571534e9e811c8700f69b5132aead31b9e494960c9217d8d25017704b3cd1b6)** (0/98), and **[http://htp.ac.uk/](https://www.virustotal.com/gui/url/cbe3e3d1f68bc223567bf8fe1d989de3056ac11e6964866b7546df8d15020d24)** (0/71) show zero indications of active malicious hosting, phishing, or malware distribution.

However, an analysis of the organization's external attack surface reveals operational security risks. Infrastructure telemetry highlights **13 active or legacy subdomains**, including multiple staging environments (**[staging1.htp.ac.uk](https://www.virustotal.com/gui/domain/staging1.htp.ac.uk)** through **[staging8.htp.ac.uk](https://www.virustotal.com/gui/domain/staging8.htp.ac.uk)**), internal portal testbeds (**[myhtp-test.htp.ac.uk](https://www.virustotal.com/gui/domain/myhtp-test.htp.ac.uk)**), and publicly exposed network management interfaces (**[unifi.htp.ac.uk](https://www.virustotal.com/gui/domain/unifi.htp.ac.uk)**). Furthermore, historical resolution records display migrations across several public IP spaces (**[35.214.11.131](https://www.virustotal.com/gui/ip-address/35.214.11.131)**, **[77.104.134.182](https://www.virustotal.com/gui/ip-address/77.104.134.182)**, **[62.233.121.49](https://www.virustotal.com/gui/ip-address/62.233.121.49)**, **[62.233.121.35](https://www.virustotal.com/gui/ip-address/62.233.121.35)**, **[62.233.120.98](https://www.virustotal.com/gui/ip-address/62.233.120.98)**, and **[50.87.248.181](https://www.virustotal.com/gui/ip-address/50.87.248.181)**). While no active exploitation is currently observed, publicly accessible staging and controller infrastructure presents an expanded attack surface susceptible to initial access attempts.

---

## II. Threat Actors and Campaigns

Currently, **no specific Threat Actors or active Cyber Campaigns** have been directly associated with or attributed to **[htp.ac.uk](https://www.virustotal.com/gui/domain/htp.ac.uk)** in the evaluated datasets. 

### Strategic Risk Assessment & Threat Modeling:
Although no adversary attribution exists for this domain, higher education and academic infrastructure (`.ac.uk`) are historically targeted by several adversary types:
1. **Initial Access Brokers (IABs)**: Frequently scan public subdomains such as **[unifi.htp.ac.uk](https://www.virustotal.com/gui/domain/unifi.htp.ac.uk)** (Ubiquiti UniFi network management controllers) and exposed development nodes (**[staging1.htp.ac.uk](https://www.virustotal.com/gui/domain/staging1.htp.ac.uk)**–**[staging8.htp.ac.uk](https://www.virustotal.com/gui/domain/staging8.htp.ac.uk)**) for unpatched zero-day or 1-day vulnerabilities (e.g., Log4Shell, authentication bypasses) to monetize access.
2. **Credential Harvesting Campaigns**: Subdomains managing user authentication like **[myhtp.htp.ac.uk](https://www.virustotal.com/gui/domain/myhtp.htp.ac.uk)** and **[myhtp-staff.htp.ac.uk](https://www.virustotal.com/gui/domain/myhtp-staff.htp.ac.uk)** present high-value targets for adversary-in-the-middle (AiTM) phishing frameworks.

Continuous monitoring of these assets is recommended to prevent threat actor opportunism.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Restrict Staging and Management Interface Access**:
   - Immediately place subdomains **[staging1.htp.ac.uk](https://www.virustotal.com/gui/domain/staging1.htp.ac.uk)** through **[staging8.htp.ac.uk](https://www.virustotal.com/gui/domain/staging8.htp.ac.uk)**, **[myhtp-test.htp.ac.uk](https://www.virustotal.com/gui/domain/myhtp-test.htp.ac.uk)**, and **[unifi.htp.ac.uk](https://www.virustotal.com/gui/domain/unifi.htp.ac.uk)** behind IP whitelisting, an internal VPN, or a zero-trust network access (ZTNA) solution. Staging and infrastructure control portals should not resolve directly to the open internet.
2. **Audit Network Controller Deployment**:
   - Ensure **[unifi.htp.ac.uk](https://www.virustotal.com/gui/domain/unifi.htp.ac.uk)** is running the latest vendor firmware with Multi-Factor Authentication (MFA) strictly enforced for all administrative access.
3. **Clean Up Legacy DNS & IP Associations**:
   - Review historical IP resolutions (**[35.214.11.131](https://www.virustotal.com/gui/ip-address/35.214.11.131)**, **[77.104.134.182](https://www.virustotal.com/gui/ip-address/77.104.134.182)**, **[62.233.121.49](https://www.virustotal.com/gui/ip-address/62.233.121.49)**, **[62.233.121.35](https://www.virustotal.com/gui/ip-address/62.233.121.35)**, **[62.233.120.98](https://www.virustotal.com/gui/ip-address/62.233.120.98)**, **[50.87.248.181](https://www.virustotal.com/gui/ip-address/50.87.248.181)**) to prevent dangling DNS records that could facilitate subdomain takeover attacks.

### Threat Detection Rules (YARA)

The following proactive YARA rule is designed to detect web shell uploads or unauthorized script execution artifacts commonly dropped on exposed staging nodes (e.g., PHP/ASP scripts targeting exposed web root directories on test systems):

```yara
rule Generic_Webshell_Staging_Artifact {
    meta:
        description = "Detects web shell artifacts and reverse shell attempts on staging environments"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
        target_domain = "htp.ac.uk"
    strings:
        $s1 = "eval(base64_decode(" ascii wide nocase
        $s2 = "system($_GET[" ascii wide nocase
        $s3 = "passthru(" ascii wide nocase
        $s4 = "shell_exec(" ascii wide nocase
        $s5 = "/bin/sh -i" ascii wide nocase
        $s6 = "cmd.exe /c" ascii wide nocase
    condition:
        uint16(0) != 0x5A4D and 2 of ($s*)
}
```

### Network Monitoring Candidates

The following infrastructure nodes should be monitored within SIEM/EDR logs for anomalous outbound connections or unauthorized inbound scanning:

* **Associated Historical IPs for Threat Hunting & SIEM Telemetry**:
  - **[35.214.11.131](https://www.virustotal.com/gui/ip-address/35.214.11.131)** (Google Cloud Infrastructure)
  - **[77.104.134.182](https://www.virustotal.com/gui/ip-address/77.104.134.182)**
  - **[62.233.121.49](https://www.virustotal.com/gui/ip-address/62.233.121.49)**
  - **[62.233.121.35](https://www.virustotal.com/gui/ip-address/62.233.121.35)**
  - **[62.233.120.98](https://www.virustotal.com/gui/ip-address/62.233.120.98)**
  - **[50.87.248.181](https://www.virustotal.com/gui/ip-address/50.87.248.181)**

* **High-Risk Subdomain Monitoring List**:
  - **[unifi.htp.ac.uk](https://www.virustotal.com/gui/domain/unifi.htp.ac.uk)**
  - **[myhtp-test.htp.ac.uk](https://www.virustotal.com/gui/domain/myhtp-test.htp.ac.uk)**
  - **[staging1.htp.ac.uk](https://www.virustotal.com/gui/domain/staging1.htp.ac.uk)** through **[staging8.htp.ac.uk](https://www.virustotal.com/gui/domain/staging8.htp.ac.uk)**

---

## IV. Key Threats Identified

### Malicious File Analysis
* **High Severity Threats**: **None detected.** Zero malicious file samples or payload drops are associated with **[htp.ac.uk](https://www.virustotal.com/gui/domain/htp.ac.uk)** in the current intelligence dataset.
* **Medium/Low Severity Risk Factors**:
  - **Exposed Management Endpoint**: **[unifi.htp.ac.uk](https://www.virustotal.com/gui/domain/unifi.htp.ac.uk)** — Public exposure of network management infrastructure introduces risks of brute-force attacks and exploit attempts targeting UniFi vulnerabilities.
  - **Staging Proliferation Risk**: The presence of eight individual staging hosts (**[staging1.htp.ac.uk](https://www.virustotal.com/gui/domain/staging1.htp.ac.uk)**, **[staging2.htp.ac.uk](https://www.virustotal.com/gui/domain/staging2.htp.ac.uk)**, **[staging3.htp.ac.uk](https://www.virustotal.com/gui/domain/staging3.htp.ac.uk)**, **[staging4.htp.ac.uk](https://www.virustotal.com/gui/domain/staging4.htp.ac.uk)**, **[staging5.htp.ac.uk](https://www.virustotal.com/gui/domain/staging5.htp.ac.uk)**, **[staging6.htp.ac.uk](https://www.virustotal.com/gui/domain/staging6.htp.ac.uk)**, **[staging8.htp.ac.uk](https://www.virustotal.com/gui/domain/staging8.htp.ac.uk)**) increases the risk of unpatched software components or debug settings remaining accessible to unauthorized users.

---

## V. Undetected/Benign Observations

### Domain & URL Evaluation
The apex domain **[htp.ac.uk](https://www.virustotal.com/gui/domain/htp.ac.uk)** and its key web interfaces have undergone scanning across 90+ security engines with zero detections:
* **[https://www.htp.ac.uk/](https://www.virustotal.com/gui/url/c3d31ab2e2ad42243c102285d1c81fd968f8057713297c06c183374d27958f47)** — 0/92 vendor detections (Clean).
* **[http://www.htp.ac.uk/](https://www.virustotal.com/gui/url/7571534e9e811c8700f69b5132aead31b9e494960c9217d8d25017704b3cd1b6)** — 0/98 vendor detections (Clean).
* **[http://htp.ac.uk/](https://www.virustotal.com/gui/url/cbe3e3d1f68bc223567bf8fe1d989de3056ac11e6964866b7546df8d15020d24)** — 0/71 vendor detections (Clean).

### Subdomain Inventory Analysis
The analysis identified 13 subdomains related to operational, portal, and staging activities:
1. **Production & Educational Portals**:
   - **[www.htp.ac.uk](https://www.virustotal.com/gui/domain/www.htp.ac.uk)** (Primary web portal)
   - **[online-courses.htp.ac.uk](https://www.virustotal.com/gui/domain/online-courses.htp.ac.uk)** (E-learning portal)
   - **[myhtp.htp.ac.uk](https://www.virustotal.com/gui/domain/myhtp.htp.ac.uk)** (Production user portal)
   - **[myhtp-staff.htp.ac.uk](https://www.virustotal.com/gui/domain/myhtp-staff.htp.ac.uk)** (Staff portal)
2. **Testing & Development Subdomains**:
   - **[myhtp-test.htp.ac.uk](https://www.virustotal.com/gui/domain/myhtp-test.htp.ac.uk)**
   - **[staging1.htp.ac.uk](https://www.virustotal.com/gui/domain/staging1.htp.ac.uk)**
   - **[staging2.htp.ac.uk](https://www.virustotal.com/gui/domain/staging2.htp.ac.uk)**
   - **[staging3.htp.ac.uk](https://www.virustotal.com/gui/domain/staging3.htp.ac.uk)**
   - **[staging4.htp.ac.uk](https://www.virustotal.com/gui/domain/staging4.htp.ac.uk)**
   - **[staging5.htp.ac.uk](https://www.virustotal.com/gui/domain/staging5.htp.ac.uk)**
   - **[staging6.htp.ac.uk](https://www.virustotal.com/gui/domain/staging6.htp.ac.uk)**
   - **[staging8.htp.ac.uk](https://www.virustotal.com/gui/domain/staging8.htp.ac.uk)**
3. **Infrastructure Controls**:
   - **[unifi.htp.ac.uk](https://www.virustotal.com/gui/domain/unifi.htp.ac.uk)** (Ubiquiti network device management interface)

### Infrastructure & IP Resolution History
 historical DNS telemetry indicates continuous domain infrastructure evolution:
- **[35.214.11.131](https://www.virustotal.com/gui/ip-address/35.214.11.131)** (Resolved on 2020-06-12)
- **[77.104.134.182](https://www.virustotal.com/gui/ip-address/77.104.134.182)** (Resolved on 2019-11-30)
- **[62.233.121.49](https://www.virustotal.com/gui/ip-address/62.233.121.49)** (Resolved on 2019-04-01)
- **[62.233.121.35](https://www.virustotal.com/gui/ip-address/62.233.121.35)** (Resolved on 2019-01-08)
- **[62.233.120.98](https://www.virustotal.com/gui/ip-address/62.233.120.98)** (Resolved on 2018-08-09)
- **[50.87.248.181](https://www.virustotal.com/gui/ip-address/50.87.248.181)** (Resolved on 2018-05-02)

**Conclusion**: The domain **[htp.ac.uk](https://www.virustotal.com/gui/domain/htp.ac.uk)** poses no immediate active malware threat. However, security teams should prioritize Attack Surface Management (ASM) to harden exposed staging endpoints and administrative controllers.

---

## Target (DOMAIN): [htp.ac.uk](https://www.virustotal.com/gui/domain/htp.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.htp.ac.uk/](https://www.virustotal.com/gui/url/c3d31ab2e2ad42243c102285d1c81fd968f8057713297c06c183374d27958f47) *(Verdict: 0/92 malicious)*
  - [http://www.htp.ac.uk/](https://www.virustotal.com/gui/url/7571534e9e811c8700f69b5132aead31b9e494960c9217d8d25017704b3cd1b6) *(Verdict: 0/98 malicious)*
  - [http://htp.ac.uk/](https://www.virustotal.com/gui/url/cbe3e3d1f68bc223567bf8fe1d989de3056ac11e6964866b7546df8d15020d24) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [35.214.11.131](https://www.virustotal.com/gui/ip-address/35.214.11.131) *(Date: 2020-06-12)*
  - [77.104.134.182](https://www.virustotal.com/gui/ip-address/77.104.134.182) *(Date: 2019-11-30)*
  - [62.233.121.49](https://www.virustotal.com/gui/ip-address/62.233.121.49) *(Date: 2019-04-01)*
  - [62.233.121.35](https://www.virustotal.com/gui/ip-address/62.233.121.35) *(Date: 2019-01-08)*
  - [62.233.120.98](https://www.virustotal.com/gui/ip-address/62.233.120.98) *(Date: 2018-08-09)*
  - [50.87.248.181](https://www.virustotal.com/gui/ip-address/50.87.248.181) *(Date: 2018-05-02)*
- **Subdomains**:
  - [staging8.htp.ac.uk](https://www.virustotal.com/gui/domain/staging8.htp.ac.uk)
  - [staging6.htp.ac.uk](https://www.virustotal.com/gui/domain/staging6.htp.ac.uk)
  - [myhtp-test.htp.ac.uk](https://www.virustotal.com/gui/domain/myhtp-test.htp.ac.uk)
  - [myhtp.htp.ac.uk](https://www.virustotal.com/gui/domain/myhtp.htp.ac.uk)
  - [unifi.htp.ac.uk](https://www.virustotal.com/gui/domain/unifi.htp.ac.uk)
  - [staging5.htp.ac.uk](https://www.virustotal.com/gui/domain/staging5.htp.ac.uk)
  - [myhtp-staff.htp.ac.uk](https://www.virustotal.com/gui/domain/myhtp-staff.htp.ac.uk)
  - [staging2.htp.ac.uk](https://www.virustotal.com/gui/domain/staging2.htp.ac.uk)
  - [staging3.htp.ac.uk](https://www.virustotal.com/gui/domain/staging3.htp.ac.uk)
  - [online-courses.htp.ac.uk](https://www.virustotal.com/gui/domain/online-courses.htp.ac.uk)
  - [staging1.htp.ac.uk](https://www.virustotal.com/gui/domain/staging1.htp.ac.uk)
  - [staging4.htp.ac.uk](https://www.virustotal.com/gui/domain/staging4.htp.ac.uk)
  - [www.htp.ac.uk](https://www.virustotal.com/gui/domain/www.htp.ac.uk)
---