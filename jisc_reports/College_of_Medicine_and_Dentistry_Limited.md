# GTI Analysis Report
Generated on: 2026-07-31 12:59:40


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation

---

## I. Executive Summary

A comprehensive threat intelligence evaluation was performed on the target domain **[comd.ac.uk](https://www.virustotal.com/gui/domain/comd.ac.uk)** utilizing global threat telemetry aggregated on July 31, 2026. 

Based on multi-engine scanning and infrastructure correlation, **[comd.ac.uk](https://www.virustotal.com/gui/domain/comd.ac.uk)** exhibits a verdict of **UNDETECTED** with **0 out of 91** security vendors flagging the domain as malicious. The overall threat severity assigned to this target is **NONE**.

### Key Infrastructure Trends & Technical Observations
* **Domain Ownership & Sector**: The domain **[comd.ac.uk](https://www.virustotal.com/gui/domain/comd.ac.uk)** represents an official academic institution under the UK `.ac.uk` Top-Level Domain (TLD) space (College of Medicine and Dentistry).
* **Cloud Infrastructure**: Historical and recent DNS resolutions reveal hosting transition across major cloud service providers:
  * **[138.68.116.248](https://www.virustotal.com/gui/ip-address/138.68.116.248)** (DigitalOcean, resolved March 31, 2026)
  * **[18.132.122.81](https://www.virustotal.com/gui/ip-address/18.132.122.81)** (Amazon Web Services - eu-west-2 UK region, resolved February 18, 2026)
* **Operational Subdomains**: Active subdomains reflect standard institutional infrastructure, including admissions platforms (**[apply.comd.ac.uk](https://www.virustotal.com/gui/domain/apply.comd.ac.uk)**), patient/clinical services (**[clinic.comd.ac.uk](https://www.virustotal.com/gui/domain/clinic.comd.ac.uk)**), web services (**[www.comd.ac.uk](https://www.virustotal.com/gui/domain/www.comd.ac.uk)**), and enterprise CRM integration (**[hubspot.comd.ac.uk](https://www.virustotal.com/gui/domain/hubspot.comd.ac.uk)**).
* **Malicious Artifacts**: No malicious files, payloads, or communicative C2 channels were discovered directly originating from or communicating with **[comd.ac.uk](https://www.virustotal.com/gui/domain/comd.ac.uk)**.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
At the present time, **no specific Advanced Persistent Threat (APT) groups or known cybercrime threat actors** are directly linked to the infrastructure of **[comd.ac.uk](https://www.virustotal.com/gui/domain/comd.ac.uk)** within the analyzed telemetry.

### Campaign Analysis
There are **no active or historical malicious campaigns** documented that leverage **[comd.ac.uk](https://www.virustotal.com/gui/domain/comd.ac.uk)** as command-and-control (C2) infrastructure, staging grounds, or phishing vectors.

#### Contextual Threat Surface Assessment
While no threat actors or campaigns were observed, educational and clinical institutions operating academic domains (`.ac.uk`) are historically targeted by threat actors for:
1. **Credential Harvesting**: Attacks targeting portals such as **[apply.comd.ac.uk](https://www.virustotal.com/gui/domain/apply.comd.ac.uk)** to compromise student/staff accounts.
2. **Third-Party SaaS Exploitation**: Misconfigurations or DNS CNAME hijacking associated with third-party platforms like HubSpot (**[hubspot.comd.ac.uk](https://www.virustotal.com/gui/domain/hubspot.comd.ac.uk)**).
3. **Infrastructure Spoofing**: Typosquatting variants targeting medical and dental academic personnel.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **DNS Subdomain Hygiene & CNAME Monitoring**:
   * Regularly audit DNS CNAME pointers for **[hubspot.comd.ac.uk](https://www.virustotal.com/gui/domain/hubspot.comd.ac.uk)** and other third-party integrations to prevent "Subdomain Takeover" vulnerabilities if external SaaS accounts are decommissioned.
2. **SSL/TLS & HTTP Security Hardening**:
   * Ensure strict HTTPS enforcement for insecure HTTP endpoints such as **[http://comd.ac.uk/](https://www.virustotal.com/gui/url/8fed4c26cf5ef38a371efef885973b90b6cf40869d9cbb6df399a2561c01f094)**, redirecting all traffic directly to **[https://www.comd.ac.uk/](https://www.virustotal.com/gui/url/5ffa6bb58c10b10245dbbb623e030a36f583f22e64971266b6402c077231902a)** with HSTS (HTTP Strict Transport Security) enabled.
3. **Cloud Host Infrastructure Monitoring**:
   * Monitor external IP resolutions (e.g., transitions between AWS **[18.132.122.81](https://www.virustotal.com/gui/ip-address/18.132.122.81)** and DigitalOcean **[138.68.116.248](https://www.virustotal.com/gui/ip-address/138.68.116.248)**) to maintain an accurate attack surface map.

---

### YARA Detection Rule
Because no malicious payloads were identified in the telemetry set, the following hunting rule is drafted for proactive detection of suspicious HTML assets or phishing pages attempting to mimic domain portals under `comd.ac.uk`:

```yara
rule Proactive_Phish_Academic_COMD {
    meta:
        description = "Detects potential credential harvesting pages spoofing comd.ac.uk infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
        reference = "comd.ac.uk Assessment"
    strings:
        $domain = "comd.ac.uk" ascii wide nocase
        $sub1 = "apply.comd.ac.uk" ascii wide nocase
        $sub2 = "clinic.comd.ac.uk" ascii wide nocase
        
        $form1 = "type=\"password\"" ascii wide nocase
        $form2 = "type='password'" ascii wide nocase
        $input = "<input" ascii wide nocase
    condition:
        ($domain or $sub1 or $sub2) and ($input and ($form1 or $form2))
}
```

---

### Network Blocklist Candidates

#### Malicious IPs and Domains
* **None**: Zero malicious IPs or domains identified in this dataset.

#### Infrastructure Monitoring / Telemetry Candidates (Benign)
The following infrastructure should be monitored internally within corporate/academic proxy logs for baseline compliance:

| Infrastructure Indicator | Type | Current Vendor Verdict | Recommendation |
| :--- | :--- | :--- | :--- |
| **[comd.ac.uk](https://www.virustotal.com/gui/domain/comd.ac.uk)** | Apex Domain | 0/91 (Clean) | Allow / Operational Monitor |
| **[138.68.116.248](https://www.virustotal.com/gui/ip-address/138.68.116.248)** | IP Address (DigitalOcean) | 0 Engines | Allow / Baseline Traffic |
| **[18.132.122.81](https://www.virustotal.com/gui/ip-address/18.132.122.81)** | IP Address (AWS) | 0 Engines | Allow / Baseline Traffic |

---

## IV. Key Threats Identified

The dataset was analyzed for malicious file hashes, payloads, webshells, and executable binaries linked to the target infrastructure. 

### Categorized Threat Severity Matrix

#### Critical Severity Threats
* *No items identified.*

#### High Severity Threats
* *No items identified.*

#### Medium Severity Threats
* *No items identified.*

#### Low Severity Threats
* *No items identified.*

---

## V. Undetected / Benign Observations

A total of **1 domain**, **2 URLs**, **2 IP resolutions**, and **4 subdomains** were reviewed in this analysis. All observed objects tested clean across global security vendor checks.

### 1. Primary Domains and URLs
* **[comd.ac.uk](https://www.virustotal.com/gui/domain/comd.ac.uk)**
  * **Verdict**: 0/91 Vendors (UNDETECTED)
  * **Function**: Primary apex domain for the educational entity.
* **[https://www.comd.ac.uk/](https://www.virustotal.com/gui/url/5ffa6bb58c10b10245dbbb623e030a36f583f22e64971266b6402c077231902a)**
  * **Verdict**: 0/93 Vendors (UNDETECTED)
  * **Function**: Secure HTTPS landing interface for main web traffic.
* **[http://comd.ac.uk/](https://www.virustotal.com/gui/url/8fed4c26cf5ef38a371efef885973b90b6cf40869d9cbb6df399a2561c01f094)**
  * **Verdict**: 0/97 Vendors (UNDETECTED)
  * **Function**: Unencrypted HTTP entry point (remediation recommended to enforce HTTPS redirect).

### 2. IP Address Resolutions
* **[138.68.116.248](https://www.virustotal.com/gui/ip-address/138.68.116.248)**
  * **Resolution Date**: 2026-03-31
  * **Infrastructure Owner**: DigitalOcean LLC
  * **Purpose**: Web application hosting provider.
* **[18.132.122.81](https://www.virustotal.com/gui/ip-address/18.132.122.81)**
  * **Resolution Date**: 2026-02-18
  * **Infrastructure Owner**: Amazon.com, Inc. (AWS London region)
  * **Purpose**: Web infrastructure/cloud server hosting.

### 3. Active Subdomains
* **[clinic.comd.ac.uk](https://www.virustotal.com/gui/domain/clinic.comd.ac.uk)**
  * **Purpose**: Operational web portal servicing clinical activities/appointments.
* **[apply.comd.ac.uk](https://www.virustotal.com/gui/domain/apply.comd.ac.uk)**
  * **Purpose**: Academic admissions portal for prospective student applications.
* **[www.comd.ac.uk](https://www.virustotal.com/gui/domain/www.comd.ac.uk)**
  * **Purpose**: Standard web host prefix for public web presence.
* **[hubspot.comd.ac.uk](https://www.virustotal.com/gui/domain/hubspot.comd.ac.uk)**
  * **Purpose**: HubSpot CRM integration domain used for institutional marketing, applicant tracking, and communications.

---

## Target (DOMAIN): [comd.ac.uk](https://www.virustotal.com/gui/domain/comd.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.comd.ac.uk/](https://www.virustotal.com/gui/url/5ffa6bb58c10b10245dbbb623e030a36f583f22e64971266b6402c077231902a) *(Verdict: 0/93 malicious)*
  - [http://comd.ac.uk/](https://www.virustotal.com/gui/url/8fed4c26cf5ef38a371efef885973b90b6cf40869d9cbb6df399a2561c01f094) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [138.68.116.248](https://www.virustotal.com/gui/ip-address/138.68.116.248) *(Date: 2026-03-31)*
  - [18.132.122.81](https://www.virustotal.com/gui/ip-address/18.132.122.81) *(Date: 2026-02-18)*
- **Subdomains**:
  - [clinic.comd.ac.uk](https://www.virustotal.com/gui/domain/clinic.comd.ac.uk)
  - [apply.comd.ac.uk](https://www.virustotal.com/gui/domain/apply.comd.ac.uk)
  - [www.comd.ac.uk](https://www.virustotal.com/gui/domain/www.comd.ac.uk)
  - [hubspot.comd.ac.uk](https://www.virustotal.com/gui/domain/hubspot.comd.ac.uk)
---