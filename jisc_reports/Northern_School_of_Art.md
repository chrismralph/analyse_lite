# GTI Analysis Report
Generated on: 2026-07-31 13:24:58


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Infrastructure Telemetry & Attack Surface Analysis

**Report Date**: July 31, 2026  
**Prepared By**: Senior Cyber Threat Intelligence (CTI) Analyst  
**Focus Targets**: [ccad.ac.uk](https://www.virustotal.com/gui/domain/ccad.ac.uk) | [northernart.ac.uk](https://www.virustotal.com/gui/domain/northernart.ac.uk)

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted across telemetry collected for two primary domain assets: [ccad.ac.uk](https://www.virustotal.com/gui/domain/ccad.ac.uk) (formerly Cleveland College of Art & Design) and its successor primary identity, [northernart.ac.uk](https://www.virustotal.com/gui/domain/northernart.ac.uk) (The Northern School of Art). 

### Key Findings & Trends
1. **Clean Security Verdict**: Both target domains, along with all analyzed communicating URLs, currently yield a **0/91 (UNDETECTED)** vendor consensus score across VirusTotal/GTI detection engines. No active malicious payloads, binary infections, or malware hosting infrastructure were detected directly tied to these domains at the time of telemetry generation.
2. **Infrastructure Convergence & Institutional Rebranding**: Telemetry reveals shared historical host infrastructure. Specifically, IP address [162.144.21.47](https://www.virustotal.com/gui/ip-address/162.144.21.47) resolved for both [ccad.ac.uk](https://www.virustotal.com/gui/domain/ccad.ac.uk) (August 2019) and [northernart.ac.uk](https://www.virustotal.com/gui/domain/northernart.ac.uk) (August 2018), confirming infrastructure legacy mapping following institutional rebranding.
3. **Exposed Identity & Administrative Attack Surface**: While telemetry indicates benign activity, passive sub-domain enumeration highlights significant operational exposure. High-value identity provider (IdP) endpoints (e.g., [ms-adfs01.northernart.ac.uk](https://www.virustotal.com/gui/domain/ms-adfs02.northernart.ac.uk), [ms-adfs02.northernart.ac.uk](https://www.virustotal.com/gui/domain/ms-adfs02.northernart.ac.uk), [msoid.ccad.ac.uk](https://www.virustotal.com/gui/domain/msoid.ccad.ac.uk)) and internal administrative infrastructure (e.g., [firewall.northernart.ac.uk](https://www.virustotal.com/gui/domain/firewall.northernart.ac.uk), [radius.northernart.ac.uk](https://www.virustotal.com/gui/domain/radius.northernart.ac.uk), [foldr.northernart.ac.uk](https://www.virustotal.com/gui/domain/foldr.northernart.ac.uk)) are publicly discoverable, posing inherent risk for credential harvesting, brute-force campaigns, and vulnerability exploitation by Initial Access Brokers (IABs).

---

## II. Threat Actors and Campaigns

### Threat Actor Attribution
Based on current GTI telemetry, **no specific Advanced Persistent Threat (APT) groups, threat actors, or active malicious campaigns** have been tied to [ccad.ac.uk](https://www.virustotal.com/gui/domain/ccad.ac.uk) or [northernart.ac.uk](https://www.virustotal.com/gui/domain/northernart.ac.uk).

### Operational Context & Threat Landscape Analysis
Although no active campaign is explicitly identified in the dataset, higher education institutions in the UK and broader Western regions are heavily targeted by financially motivated ransomware entities (e.g., LockBit, BlackCat/ALPHV variants) and Initial Access Brokers (IABs). 

Threat actors frequently scan external assets for:
* **ADFS & OAuth Endpoint Abuse**: Publicly exposed identity endpoints such as [ms-adfs01.northernart.ac.uk](https://www.virustotal.com/gui/domain/ms-adfs01.northernart.ac.uk) and [msoid.ccad.ac.uk](https://www.virustotal.com/gui/domain/msoid.ccad.ac.uk) are primary targets for password spraying, adversary-in-the-middle (AiTM) phishing kits (e.g., Evilginx2), and token stealing.
* **VPN/Perimeter Appliance Exploitation**: Domains such as [firewall.northernart.ac.uk](https://www.virustotal.com/gui/domain/firewall.northernart.ac.uk) and [radius.northernart.ac.uk](https://www.virustotal.com/gui/domain/radius.northernart.ac.uk) present zero-day or N-day vulnerability exposure vectors if perimeter patching lags behind disclosure timelines.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Perimeter Hardening & Zero-Trust Segmentation**:
   * Immediately audit and restrict public access to network perimeter nodes such as [firewall.northernart.ac.uk](https://www.virustotal.com/gui/domain/firewall.northernart.ac.uk) and remote authentication portals like [radius.northernart.ac.uk](https://www.virustotal.com/gui/domain/radius.northernart.ac.uk). Access to these management interfaces should require Zero Trust Network Access (ZTNA) or IP-restricted administrative VPNs.
2. **Identity Authentication Security**:
   * Enforce phishing-resistant Multi-Factor Authentication (FIDO2 / WebAuthn) across Active Directory Federation Services ([ms-adfs01.northernart.ac.uk](https://www.virustotal.com/gui/domain/ms-adfs01.northernart.ac.uk), [ms-adfs02.northernart.ac.uk](https://www.virustotal.com/gui/domain/ms-adfs02.northernart.ac.uk)) and learning management systems such as [http://moodle.northernart.ac.uk/](https://www.virustotal.com/gui/url/b0989aaf4f60c8d11369f21e6a431d18f209f9168b473bc8d3797eed21daa442).
3. **Staging Environment Cleanup**:
   * Review and decommission unneeded test subdomains (e.g., [testing.ccad.ac.uk](https://www.virustotal.com/gui/domain/testing.ccad.ac.uk), [ananketest.ccad.ac.uk](https://www.virustotal.com/gui/domain/ananketest.ccad.ac.uk), [test.northernart.ac.uk](https://www.virustotal.com/gui/domain/test.northernart.ac.uk)) to prevent sub-domain takeover or unmonitored development asset exposure.
4. **Legacy Domain Management**:
   * Ensure legacy domain [ccad.ac.uk](https://www.virustotal.com/gui/domain/ccad.ac.uk) DNS records are tightly configured with strict SPF, DKIM, and DMARC (`p=reject`) policies to prevent threat actors from spoofing legacy institutional identity.

### Proactive Threat Hunting YARA Rule
To proactively monitor web telemetry and incoming HTTP artifacts for potential credential harvesting or phishing attempts impersonating these academic login portals, use the following YARA rule:

```yara
rule Academic_Credential_Harvesting_Phish_Hunt {
    meta:
        description = "Detects credential harvesting and spoofing artifacts targeting academic identity portals"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
    strings:
        $id1 = "adfs/ls" ascii wide nocase
        $id2 = "moodle_login" ascii wide nocase
        $id3 = "northernart" ascii wide nocase
        $id4 = "ccad.ac.uk" ascii wide nocase
        $phish1 = "type=\"password\"" ascii wide nocase
        $phish2 = "action=\"http" ascii wide nocase
        $phish3 = "document.location.href" ascii wide nocase
    condition:
        2 of ($id*) and 2 of ($phish*)
}
```

### Infrastructure Monitoring & Blocklist Candidates
Although these IP addresses are clean in current GTI reports, historical associations warrant continuous logging and security monitoring in SIEM/EDR solutions for egress traffic:

* **[92.205.166.193](https://www.virustotal.com/gui/ip-address/92.205.166.193)** *(Active resolution for [northernart.ac.uk](https://www.virustotal.com/gui/domain/northernart.ac.uk) as of July 2023)*
* **[87.247.245.216](https://www.virustotal.com/gui/ip-address/87.247.245.216)** *(Historical resolution for [northernart.ac.uk](https://www.virustotal.com/gui/domain/northernart.ac.uk), July 2020)*
* **[185.119.173.39](https://www.virustotal.com/gui/ip-address/185.119.173.39)** *(Historical resolution for [northernart.ac.uk](https://www.virustotal.com/gui/domain/northernart.ac.uk), Nov 2019)*
* **[162.144.21.47](https://www.virustotal.com/gui/ip-address/162.144.21.47)** *(Shared historical hosting IP between [ccad.ac.uk](https://www.virustotal.com/gui/domain/ccad.ac.uk) and [northernart.ac.uk](https://www.virustotal.com/gui/domain/northernart.ac.uk))*
* **[195.195.214.26](https://www.virustotal.com/gui/ip-address/195.195.214.26)** *(Historical IP for [ccad.ac.uk](https://www.virustotal.com/gui/domain/ccad.ac.uk), Sept 2020)*
* **[195.195.214.4](https://www.virustotal.com/gui/ip-address/195.195.214.4)** *(Historical IP for [ccad.ac.uk](https://www.virustotal.com/gui/domain/ccad.ac.uk), Feb 2014)*

---

## IV. Key Threats Identified

No executable malicious files or high-severity payload hashes were present in the analyzed dataset. Threat categorization is structured below based on **Attack Surface Exposure & Structural Security Risks**:

```
+-------------------------------------------------------------------------+
|                       EXPOSURE SEVERITY MATRIX                          |
+--------------------------+----------------------------------------------+
| CRITICAL / HIGH SEVERITY | Zero active malicious payloads identified     |
+--------------------------+----------------------------------------------+
| MEDIUM SEVERITY          | Identity Provider & Auth Exposure            |
|                          | System Management & Perimeter Appliance Exposure|
+--------------------------+----------------------------------------------+
| LOW / INFORMATIONAL      | Testing Subdomains & Legacy Redirects        |
+--------------------------+----------------------------------------------+
```

### Medium Severity Risks: Identity & Infrastructure Exposure

1. **Exposed Authentication & Federation Infrastructure**:
   * **Subdomains**: [ms-adfs01.northernart.ac.uk](https://www.virustotal.com/gui/domain/ms-adfs01.northernart.ac.uk), [ms-adfs02.northernart.ac.uk](https://www.virustotal.com/gui/domain/ms-adfs02.northernart.ac.uk), [msoid.ccad.ac.uk](https://www.virustotal.com/gui/domain/msoid.ccad.ac.uk), [radius.northernart.ac.uk](https://www.virustotal.com/gui/domain/radius.northernart.ac.uk)
   * **Risk Profile**: Exposed ADFS identity nodes allow attackers to footprint domain federations, conduct password spraying attacks, or stage AiTM phishing pages designed to intercept user session cookies.

2. **Perimeter Appliance & Remote Management Exposure**:
   * **Subdomains**: [firewall.northernart.ac.uk](https://www.virustotal.com/gui/domain/firewall.northernart.ac.uk), [foldr.northernart.ac.uk](https://www.virustotal.com/gui/domain/foldr.northernart.ac.uk), [helpdesk.northernart.ac.uk](https://www.virustotal.com/gui/domain/helpdesk.northernart.ac.uk), [promonitor.northernart.ac.uk](https://www.virustotal.com/gui/domain/promonitor.northernart.ac.uk)
   * **Risk Profile**: Direct exposure of firewall web interfaces and file management systems (`foldr`) broadens the vulnerability surface, enabling potential initial access if web management software contains unpatched remote code execution (RCE) vulnerabilities.

3. **Enterprise Enrollment Portals**:
   * **Subdomains**: [enterpriseenrollment.ccad.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.ccad.ac.uk), [enterpriseregistration.ccad.ac.uk](https://www.virustotal.com/gui/domain/enterpriseregistration.ccad.ac.uk), [http://enrolment.northernart.ac.uk/](https://www.virustotal.com/gui/url/e1e467e25b983286481da085dc66248519a49f8c947a35575fd4a30da8920f7b)
   * **Risk Profile**: Mobile Device Management (MDM) auto-enrollment endpoints can be abused during post-compromise asset registration steps if device onboarding policies are weak.

---

## V. Undetected/Benign Observations

All inspected domains and web endpoints returned completely benign vendor scores. Below is the granular breakdown of all validated benign infrastructure.

### 1. Primary Target Domains
* [ccad.ac.uk](https://www.virustotal.com/gui/domain/ccad.ac.uk) (Verdict: 0/91 Malicious | Assessment: UNDETECTED)
* [northernart.ac.uk](https://www.virustotal.com/gui/domain/northernart.ac.uk) (Verdict: 0/91 Malicious | Assessment: UNDETECTED)

### 2. Contacted / Associated Web Endpoints
The following web resources were analyzed and confirmed clear of malicious indicators:
* [http://ccad.ac.uk/](https://www.virustotal.com/gui/url/f9793db54ede9318b8a613383f8d38a7b7d5b9b3104b8a5e642e5aefe7849245) *(Verdict: 0/93)*
* [https://ccad.ac.uk/](https://www.virustotal.com/gui/url/7e61185364e465991fdfdc7d62ae14cd467a0cd5c64239746027797c3f5f8ffb) *(Verdict: 0/93)*
* [https://northernart.ac.uk/](https://www.virustotal.com/gui/url/cacae0d459dca65cb9d07c1048e5f78c6ac9d37b9295661773d30014abdef302) *(Verdict: 0/92)*
* [http://northernart.ac.uk/](https://www.virustotal.com/gui/url/511d5650a8a371722e5f9de2b0b78d2e681a0bc64e0d2591ca852003c549f0fb) *(Verdict: 0/92)*
* [https://northernart.ac.uk/ba-hons-model-making-props/](https://www.virustotal.com/gui/url/bcff0aa123806ab65bc4792217799f50cb025c6f5b2002334336bf72cf0f6703) *(Verdict: 0/98)*
* [http://moodle.northernart.ac.uk/](https://www.virustotal.com/gui/url/b0989aaf4f60c8d11369f21e6a431d18f209f9168b473bc8d3797eed21daa442) *(Verdict: 0/97)*
* [http://enrolment.northernart.ac.uk/](https://www.virustotal.com/gui/url/e1e467e25b983286481da085dc66248519a49f8c947a35575fd4a30da8920f7b) *(Verdict: 0/97)*
* [https://northernart.ac.uk/study-with-us/middlesbrough-campus/a-level-ual-diploma-access-hnd-courses/](https://www.virustotal.com/gui/url/71757d6370ca149f400631205812dc4fcaf6710bbff38af7f62e70999c9454df) *(Verdict: 0/96)*
* [https://northernart.ac.uk/maria-crocker/](https://www.virustotal.com/gui/url/2bfa89105be1abb4ce48fbd47021899b5a84ac74e00c333715b9b6c35aa4fe7d) *(Verdict: 0/96)*
* [https://northernart.ac.uk/ba-hons-acting-stage-screen-2/](https://www.virustotal.com/gui/url/e38a88460cb4487a8f5c96805c043dacc67cb3602518da7e500b9527cc14c463) *(Verdict: 0/96)*
* [https://northernart.ac.uk/?p=32984](https://www.virustotal.com/gui/url/d5d625b2a8b33a9dea74daebfcf27336eb2307f1265c321a4bdc0a37d9fec0a7) *(Verdict: 0/95)*
* [https://northernart.ac.uk/our-neighbours-the-northern-studios-welcomes-industry-figures-for-formal-opening/](https://www.virustotal.com/gui/url/93f83bd50c5fb7269933f3c61f331462a34c4293f60d3344c0cd47d1d1623a8f) *(Verdict: 0/91)*
* [https://northernart.ac.uk/study-with-us/hartlepool-campus/why-study-at-our-hartlepool-campus/](https://www.virustotal.com/gui/url/67c77179ac9320f7f7c93d92dd02e428f4bf5799d3f04ddd575cba92fecbab85) *(Verdict: 0/90)*
* [https://northernart.ac.uk/masters-degrees/](https://www.virustotal.com/gui/url/f153e0ae0c210e2684037580a62f8ed519aa471f5255ec872cb0fa5306264f2f) *(Verdict: 0/90)*
* [https://northernart.ac.uk/studentlife/](https://www.virustotal.com/gui/url/58f997cacf4101e339f351ae7bbca5a0d06bbd03e245d80886a2708a88bc8f21) *(Verdict: 0/90)*
* [https://northernart.ac.uk/study-with-us/middlesbrough-campus/](https://www.virustotal.com/gui/url/1dca29efd1bf73dafcb02c8592e9c36e2f678e4456f111ddacdc6a1dc267c627) *(Verdict: 0/90)*
* [https://northernart.ac.uk/study-with-us/middlesbrough-campus/why-study-at-our-middlesbrough-campus/the-northern-school-of-art-middlesbrough-new-campus/](https://www.virustotal.com/gui/url/be1d54114047182b4fcffedc4e1e5e6a25d8acf27131f6a8643a6887ae2fb021) *(Verdict: 0/90)*

### 3. Enumerated Subdomains
The following subdomains represent legitimate institutional infrastructure (academic course platforms, VoIP SIP services, IT services, SharePoint portals):

* **[ccad.ac.uk](https://www.virustotal.com/gui/domain/ccad.ac.uk) Infrastructure**:
  * [htm.ccad.ac.uk](https://www.virustotal.com/gui/domain/htm.ccad.ac.uk)
  * [earth.ccad.ac.uk](https://www.virustotal.com/gui/domain/earth.ccad.ac.uk)
  * [ananketest.ccad.ac.uk](https://www.virustotal.com/gui/domain/ananketest.ccad.ac.uk)
  * [it.ccad.ac.uk](https://www.virustotal.com/gui/domain/it.ccad.ac.uk)
  * [msoid.ccad.ac.uk](https://www.virustotal.com/gui/domain/msoid.ccad.ac.uk)
  * [upload.ccad.ac.uk](https://www.virustotal.com/gui/domain/upload.ccad.ac.uk)
  * [tracking.ccad.ac.uk](https://www.virustotal.com/gui/domain/tracking.ccad.ac.uk)
  * [jupiter.ccad.ac.uk](https://www.virustotal.com/gui/domain/jupiter.ccad.ac.uk)
  * [sip.ccad.ac.uk](https://www.virustotal.com/gui/domain/sip.ccad.ac.uk)
  * [sharepoint.ccad.ac.uk](https://www.virustotal.com/gui/domain/sharepoint.ccad.ac.uk)
  * [enterpriseenrollment.ccad.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.ccad.ac.uk)
  * [enterpriseregistration.ccad.ac.uk](https://www.virustotal.com/gui/domain/enterpriseregistration.ccad.ac.uk)
  * [policies.ccad.ac.uk](https://www.virustotal.com/gui/domain/policies.ccad.ac.uk)
  * [testing.ccad.ac.uk](https://www.virustotal.com/gui/domain/testing.ccad.ac.uk)
  * [shortcourse.ccad.ac.uk](https://www.virustotal.com/gui/domain/shortcourse.ccad.ac.uk)

* **[northernart.ac.uk](https://www.virustotal.com/gui/domain/northernart.ac.uk) Infrastructure**:
  * [awards.northernart.ac.uk](https://www.virustotal.com/gui/domain/awards.northernart.ac.uk)
  * [ms-adfs02.northernart.ac.uk](https://www.virustotal.com/gui/domain/ms-adfs02.northernart.ac.uk)
  * [foldr.northernart.ac.uk](https://www.virustotal.com/gui/domain/foldr.northernart.ac.uk)
  * [enrolment.northernart.ac.uk](https://www.virustotal.com/gui/domain/enrolment.northernart.ac.uk)
  * [radius.northernart.ac.uk](https://www.virustotal.com/gui/domain/radius.northernart.ac.uk)
  * [uc1.northernart.ac.uk](https://www.virustotal.com/gui/domain/uc1.northernart.ac.uk)
  * [ms-adfs01.northernart.ac.uk](https://www.virustotal.com/gui/domain/ms-adfs01.northernart.ac.uk)
  * [helpdesk.northernart.ac.uk](https://www.virustotal.com/gui/domain/helpdesk.northernart.ac.uk)
  * [sip.northernart.ac.uk](https://www.virustotal.com/gui/domain/sip.northernart.ac.uk)
  * [test.northernart.ac.uk](https://www.virustotal.com/gui/domain/test.northernart.ac.uk)
  * [firewall.northernart.ac.uk](https://www.virustotal.com/gui/domain/firewall.northernart.ac.uk)
  * [galatea.northernart.ac.uk](https://www.virustotal.com/gui/domain/galatea.northernart.ac.uk)
  * [ananke.northernart.ac.uk](https://www.virustotal.com/gui/domain/ananke.northernart.ac.uk)
  * [promonitor.northernart.ac.uk](https://www.virustotal.com/gui/domain/promonitor.northernart.ac.uk)

### Analyst Conclusion
While the current risk vector for active malware infection is **NONE**, security management should focus on limiting external footprint discoverability for sensitive administrative and identity subdomains to maintain an optimal security posture.

---

## Target (DOMAIN): [ccad.ac.uk](https://www.virustotal.com/gui/domain/ccad.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://ccad.ac.uk/](https://www.virustotal.com/gui/url/f9793db54ede9318b8a613383f8d38a7b7d5b9b3104b8a5e642e5aefe7849245) *(Verdict: 0/93 malicious)*
  - [https://ccad.ac.uk/](https://www.virustotal.com/gui/url/7e61185364e465991fdfdc7d62ae14cd467a0cd5c64239746027797c3f5f8ffb) *(Verdict: 0/93 malicious)*
- **IP / Domain Resolutions**:
  - [195.195.214.26](https://www.virustotal.com/gui/ip-address/195.195.214.26) *(Date: 2020-09-15)*
  - [162.144.21.47](https://www.virustotal.com/gui/ip-address/162.144.21.47) *(Date: 2019-08-16)*
  - [195.195.214.4](https://www.virustotal.com/gui/ip-address/195.195.214.4) *(Date: 2014-02-26)*
- **Subdomains**:
  - [htm.ccad.ac.uk](https://www.virustotal.com/gui/domain/htm.ccad.ac.uk)
  - [earth.ccad.ac.uk](https://www.virustotal.com/gui/domain/earth.ccad.ac.uk)
  - [ananketest.ccad.ac.uk](https://www.virustotal.com/gui/domain/ananketest.ccad.ac.uk)
  - [it.ccad.ac.uk](https://www.virustotal.com/gui/domain/it.ccad.ac.uk)
  - [msoid.ccad.ac.uk](https://www.virustotal.com/gui/domain/msoid.ccad.ac.uk)
  - [upload.ccad.ac.uk](https://www.virustotal.com/gui/domain/upload.ccad.ac.uk)
  - [tracking.ccad.ac.uk](https://www.virustotal.com/gui/domain/tracking.ccad.ac.uk)
  - [jupiter.ccad.ac.uk](https://www.virustotal.com/gui/domain/jupiter.ccad.ac.uk)
  - [sip.ccad.ac.uk](https://www.virustotal.com/gui/domain/sip.ccad.ac.uk)
  - [sharepoint.ccad.ac.uk](https://www.virustotal.com/gui/domain/sharepoint.ccad.ac.uk)
  - [enterpriseenrollment.ccad.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.ccad.ac.uk)
  - [enterpriseregistration.ccad.ac.uk](https://www.virustotal.com/gui/domain/enterpriseregistration.ccad.ac.uk)
  - [policies.ccad.ac.uk](https://www.virustotal.com/gui/domain/policies.ccad.ac.uk)
  - [testing.ccad.ac.uk](https://www.virustotal.com/gui/domain/testing.ccad.ac.uk)
  - [shortcourse.ccad.ac.uk](https://www.virustotal.com/gui/domain/shortcourse.ccad.ac.uk)
---
## Target (DOMAIN): [northernart.ac.uk](https://www.virustotal.com/gui/domain/northernart.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://northernart.ac.uk/](https://www.virustotal.com/gui/url/cacae0d459dca65cb9d07c1048e5f78c6ac9d37b9295661773d30014abdef302) *(Verdict: 0/92 malicious)*
  - [http://northernart.ac.uk/](https://www.virustotal.com/gui/url/511d5650a8a371722e5f9de2b0b78d2e681a0bc64e0d2591ca852003c549f0fb) *(Verdict: 0/92 malicious)*
  - [https://northernart.ac.uk/ba-hons-model-making-props/](https://www.virustotal.com/gui/url/bcff0aa123806ab65bc4792217799f50cb025c6f5b2002334336bf72cf0f6703) *(Verdict: 0/98 malicious)*
  - [http://moodle.northernart.ac.uk/](https://www.virustotal.com/gui/url/b0989aaf4f60c8d11369f21e6a431d18f209f9168b473bc8d3797eed21daa442) *(Verdict: 0/97 malicious)*
  - [http://enrolment.northernart.ac.uk/](https://www.virustotal.com/gui/url/e1e467e25b983286481da085dc66248519a49f8c947a35575fd4a30da8920f7b) *(Verdict: 0/97 malicious)*
  - [https://northernart.ac.uk/study-with-us/middlesbrough-campus/a-level-ual-diploma-access-hnd-courses/](https://www.virustotal.com/gui/url/71757d6370ca149f400631205812dc4fcaf6710bbff38af7f62e70999c9454df) *(Verdict: 0/96 malicious)*
  - [https://northernart.ac.uk/maria-crocker/](https://www.virustotal.com/gui/url/2bfa89105be1abb4ce48fbd47021899b5a84ac74e00c333715b9b6c35aa4fe7d) *(Verdict: 0/96 malicious)*
  - [https://northernart.ac.uk/ba-hons-acting-stage-screen-2/](https://www.virustotal.com/gui/url/e38a88460cb4487a8f5c96805c043dacc67cb3602518da7e500b9527cc14c463) *(Verdict: 0/96 malicious)*
  - [https://northernart.ac.uk/?p=32984](https://www.virustotal.com/gui/url/d5d625b2a8b33a9dea74daebfcf27336eb2307f1265c321a4bdc0a37d9fec0a7) *(Verdict: 0/95 malicious)*
  - [https://northernart.ac.uk/our-neighbours-the-northern-studios-welcomes-industry-figures-for-formal-opening/](https://www.virustotal.com/gui/url/93f83bd50c5fb7269933f3c61f331462a34c4293f60d3344c0cd47d1d1623a8f) *(Verdict: 0/91 malicious)*
  - [https://northernart.ac.uk/study-with-us/hartlepool-campus/why-study-at-our-hartlepool-campus/](https://www.virustotal.com/gui/url/67c77179ac9320f7f7c93d92dd02e428f4bf5799d3f04ddd575cba92fecbab85) *(Verdict: 0/90 malicious)*
  - [https://northernart.ac.uk/masters-degrees/](https://www.virustotal.com/gui/url/f153e0ae0c210e2684037580a62f8ed519aa471f5255ec872cb0fa5306264f2f) *(Verdict: 0/90 malicious)*
  - [https://northernart.ac.uk/studentlife/](https://www.virustotal.com/gui/url/58f997cacf4101e339f351ae7bbca5a0d06bbd03e245d80886a2708a88bc8f21) *(Verdict: 0/90 malicious)*
  - [https://northernart.ac.uk/study-with-us/middlesbrough-campus/](https://www.virustotal.com/gui/url/1dca29efd1bf73dafcb02c8592e9c36e2f678e4456f111ddacdc6a1dc267c627) *(Verdict: 0/90 malicious)*
  - [https://northernart.ac.uk/study-with-us/middlesbrough-campus/why-study-at-our-middlesbrough-campus/the-northern-school-of-art-middlesbrough-new-campus/](https://www.virustotal.com/gui/url/be1d54114047182b4fcffedc4e1e5e6a25d8acf27131f6a8643a6887ae2fb021) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [92.205.166.193](https://www.virustotal.com/gui/ip-address/92.205.166.193) *(Date: 2023-07-23)*
  - [87.247.245.216](https://www.virustotal.com/gui/ip-address/87.247.245.216) *(Date: 2020-07-13)*
  - [185.119.173.39](https://www.virustotal.com/gui/ip-address/185.119.173.39) *(Date: 2019-11-12)*
  - [162.144.21.47](https://www.virustotal.com/gui/ip-address/162.144.21.47) *(Date: 2018-08-15)*
- **Subdomains**:
  - [awards.northernart.ac.uk](https://www.virustotal.com/gui/domain/awards.northernart.ac.uk)
  - [ms-adfs02.northernart.ac.uk](https://www.virustotal.com/gui/domain/ms-adfs02.northernart.ac.uk)
  - [foldr.northernart.ac.uk](https://www.virustotal.com/gui/domain/foldr.northernart.ac.uk)
  - [northernart.ac.uk](https://www.virustotal.com/gui/domain/northernart.ac.uk)
  - [enrolment.northernart.ac.uk](https://www.virustotal.com/gui/domain/enrolment.northernart.ac.uk)
  - [radius.northernart.ac.uk](https://www.virustotal.com/gui/domain/radius.northernart.ac.uk)
  - [uc1.northernart.ac.uk](https://www.virustotal.com/gui/domain/uc1.northernart.ac.uk)
  - [ms-adfs01.northernart.ac.uk](https://www.virustotal.com/gui/domain/ms-adfs01.northernart.ac.uk)
  - [helpdesk.northernart.ac.uk](https://www.virustotal.com/gui/domain/helpdesk.northernart.ac.uk)
  - [sip.northernart.ac.uk](https://www.virustotal.com/gui/domain/sip.northernart.ac.uk)
  - [test.northernart.ac.uk](https://www.virustotal.com/gui/domain/test.northernart.ac.uk)
  - [firewall.northernart.ac.uk](https://www.virustotal.com/gui/domain/firewall.northernart.ac.uk)
  - [galatea.northernart.ac.uk](https://www.virustotal.com/gui/domain/galatea.northernart.ac.uk)
  - [ananke.northernart.ac.uk](https://www.virustotal.com/gui/domain/ananke.northernart.ac.uk)
  - [promonitor.northernart.ac.uk](https://www.virustotal.com/gui/domain/promonitor.northernart.ac.uk)
---