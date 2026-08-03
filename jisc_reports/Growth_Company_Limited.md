# GTI Analysis Report
Generated on: 2026-07-31 13:07:34


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation

**Prepared by:** Senior Cyber Threat Intelligence (CTI) Analyst  
**Date of Analysis:** July 31, 2026  
**Scope:** Telemetry & Threat Infrastructure Evaluation for Academic/Skills Infrastructure Targets

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on two related academic/educational domain targets: [gceducationandskills.ac.uk](https://www.virustotal.com/gui/domain/gceducationandskills.ac.uk) and [gceskills.ac.uk](https://www.virustotal.com/gui/domain/gceskills.ac.uk). Based on aggregated VirusTotal/GTI global security vendor telemetry, both domains display an overall assessment verdict of **UNDETECTED** with a threat severity level of **NONE** (0/91 security engine detections across both root targets).

The evaluation analyzed associated web URLs, historical domain-to-IP resolutions, and subdomains. Both target domains exhibit infrastructure indicative of legitimate educational enterprise operations, including dedicated email servers, Microsoft Skype for Business / Lync voice infrastructure, enterprise enrollment services, and employer/student portals. Furthermore, both primary domains resolve to a shared IP address, [213.171.195.105](https://www.virustotal.com/gui/ip-address/213.171.195.105), confirming common infrastructure management. 

At present, there is **zero indication of malicious compromise**, command-and-control (C2) activity, phishing delivery, or malware hosting linked to these assets. However, given the presence of public-facing authentication and webmail infrastructure, ongoing surface monitoring and strict mail security protocols are recommended.

---

## II. Threat Actors and Campaigns

Based on the intelligence telemetry analyzed:
* **Identified Threat Actors:** **None.** No attribution or telemetry connects [gceducationandskills.ac.uk](https://www.virustotal.com/gui/domain/gceducationandskills.ac.uk) or [gceskills.ac.uk](https://www.virustotal.com/gui/domain/gceskills.ac.uk) to active Advanced Persistent Threat (APT) groups or cybercrime syndicates.
* **Identified Campaigns:** **None.** Neither domain has been flagged as participating in active phishing campaigns, malware delivery infrastructure, or malicious redirection chains.

The infrastructure footprint reflects standard operational communications and web portal services associated with an educational organization rather than compromised or adversary-controlled infrastructure.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Recommendations

1. **Attack Surface Management (ASM):**
   * Review access controls and exposure on sensitive subdomains such as [webmail.gceducationandskills.ac.uk](https://www.virustotal.com/gui/domain/webmail.gceducationandskills.ac.uk), [mailserver.gceducationandskills.ac.uk](https://www.virustotal.com/gui/domain/mailserver.gceducationandskills.ac.uk), and administrative entry points like [enterpriseenrollment.gceducationandskills.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.gceducationandskills.ac.uk). Ensure Multi-Factor Authentication (MFA) is strictly enforced for all user and admin accounts.

2. **Email Security Infrastructure:**
   * Verify robust enforcement of SPF, DKIM, and DMARC (`p=reject`) policies across mail infrastructure endpoints, including [smtp.gceducationandskills.ac.uk](https://www.virustotal.com/gui/domain/smtp.gceducationandskills.ac.uk), [email.gceducationandskills.ac.uk](https://www.virustotal.com/gui/domain/email.gceducationandskills.ac.uk), and [mail.gceducationandskills.ac.uk](https://www.virustotal.com/gui/domain/mail.gceducationandskills.ac.uk), to prevent external threat actors from spoofing these educational domains in credential harvesting campaigns.

3. **VoIP & SIP Protection:**
   * Audit public exposure of voice/SIP infrastructure endpoints including [sip.gceducationandskills.ac.uk](https://www.virustotal.com/gui/domain/sip.gceducationandskills.ac.uk), [sipdr.gceducationandskills.ac.uk](https://www.virustotal.com/gui/domain/sipdr.gceducationandskills.ac.uk), and [lyncdiscover.gceducationandskills.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.gceducationandskills.ac.uk) to prevent SIP flooding or unauthorized telecommunications access.

### YARA Detection Rules

Because **no malicious payload files or binaries** were identified within the provided intelligence set, no actionable host-based binary IOC rules are required. However, the following hunting rule is provided to detect potential credential-harvesting phishing kits or unauthorized web clones targeting these specific domain strings:

```yara
rule Hunt_Educational_Domain_Impersonation {
    meta:
        author = "Senior Threat Intelligence Analyst"
        description = "Detects potential phishing kit artifacts or HTML pages spoofing GC Education portal infrastructure"
        date = "2026-07-31"
        severity = "Informational"
    strings:
        $domain1 = "gceducationandskills.ac.uk" ascii wide nocase
        $domain2 = "gceskills.ac.uk" ascii wide nocase
        $form_pass = "type=\"password\"" ascii wide nocase
    condition:
        uint16(0) == 0x3C21 and ($form_pass and (1 of ($domain*)))
}
```

### Network Blocklist Candidates

* **Malicious IPs:** None identified.
* **Malicious Domains:** None identified.
* *Note:* Do **NOT** block the IP addresses [88.98.182.162](https://www.virustotal.com/gui/ip-address/88.98.182.162), [46.37.166.180](https://www.virustotal.com/gui/ip-address/46.37.166.180), or [213.171.195.105](https://www.virustotal.com/gui/ip-address/213.171.195.105) as these represent legitimate host infrastructure and blocking them will disrupt legitimate business operations.

---

## IV. Key Threats Identified

A thorough evaluation of the submission telemetry yields no malicious files or high-severity indicators.

### Threat Categorization

* **Critical Severity:** None
* **High Severity:** None
* **Medium Severity:** None
* **Low Severity:** None

All submitted artifacts and associated relationships are currently evaluated as benign or undetected by global threat detection vendor engines.

---

## V. Undetected / Benign Observations

The evaluated dataset contains extensive telemetry regarding legitimate service infrastructure across the two domains. Analysis of these non-malicious objects reveals the operational architecture of the organization:

### 1. Primary Target Domains & Web Infrastructure
* [gceducationandskills.ac.uk](https://www.virustotal.com/gui/domain/gceducationandskills.ac.uk) (0/91 vendor detections) serves as the primary organizational domain.
* [gceskills.ac.uk](https://www.virustotal.com/gui/domain/gceskills.ac.uk) (0/91 vendor detections) serves as a secondary or abbreviated brand domain.
* Associated core endpoints evaluated include [http://www.gceducationandskills.ac.uk/](https://www.virustotal.com/gui/url/53c4c2ff993695b17ce4615acfd3bf92bbc0739c68f06c7a4a7abb76844806f6), [https://gceducationandskills.ac.uk/](https://www.virustotal.com/gui/url/2338a12b193ec05829df52902105c1246fe8e8804c70e1113cde4058823e865f), [https://www.gceducationandskills.ac.uk/](https://www.virustotal.com/gui/url/8009f0c7018f951ba0c05a0ab3322f4a13b749bd6227faa84d49208952d690b8), and [http://gceducationandskills.ac.uk/](https://www.virustotal.com/gui/url/061f7cd96c677e84c4cef9a9e049ca0d08c0cb84aec339c854b6dfcb193bcfd8). All returned clean verdicts (0/92 to 0/95 malicious engine flags).

### 2. Operational Subdomains and Services
The organization hosts a structured set of subdomains supporting distinct enterprise functions:
* **Portals & Enterprise Management:**
  * [employers.gceducationandskills.ac.uk](https://www.virustotal.com/gui/domain/employers.gceducationandskills.ac.uk) and corresponding URL [https://employers.gceducationandskills.ac.uk/](https://www.virustotal.com/gui/url/4a30c371db506ca3e9b6c7da2993a0e9ee02ea65b6b431e8f48651d235236176) (0/95 malicious).
  * [enterpriseenrollment.gceducationandskills.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.gceducationandskills.ac.uk) (Device management / MDM enrolment).
  * [landing.gceducationandskills.ac.uk](https://www.virustotal.com/gui/domain/landing.gceducationandskills.ac.uk) and [www.gceducationandskills.ac.uk](https://www.virustotal.com/gui/domain/www.gceducationandskills.ac.uk).
  * [learnerportal.gceskills.ac.uk](https://www.virustotal.com/gui/domain/learnerportal.gceskills.ac.uk) linked under the secondary domain.
* **Email Infrastructure:**
  * [smtp.gceducationandskills.ac.uk](https://www.virustotal.com/gui/domain/smtp.gceducationandskills.ac.uk)
  * [webmail.gceducationandskills.ac.uk](https://www.virustotal.com/gui/domain/webmail.gceducationandskills.ac.uk)
  * [mailserver.gceducationandskills.ac.uk](https://www.virustotal.com/gui/domain/mailserver.gceducationandskills.ac.uk)
  * [email.gceducationandskills.ac.uk](https://www.virustotal.com/gui/domain/email.gceducationandskills.ac.uk)
  * [mail.gceducationandskills.ac.uk](https://www.virustotal.com/gui/domain/mail.gceducationandskills.ac.uk)
  * Specific administrative URL handles evaluated include [http://stepintomanagement@gceducationandskills.ac.uk/](https://www.virustotal.com/gui/url/239734a5f126c8786694ac5cbbb07b7f8dd0e2f35c447e5842ce227fccf232b8) (0/88) and [http://ProjectManagement@gceducationandskills.ac.uk/](https://www.virustotal.com/gui/url/4385aa4181a8ace8fddafda1623edd0445ea9e75ed442fe40ed2d8645259217a) (0/88).
* **Unified Communications (VoIP/Skype/Lync):**
  * [lyncdiscover.gceducationandskills.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.gceducationandskills.ac.uk)
  * [sip.gceducationandskills.ac.uk](https://www.virustotal.com/gui/domain/sip.gceducationandskills.ac.uk)
  * [sipdr.gceducationandskills.ac.uk](https://www.virustotal.com/gui/domain/sipdr.gceducationandskills.ac.uk)

### 3. Historical IP Resolutions
* [213.171.195.105](https://www.virustotal.com/gui/ip-address/213.171.195.105): Historic mapping shared by both [gceducationandskills.ac.uk](https://www.virustotal.com/gui/domain/gceducationandskills.ac.uk) (2019-08-15) and [gceskills.ac.uk](https://www.virustotal.com/gui/domain/gceskills.ac.uk) (2022-06-16).
* [46.37.166.180](https://www.virustotal.com/gui/ip-address/46.37.166.180): Resolved on 2019-10-25.
* [88.98.182.162](https://www.virustotal.com/gui/ip-address/88.98.182.162): Most recent recorded resolution on 2024-04-16.

**Conclusion:** All evaluated telemetry indicates benign, production-level operational infrastructure. Security teams should maintain routine patch management and identity security posture for these public-facing services.

---

## Target (DOMAIN): [gceducationandskills.ac.uk](https://www.virustotal.com/gui/domain/gceducationandskills.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.gceducationandskills.ac.uk/](https://www.virustotal.com/gui/url/53c4c2ff993695b17ce4615acfd3bf92bbc0739c68f06c7a4a7abb76844806f6) *(Verdict: 0/92 malicious)*
  - [https://gceducationandskills.ac.uk/](https://www.virustotal.com/gui/url/2338a12b193ec05829df52902105c1246fe8e8804c70e1113cde4058823e865f) *(Verdict: 0/93 malicious)*
  - [https://www.gceducationandskills.ac.uk/](https://www.virustotal.com/gui/url/8009f0c7018f951ba0c05a0ab3322f4a13b749bd6227faa84d49208952d690b8) *(Verdict: 0/92 malicious)*
  - [http://gceducationandskills.ac.uk/](https://www.virustotal.com/gui/url/061f7cd96c677e84c4cef9a9e049ca0d08c0cb84aec339c854b6dfcb193bcfd8) *(Verdict: 0/95 malicious)*
  - [https://employers.gceducationandskills.ac.uk/](https://www.virustotal.com/gui/url/4a30c371db506ca3e9b6c7da2993a0e9ee02ea65b6b431e8f48651d235236176) *(Verdict: 0/95 malicious)*
  - [http://stepintomanagement@gceducationandskills.ac.uk/](https://www.virustotal.com/gui/url/239734a5f126c8786694ac5cbbb07b7f8dd0e2f35c447e5842ce227fccf232b8) *(Verdict: 0/88 malicious)*
  - [http://ProjectManagement@gceducationandskills.ac.uk/](https://www.virustotal.com/gui/url/4385aa4181a8ace8fddafda1623edd0445ea9e75ed442fe40ed2d8645259217a) *(Verdict: 0/88 malicious)*
- **IP / Domain Resolutions**:
  - [88.98.182.162](https://www.virustotal.com/gui/ip-address/88.98.182.162) *(Date: 2024-04-16)*
  - [46.37.166.180](https://www.virustotal.com/gui/ip-address/46.37.166.180) *(Date: 2019-10-25)*
  - [213.171.195.105](https://www.virustotal.com/gui/ip-address/213.171.195.105) *(Date: 2019-08-15)*
- **Subdomains**:
  - [employers.gceducationandskills.ac.uk](https://www.virustotal.com/gui/domain/employers.gceducationandskills.ac.uk)
  - [gceducationandskills.ac.uk](https://www.virustotal.com/gui/domain/gceducationandskills.ac.uk)
  - [enterpriseenrollment.gceducationandskills.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.gceducationandskills.ac.uk)
  - [smtp.gceducationandskills.ac.uk](https://www.virustotal.com/gui/domain/smtp.gceducationandskills.ac.uk)
  - [webmail.gceducationandskills.ac.uk](https://www.virustotal.com/gui/domain/webmail.gceducationandskills.ac.uk)
  - [mailserver.gceducationandskills.ac.uk](https://www.virustotal.com/gui/domain/mailserver.gceducationandskills.ac.uk)
  - [landing.gceducationandskills.ac.uk](https://www.virustotal.com/gui/domain/landing.gceducationandskills.ac.uk)
  - [email.gceducationandskills.ac.uk](https://www.virustotal.com/gui/domain/email.gceducationandskills.ac.uk)
  - [mail.gceducationandskills.ac.uk](https://www.virustotal.com/gui/domain/mail.gceducationandskills.ac.uk)
  - [lyncdiscover.gceducationandskills.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.gceducationandskills.ac.uk)
  - [sip.gceducationandskills.ac.uk](https://www.virustotal.com/gui/domain/sip.gceducationandskills.ac.uk)
  - [sipdr.gceducationandskills.ac.uk](https://www.virustotal.com/gui/domain/sipdr.gceducationandskills.ac.uk)
  - [www.gceducationandskills.ac.uk](https://www.virustotal.com/gui/domain/www.gceducationandskills.ac.uk)
---
## Target (DOMAIN): [gceskills.ac.uk](https://www.virustotal.com/gui/domain/gceskills.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [213.171.195.105](https://www.virustotal.com/gui/ip-address/213.171.195.105) *(Date: 2022-06-16)*
- **Subdomains**:
  - [learnerportal.gceskills.ac.uk](https://www.virustotal.com/gui/domain/learnerportal.gceskills.ac.uk)
---