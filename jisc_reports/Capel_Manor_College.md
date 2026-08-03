# GTI Analysis Report
Generated on: 2026-07-31 12:56:22


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence & Attack Surface Analysis

**Target Entity:** [capel.ac.uk](https://www.virustotal.com/gui/domain/capel.ac.uk)  
**Report Date:** 2026-07-31  
**Prepared by:** Senior Cyber Threat Intelligence (CTI) Analyst  

---

## I. Executive Summary

A comprehensive threat intelligence evaluation was conducted for the target educational domain [capel.ac.uk](https://www.virustotal.com/gui/domain/capel.ac.uk). Current aggregated vendor assessment metrics indicate a **NONE / BENIGN** severity posture, with **0 out of 91 security vendors** flagging the primary domain as malicious. 

An analysis of the domain's digital ecosystem reveals 15 identified subdomains, 9 associated URLs, and historic IP resolutions connecting to major cloud services and content delivery networks. Key functional infrastructure observed includes identity providers ([keycloak.capel.ac.uk](https://www.virustotal.com/gui/domain/keycloak.capel.ac.uk), [shibboleth.capel.ac.uk](https://www.virustotal.com/gui/domain/shibboleth.capel.ac.uk)), learning platforms ([https://moodle.capel.ac.uk/](https://www.virustotal.com/gui/url/4aca6e8318c098a3d3c63b7aba964a6715a48d540818297534d01795685ba655)), student management portals ([proportal.capel.ac.uk](https://www.virustotal.com/gui/domain/proportal.capel.ac.uk)), and direct network gateways ([directaccess.capel.ac.uk](https://www.virustotal.com/gui/domain/directaccess.capel.ac.uk), [gw.capel.ac.uk](https://www.virustotal.com/gui/domain/gw.capel.ac.uk)).

Although no active compromise or malicious artifacts are currently linked to this target, the high visibility of public Single Sign-On (SSO) gateways and remote connectivity portals presents a persistent exposure surface typical of higher education institutions, making them prime targets for credential harvesting, adversary-in-the-middle (AiTM) phishing, and unauthorized access attempts.

---

## II. Threat Actors and Campaigns

Based on the intelligence provided, **no explicit Threat Actors or active Threat Campaigns** are directly linked to [capel.ac.uk](https://www.virustotal.com/gui/domain/capel.ac.uk) or its sub-infrastructure at this time.

### Sector Threat Context
While no active attribution exists within this dataset, academic institutions utilizing public identity systems like [keycloak.capel.ac.uk](https://www.virustotal.com/gui/domain/keycloak.capel.ac.uk) and [shibboleth.capel.ac.uk](https://www.virustotal.com/gui/domain/shibboleth.capel.ac.uk) are routinely targeted by threat groups operating in the higher education space. Primary threat vectors in this threat landscape include:
*   **Initial Access Brokers (IABs):** Utilizing stolen Shibboleth and Keycloak credentials to establish persistence on academic networks for eventual ransomware deployment.
*   **AiTM Phishing Campaigns:** Deploying automated phishing reverse proxies (e.g., Evilginx) mimicking central identity systems to bypass traditional Multi-Factor Authentication (MFA).

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1.  **Identity Gateway Hardening:** Ensure that [keycloak.capel.ac.uk](https://www.virustotal.com/gui/domain/keycloak.capel.ac.uk) and [shibboleth.capel.ac.uk](https://www.virustotal.com/gui/domain/shibboleth.capel.ac.uk) strictly enforce FIDO2/WebAuthn phishing-resistant MFA to mitigate credential harvesting risks.
2.  **Access Management & Perimeter Control:** Restrict administrative access on perimeter nodes such as [directaccess.capel.ac.uk](https://www.virustotal.com/gui/domain/directaccess.capel.ac.uk) and [gw.capel.ac.uk](https://www.virustotal.com/gui/domain/gw.capel.ac.uk) through IP whitelisting or conditional access policies.
3.  **Proactive Brand & Domain Monitoring:** Continuously monitor for newly registered lookalike/typosquatted domains targeting [capel.ac.uk](https://www.virustotal.com/gui/domain/capel.ac.uk) designed to phish staff and students.

### Detection Rule (YARA)
The following YARA rule is drafted to detect suspicious HTML credential-harvesting kits that impersonate the institution’s identity provider endpoints ([keycloak.capel.ac.uk](https://www.virustotal.com/gui/domain/keycloak.capel.ac.uk) or [shibboleth.capel.ac.uk](https://www.virustotal.com/gui/domain/shibboleth.capel.ac.uk)):

```yara
rule Suspicious_Academic_Phishing_LandingPage
{
    meta:
        description = "Detects potential credential harvesting pages targeting Capel identity portals"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
    strings:
        $id1 = "keycloak.capel.ac.uk" ascii wide nocase
        $id2 = "shibboleth.capel.ac.uk" ascii wide nocase
        $id3 = "Capel Manor College" ascii wide nocase
        $form1 = "<input" ascii wide nocase
        $form2 = "type=\"password\"" ascii wide nocase
        $form3 = "action=" ascii wide nocase
    condition:
        any of ($id*) and all of ($form*)
}
```

### Network Monitoring Candidates
While no current IOCs mandate active blocking, security operations should baseline and monitor traffic associated with historical IP resolutions to ensure unauthorized infrastructure changes do not occur:
*   [199.60.103.103](https://www.virustotal.com/gui/ip-address/199.60.103.103) (Associated IP)
*   [162.159.135.42](https://www.virustotal.com/gui/ip-address/162.159.135.42) (Cloudflare infrastructure)
*   [35.246.17.50](https://www.virustotal.com/gui/ip-address/35.246.17.50) (GCP cloud hosting)

---

## IV. Key Threats Identified

No malicious binaries, malware samples, or active high-severity indicators were identified in the dataset for [capel.ac.uk](https://www.virustotal.com/gui/domain/capel.ac.uk).

### Risk Exposure Assessment by Severity
*   **CRITICAL SEVERITY:** None identified.
*   **HIGH SEVERITY:** None identified.
*   **MEDIUM SEVERITY (Perimeter Exposure Risks):**
    *   **SSO and Identity Endpoints:** Publicly reachable endpoints [keycloak.capel.ac.uk](https://www.virustotal.com/gui/domain/keycloak.capel.ac.uk) and [shibboleth.capel.ac.uk](https://www.virustotal.com/gui/domain/shibboleth.capel.ac.uk) increase surface exposure to automated password spraying attacks and brute-force campaigns.
    *   **Remote Access Infra:** Gateways [directaccess.capel.ac.uk](https://www.virustotal.com/gui/domain/directaccess.capel.ac.uk) and [gw.capel.ac.uk](https://www.virustotal.com/gui/domain/gw.capel.ac.uk) must be actively audited for unpatched vulnerabilities in remote access solutions.
*   **LOW SEVERITY:** Standard web resources and student services endpoints operating without security flags.

---

## V. Undetected/Benign Observations

All 15 subdomains, 9 associated URLs, and 3 IP addresses analyzed in this intelligence cycle were flagged as benign and undetected across security vendors. 

### Subdomain Categorization & Purpose
1.  **Identity & Authentication Systems:**
    *   [keycloak.capel.ac.uk](https://www.virustotal.com/gui/domain/keycloak.capel.ac.uk) - Single Sign-On / Identity Provider platform.
    *   [shibboleth.capel.ac.uk](https://www.virustotal.com/gui/domain/shibboleth.capel.ac.uk) - Federated Identity Management.
2.  **Learning Management & Academic Portals:**
    *   [proportal.capel.ac.uk](https://www.virustotal.com/gui/domain/proportal.capel.ac.uk) - Student progression management portal.
    *   [mi-portal.capel.ac.uk](https://www.virustotal.com/gui/domain/mi-portal.capel.ac.uk) - Management Information portal.
    *   [portal.capel.ac.uk](https://www.virustotal.com/gui/domain/portal.capel.ac.uk) - Central institutional portal.
    *   [careers.capel.ac.uk](https://www.virustotal.com/gui/domain/careers.capel.ac.uk) - Career services portal.
    *   [apply.capel.ac.uk](https://www.virustotal.com/gui/domain/apply.capel.ac.uk) - Admissions application system.
3.  **Network Administration & Wireless Infrastructure:**
    *   [directaccess.capel.ac.uk](https://www.virustotal.com/gui/domain/directaccess.capel.ac.uk) - Windows DirectAccess / Remote connectivity service.
    *   [gw.capel.ac.uk](https://www.virustotal.com/gui/domain/gw.capel.ac.uk) - Institutional network gateway.
    *   [cmc-wap-01.capel.ac.uk](https://www.virustotal.com/gui/domain/cmc-wap-01.capel.ac.uk) & [cmc-wap-02.capel.ac.uk](https://www.virustotal.com/gui/domain/cmc-wap-02.capel.ac.uk) - Wireless Application Protocol / Access Point management servers.
    *   [autodiscover.capel.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.capel.ac.uk) - Exchange email autodiscover service.
    *   [sip.capel.ac.uk](https://www.virustotal.com/gui/domain/sip.capel.ac.uk) - SIP Telephony server.
    *   [farm.capel.ac.uk](https://www.virustotal.com/gui/domain/farm.capel.ac.uk) - Internal departmental resource or campus server farm.
    *   [capel.ac.uk](https://www.virustotal.com/gui/domain/capel.ac.uk) - Apex domain.

### Verified Clean Communicating URLs
The following web addresses were scanned and confirmed 0/90+ clean by security vendors:
*   [https://capel.ac.uk/](https://www.virustotal.com/gui/url/819a7d3cd97bbf3225fa5afb86d0bad7cdca2607c830297ed737ccdad3d7b1a7) (0/92)
*   [http://capel.ac.uk/](https://www.virustotal.com/gui/url/4f4c2ded15959e3885437df40165342d1c56cbc24f69033fd2c675267d32419f) (0/92)
*   [https://www.capel.ac.uk/](https://www.virustotal.com/gui/url/e44406b881f8f6cd9996aa92b980d8a0f262616ed1349340f30f6309b67906ad) (0/92)
*   [http://www.capel.ac.uk/](https://www.virustotal.com/gui/url/7f17777ff6d0e45a49f687bf990a6e4417f43cbf204f7ee118f588a699e4933e) (0/94)
*   [https://keycloak.capel.ac.uk/](https://www.virustotal.com/gui/url/4b0d746ce84a0f826b677c3374dcef471ef53da7f6bd9429f70ef23f6d68c4cc) (0/94)
*   [https://moodle.capel.ac.uk/](https://www.virustotal.com/gui/url/4aca6e8318c098a3d3c63b7aba964a6715a48d540818297534d01795685ba655) (0/97)
*   [https://apply.capel.ac.uk/](https://www.virustotal.com/gui/url/10c14b1cb14d4ac4e8e761ca1333dbf8f5d709d1c2b3ef12553b08a29a0aec64) (0/94)
*   [https://careers.capel.ac.uk/](https://www.virustotal.com/gui/url/4b6978875c13ffc9edb4610774e8f2b206888874c8917724d516ec54ccd396b6) (0/95)
*   [http://careers.capel.ac.uk/](https://www.virustotal.com/gui/url/6c0dab303344d153d2f4a73eab9ddbdfa894527a49998db53b2f30818b860cab) (0/92)

**Conclusion:** The digital posture for [capel.ac.uk](https://www.virustotal.com/gui/domain/capel.ac.uk) is benign. Regular maintenance of public identity gateways and perimeter remote access nodes is recommended to prevent future exploitation.

---

## Target (DOMAIN): [capel.ac.uk](https://www.virustotal.com/gui/domain/capel.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://careers.capel.ac.uk/](https://www.virustotal.com/gui/url/6c0dab303344d153d2f4a73eab9ddbdfa894527a49998db53b2f30818b860cab) *(Verdict: 0/92 malicious)*
  - [https://capel.ac.uk/](https://www.virustotal.com/gui/url/819a7d3cd97bbf3225fa5afb86d0bad7cdca2607c830297ed737ccdad3d7b1a7) *(Verdict: 0/92 malicious)*
  - [https://www.capel.ac.uk/](https://www.virustotal.com/gui/url/e44406b881f8f6cd9996aa92b980d8a0f262616ed1349340f30f6309b67906ad) *(Verdict: 0/92 malicious)*
  - [http://capel.ac.uk/](https://www.virustotal.com/gui/url/4f4c2ded15959e3885437df40165342d1c56cbc24f69033fd2c675267d32419f) *(Verdict: 0/92 malicious)*
  - [https://careers.capel.ac.uk/](https://www.virustotal.com/gui/url/4b6978875c13ffc9edb4610774e8f2b206888874c8917724d516ec54ccd396b6) *(Verdict: 0/95 malicious)*
  - [http://www.capel.ac.uk/](https://www.virustotal.com/gui/url/7f17777ff6d0e45a49f687bf990a6e4417f43cbf204f7ee118f588a699e4933e) *(Verdict: 0/94 malicious)*
  - [https://apply.capel.ac.uk/](https://www.virustotal.com/gui/url/10c14b1cb14d4ac4e8e761ca1333dbf8f5d709d1c2b3ef12553b08a29a0aec64) *(Verdict: 0/94 malicious)*
  - [https://moodle.capel.ac.uk/](https://www.virustotal.com/gui/url/4aca6e8318c098a3d3c63b7aba964a6715a48d540818297534d01795685ba655) *(Verdict: 0/97 malicious)*
  - [https://keycloak.capel.ac.uk/](https://www.virustotal.com/gui/url/4b0d746ce84a0f826b677c3374dcef471ef53da7f6bd9429f70ef23f6d68c4cc) *(Verdict: 0/94 malicious)*
- **IP / Domain Resolutions**:
  - [199.60.103.103](https://www.virustotal.com/gui/ip-address/199.60.103.103) *(Date: 2024-02-16)*
  - [162.159.135.42](https://www.virustotal.com/gui/ip-address/162.159.135.42) *(Date: 2021-09-28)*
  - [35.246.17.50](https://www.virustotal.com/gui/ip-address/35.246.17.50) *(Date: 2020-05-06)*
- **Subdomains**:
  - [keycloak.capel.ac.uk](https://www.virustotal.com/gui/domain/keycloak.capel.ac.uk)
  - [proportal.capel.ac.uk](https://www.virustotal.com/gui/domain/proportal.capel.ac.uk)
  - [mi-portal.capel.ac.uk](https://www.virustotal.com/gui/domain/mi-portal.capel.ac.uk)
  - [careers.capel.ac.uk](https://www.virustotal.com/gui/domain/careers.capel.ac.uk)
  - [shibboleth.capel.ac.uk](https://www.virustotal.com/gui/domain/shibboleth.capel.ac.uk)
  - [capel.ac.uk](https://www.virustotal.com/gui/domain/capel.ac.uk)
  - [apply.capel.ac.uk](https://www.virustotal.com/gui/domain/apply.capel.ac.uk)
  - [directaccess.capel.ac.uk](https://www.virustotal.com/gui/domain/directaccess.capel.ac.uk)
  - [farm.capel.ac.uk](https://www.virustotal.com/gui/domain/farm.capel.ac.uk)
  - [cmc-wap-02.capel.ac.uk](https://www.virustotal.com/gui/domain/cmc-wap-02.capel.ac.uk)
  - [portal.capel.ac.uk](https://www.virustotal.com/gui/domain/portal.capel.ac.uk)
  - [cmc-wap-01.capel.ac.uk](https://www.virustotal.com/gui/domain/cmc-wap-01.capel.ac.uk)
  - [autodiscover.capel.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.capel.ac.uk)
  - [gw.capel.ac.uk](https://www.virustotal.com/gui/domain/gw.capel.ac.uk)
  - [sip.capel.ac.uk](https://www.virustotal.com/gui/domain/sip.capel.ac.uk)
---