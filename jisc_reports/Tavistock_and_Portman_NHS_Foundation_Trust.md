# GTI Analysis Report
Generated on: 2026-07-31 13:37:56


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Academic Infrastructure Analysis

---

## I. Executive Summary

This Executive Risk Report presents a comprehensive threat intelligence evaluation of three core domain infrastructures associated with Tavistock academic and clinical institutions: [tavi-port.ac.uk](https://www.virustotal.com/gui/domain/tavi-port.ac.uk), [tavistockandportman.ac.uk](https://www.virustotal.com/gui/domain/tavistockandportman.ac.uk), and [tavistockrelationships.ac.uk](https://www.virustotal.com/gui/domain/tavistockrelationships.ac.uk). 

An aggregate review of VirusTotal and Google Threat Intelligence (GTI) vendor detection engines confirms an overall **UNDETECTED** assessment verdict with a **NONE** overall threat severity across all evaluated targets (0/91 engine detections across main domain endpoints). Infrastructure resolutions reflect stable legitimate web hosting, identity provider endpoints, electronic learning management systems (LMS), and internal messaging/mail infrastructure.

While zero malicious files or active command-and-control (C2) campaigns were detected across the analyzed URLs, IPs, and subdomains, educational and healthcare entities remain high-value targets for credential harvesting, spear-phishing, and ransomware initial access vectors. Continuous DNS and SSL/TLS monitoring is recommended to safeguard these public-facing operational assets.

---

## II. Threat Actors and Campaigns

Based on the aggregated GTI telemetry, **no Threat Actors or known Threat Campaigns** are directly linked or attributed to the evaluated infrastructure at this time. 

### Risk Context & Attack Surface Analysis
Although no active adversary groups (e.g., APT groups or cybercrime syndicates) were flagged interacting with [tavi-port.ac.uk](https://www.virustotal.com/gui/domain/tavi-port.ac.uk), [tavistockandportman.ac.uk](https://www.virustotal.com/gui/domain/tavistockandportman.ac.uk), or [tavistockrelationships.ac.uk](https://www.virustotal.com/gui/domain/tavistockrelationships.ac.uk), the exposed subdomains present notable surface areas common in academic targeting:

1. **Identity & Authentication Portals**: Subdomains such as [idp.tavistockandportman.ac.uk](https://www.virustotal.com/gui/domain/idp.tavistockandportman.ac.uk) represent high-priority targets for password spraying, adversary-in-the-middle (AiTM) phishing kits, and credential stuffing.
2. **Mail & Auto-configuration Infrastructure**: Subdomains such as [mail.tavi-port.ac.uk](https://www.virustotal.com/gui/domain/mail.tavi-port.ac.uk), [autodiscover.tavi-port.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.tavi-port.ac.uk), and [smtps.tavistockrelationships.ac.uk](https://www.virustotal.com/gui/domain/smtps.tavistockrelationships.ac.uk) represent critical messaging assets susceptible to domain spoofing if email validation controls (SPF, DKIM, DMARC) are misconfigured.
3. **Internal Data & Staging**: Subdomains like [docstore.tavistockandportman.ac.uk](https://www.virustotal.com/gui/domain/docstore.tavistockandportman.ac.uk), [dev.tavistockandportman.ac.uk](https://www.virustotal.com/gui/domain/dev.tavistockandportman.ac.uk), and [staging.tavistockrelationships.ac.uk](https://www.virustotal.com/gui/domain/staging.tavistockrelationships.ac.uk) require strict network isolation to prevent unauthorized data access or pre-production code leaks.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps

1. **Implement Multi-Factor Authentication (MFA) Enforcement**: Require Phishing-Resistant MFA (FIDO2/WebAuthn) on key authentication portals such as [idp.tavistockandportman.ac.uk](https://www.virustotal.com/gui/domain/idp.tavistockandportman.ac.uk) and learning systems like [mylearning.tavistockandportman.ac.uk](https://www.virustotal.com/gui/domain/mylearning.tavistockandportman.ac.uk).
2. **Email Security Hardening**: Verify `p=reject` policies in DMARC for [tavi-port.ac.uk](https://www.virustotal.com/gui/domain/tavi-port.ac.uk), [tavistockandportman.ac.uk](https://www.virustotal.com/gui/domain/tavistockandportman.ac.uk), and [tavistockrelationships.ac.uk](https://www.virustotal.com/gui/domain/tavistockrelationships.ac.uk) to prevent spoofing via mail servers such as [mail.tavi-port.ac.uk](https://www.virustotal.com/gui/domain/mail.tavi-port.ac.uk) and [smtps.tavistockrelationships.ac.uk](https://www.virustotal.com/gui/domain/smtps.tavistockrelationships.ac.uk).
3. **Staging & Development Access Control**: Ensure [dev.tavistockandportman.ac.uk](https://www.virustotal.com/gui/domain/dev.tavistockandportman.ac.uk), [uatmoodle.tavistockandportman.ac.uk](https://www.virustotal.com/gui/domain/uatmoodle.tavistockandportman.ac.uk), and [staging.tavistockrelationships.ac.uk](https://www.virustotal.com/gui/domain/staging.tavistockrelationships.ac.uk) are restricted behind corporate VPN/Zero-Trust Access mechanisms.

### Detection Engineering: Proactive YARA Rule

Although no malicious payload files were contained within the provided telemetry, the following YARA rule is drafted to detect suspicious HTML content and credential-harvesting landing pages impersonating these institutional domains:

```yara
rule Suspicious_Tavistock_Phishing_Lander {
    meta:
        description = "Detects web content and HTML landers attempting to impersonate Tavistock domains for credential harvesting"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
        tlp = "CLEAR"
    strings:
        $domain1 = "tavistockandportman.ac.uk" ascii wide case_insensitive
        $domain2 = "tavi-port.ac.uk" ascii wide case_insensitive
        $domain3 = "tavistockrelationships.ac.uk" ascii wide case_insensitive
        
        $input_pass = "type=\"password\"" ascii wide case_insensitive
        $input_user = "type=\"text\"" ascii wide case_insensitive
        $auth_token = "OAuth" ascii wide case_insensitive
    condition:
        any of ($domain*) and 2 of ($input_pass, $input_user, $auth_token)
}
```

### Network Monitoring & Watchlist Infrastructure

While these IPs are currently assessed as benign hosting endpoints, security teams should log and monitor connections originating from or bound to the following infrastructure:

*   **Primary Shared Hosting IPs**:
    *   [141.193.213.11](https://www.virustotal.com/gui/ip-address/141.193.213.11)
    *   [141.193.213.10](https://www.virustotal.com/gui/ip-address/141.193.213.10)
*   **Legacy / Secondary Resolved IPs**:
    *   [34.89.104.23](https://www.virustotal.com/gui/ip-address/34.89.104.23)
    *   [87.117.240.182](https://www.virustotal.com/gui/ip-address/87.117.240.182)
    *   [193.61.71.78](https://www.virustotal.com/gui/ip-address/193.61.71.78)
    *   [130.185.147.133](https://www.virustotal.com/gui/ip-address/130.185.147.133)
    *   [130.185.147.92](https://www.virustotal.com/gui/ip-address/130.185.147.92)
    *   [83.223.124.226](https://www.virustotal.com/gui/ip-address/83.223.124.226)
    *   [5.153.21.206](https://www.virustotal.com/gui/ip-address/5.153.21.206)

---

## IV. Key Threats Identified

A thorough examination of the provided telemetry reveals **no malicious files or malicious file hashes** associated with the analyzed targets. 

| Categorization | File Hash / Artifact | Detection Ratio | Threat Assessment |
| :--- | :--- | :--- | :--- |
| **CRITICAL** | *None Identified* | N/A | No critical malicious payloads detected. |
| **HIGH** | *None Identified* | N/A | No high-severity threats detected. |
| **MEDIUM** | *None Identified* | N/A | No medium-severity threats detected. |
| **LOW** | *None Identified* | N/A | No low-severity suspicious files detected. |

*Summary*: The current threat evaluation level across all targets is confirmed as **NONE**.

---

## V. Undetected/Benign Observations

All target domains, associated URLs, IP resolutions, and subdomains analyzed returned 0 vendor detections, confirming their benign operational state.

### Detailed Breakdown by Target Infrastructure

#### 1. Domain Target: [tavi-port.ac.uk](https://www.virustotal.com/gui/domain/tavi-port.ac.uk)
*   **Verdict**: 0/91 Vendors (UNDETECTED, Severity: NONE)
*   **Associated URLs**:
    *   [http://tavi-port.ac.uk/](https://www.virustotal.com/gui/url/b45467b05ed6c86da7e37f37a52215edcf8ae4e8532deb657f4661c327a5cab6) *(0/71 malicious)*
*   **IP Resolutions**:
    *   [141.193.213.11](https://www.virustotal.com/gui/ip-address/141.193.213.11) *(Active as of 2026-01-19)*
    *   [141.193.213.10](https://www.virustotal.com/gui/ip-address/141.193.213.10) *(Active as of 2026-01-19)*
*   **Subdomains**:
    *   [www.tavi-port.ac.uk](https://www.virustotal.com/gui/domain/www.tavi-port.ac.uk)
    *   [clicks.tavi-port.ac.uk](https://www.virustotal.com/gui/domain/clicks.tavi-port.ac.uk) *(Link/click tracking subsegment)*
    *   [autodiscover.tavi-port.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.tavi-port.ac.uk) *(Mail client configuration endpoint)*
    *   [mail.tavi-port.ac.uk](https://www.virustotal.com/gui/domain/mail.tavi-port.ac.uk) *(Mail server host)*

#### 2. Domain Target: [tavistockandportman.ac.uk](https://www.virustotal.com/gui/domain/tavistockandportman.ac.uk)
*   **Verdict**: 0/91 Vendors (UNDETECTED, Severity: NONE)
*   **Associated URLs**:
    *   [https://tavistockandportman.ac.uk/](https://www.virustotal.com/gui/url/8d56ad1686b5bfb63ea311a58eaba1fce998115cb62d8be95fc3e45d68133beb) *(0/92 malicious)*
    *   [https://www.tavistockandportman.ac.uk/](https://www.virustotal.com/gui/url/c276ba15635471d1b5fb0f8c2526d02db2f567c378139eb9f452cf45e27086a9) *(0/92 malicious)*
    *   [https://tavistockandportman.ac.uk/courses/consulting-leading-organisations-doctorate/](https://www.virustotal.com/gui/url/e736ecf2ef9bce29dbce69837c33777c5617c3207406bf706ba935d41e2789f9) *(0/92 malicious)*
    *   [https://tavistockandportman.ac.uk/courses/the-tavistock-adult-psychoanalytic-psychotherapy-training-m1/](https://www.virustotal.com/gui/url/1249c2a022e58e50a0457bb3b645056c0e45362a1860b61a1793c9c39304a778) *(0/93 malicious)*
    *   [https://tavistockandportman.ac.uk/courses/social-work](https://www.virustotal.com/gui/url/f5433b2abbe5f6f3e1af092c0ce4c0128fd68b2b3ca4d40155fa76d33ce0f1c2) *(0/92 malicious)*
    *   [http://digitalacademy.tavistockandportman.ac.uk/](https://www.virustotal.com/gui/url/003efa48a34e6d44b12310b088ea33e54fed6874e3be7ab872675c9356d9bc40) *(0/91 malicious)*
    *   [https://tavistockandportman.ac.uk/privacy/](https://www.virustotal.com/gui/url/88bc8feeb472b8e10d8eefca88459da0db3d9a79bc5298a1a2be86551a22d201) *(0/95 malicious)*
    *   [http://repository.tavistockandportman.ac.uk/](https://www.virustotal.com/gui/url/19533a25256d9ab296177607891aa54d45d599aa13931f3d05a1a1e319447e1c) *(0/95 malicious)*
    *   [https://repository.tavistockandportman.ac.uk/](https://www.virustotal.com/gui/url/ce24ed625426f0fb9ed523005ead73a6c0dfc7df38391845d43a264dfe2f6dbf) *(0/95 malicious)*
    *   [http://idp.tavistockandportman.ac.uk/](https://www.virustotal.com/gui/url/babf94c111d0ffebe4677415a1d1e272028a6e697d1670323ea1b478612821e4) *(0/95 malicious)*
    *   [https://idp.tavistockandportman.ac.uk/](https://www.virustotal.com/gui/url/a303a187a2e1b48e6c973bbc3c343f1bc6e19dc904d1a54de668f65a3f3305fe) *(0/95 malicious)*
    *   [https://tavistockandportman.ac.uk/courses/psychodynamic-psychotherapy-london/?utm_source=mail+&utm_medium=newsletter&utm_campaign=general&utm_content=amh-newsletter-march-2026](https://www.virustotal.com/gui/url/b28620a6c72f6d8e6ff33192a8889e4dd92d8dc850502534f84c186e8fae8583) *(0/95 malicious)*
    *   [https://tavistockandportman.ac.uk/events/skills-and-research-week/](https://www.virustotal.com/gui/url/07282fc1dc3e8ded6822af10ef6739d036b7f34279b19f4de3c68d7cd4ddba8f) *(0/95 malicious)*
    *   [https://tavistockandportman.ac.uk/courses/?course_filter_qualification=CPD%20certificate](https://www.virustotal.com/gui/url/3ed146580e4236203260646d32216edcf119feb3ee7714fb5326b5c175d66180) *(0/95 malicious)*
    *   [https://tavistockandportman.ac.uk/library/help-with-resources/using-ai-appropriately](https://www.virustotal.com/gui/url/5a8f974aaecd724b76acbd1ac8b5aee0b908970aa298a75bc0299a6f1d4b2a51) *(0/94 malicious)*
*   **IP Resolutions**:
    *   [141.193.213.11](https://www.virustotal.com/gui/ip-address/141.193.213.11) *(2022-07-11)*
    *   [141.193.213.10](https://www.virustotal.com/gui/ip-address/141.193.213.10) *(2022-07-11)*
    *   [34.89.104.23](https://www.virustotal.com/gui/ip-address/34.89.104.23) *(2022-07-12)*
    *   [87.117.240.182](https://www.virustotal.com/gui/ip-address/87.117.240.182) *(2019-08-20)*
    *   [193.61.71.78](https://www.virustotal.com/gui/ip-address/193.61.71.78) *(2015-06-15)*
*   **Subdomains**:
    *   [mylearning.tavistockandportman.ac.uk](https://www.virustotal.com/gui/domain/mylearning.tavistockandportman.ac.uk)
    *   [tavistockandportman.ac.uk](https://www.virustotal.com/gui/domain/tavistockandportman.ac.uk)
    *   [catalogue.tavistockandportman.ac.uk](https://www.virustotal.com/gui/domain/catalogue.tavistockandportman.ac.uk)
    *   [mytap.tavistockandportman.ac.uk](https://www.virustotal.com/gui/domain/mytap.tavistockandportman.ac.uk)
    *   [uatmoodle.tavistockandportman.ac.uk](https://www.virustotal.com/gui/domain/uatmoodle.tavistockandportman.ac.uk)
    *   [dev.tavistockandportman.ac.uk](https://www.virustotal.com/gui/domain/dev.tavistockandportman.ac.uk)
    *   [digitalacademy.tavistockandportman.ac.uk](https://www.virustotal.com/gui/domain/digitalacademy.tavistockandportman.ac.uk)
    *   [library.tavistockandportman.ac.uk](https://www.virustotal.com/gui/domain/library.tavistockandportman.ac.uk)
    *   [www.tavistockandportman.ac.uk](https://www.virustotal.com/gui/domain/www.tavistockandportman.ac.uk)
    *   [www3.tavistockandportman.ac.uk](https://www.virustotal.com/gui/domain/www3.tavistockandportman.ac.uk)
    *   [docstore.tavistockandportman.ac.uk](https://www.virustotal.com/gui/domain/docstore.tavistockandportman.ac.uk)
    *   [idp.tavistockandportman.ac.uk](https://www.virustotal.com/gui/domain/idp.tavistockandportman.ac.uk)
    *   [repository.tavistockandportman.ac.uk](https://www.virustotal.com/gui/domain/repository.tavistockandportman.ac.uk)
    *   [moodle.tavistockandportman.ac.uk](https://www.virustotal.com/gui/domain/moodle.tavistockandportman.ac.uk)

#### 3. Domain Target: [tavistockrelationships.ac.uk](https://www.virustotal.com/gui/domain/tavistockrelationships.ac.uk)
*   **Verdict**: 0/91 Vendors (UNDETECTED, Severity: NONE)
*   **Associated URLs**:
    *   [http://tavistockrelationships.ac.uk/](https://www.virustotal.com/gui/url/d0a7ae29368e1bfb55228ff0ea2304fd644d49096aa606dc0c83941bd4f912c7) *(0/92 malicious)*
    *   [https://tavistockrelationships.ac.uk/](https://www.virustotal.com/gui/url/5505afbada04ab2cfaecda7635471044903dfb83b498902b07f69744d2cc2ca9) *(0/92 malicious)*
    *   [https://tavistockrelationships.ac.uk/policy-research/policy-briefings/969-impact-couple-conflict-children](https://www.virustotal.com/gui/url/5196977f94c3e8f09d0cc61f425b3049ccf0ddd3d36add534cbdc6841e2f23f8) *(0/90 malicious)*
    *   [https://tavistockrelationships.ac.uk/policy-research/appg/1334-sort-it-out-campaign](https://www.virustotal.com/gui/url/51dc4819d29dc92b8ca3ca5c41661f17270b6fb04f6df2b9a3399664be82a4f7) *(0/93 malicious)*
    *   [http://tavistockrelationships.ac.uk/images/uploads/Working_at_Tavistock_Relationships_-_staff_benefits.pdf](https://www.virustotal.com/gui/url/ff72217799e996afffa199a4083f35d4383acec0786824454db973ac50e80e4d) *(0/89 malicious)*
    *   [https://tavistockrelationships.ac.uk/courses](https://www.virustotal.com/gui/url/05e3dc90e637021c20d804115e5218a5c15e4189964c5e93d3d806183ed3c778) *(0/87 malicious)*
    *   [https://tavistockrelationships.ac.uk/contact-us](https://www.virustotal.com/gui/url/8e17aea8551d5b289a74143cb5ec3c718a28e17a411975c1641177a75c7be088) *(0/82 malicious)*
    *   [https://tavistockrelationships.ac.uk/forthcoming-events/1356-exploring-race-clinical](https://www.virustotal.com/gui/url/d074122c73b1bc2ca50bd447af430a3ca84f4a3ae3c93122dc6f799dd7f304d2) *(0/82 malicious)*
    *   [https://tavistockrelationships.ac.uk/policy-research/books/631-couple-therapy-depression-clinicians-guide](https://www.virustotal.com/gui/url/8cb41f6fc711423af920f906a95cf6d78b31b29aa9781fd5cf0465ea83729332) *(0/80 malicious)*
    *   [a66944c9991d5ba7d7242bd70e4b306cebcc347f60010db189af2ff24242d701](https://www.virustotal.com/gui/url/a66944c9991d5ba7d7242bd70e4b306cebcc347f60010db189af2ff24242d701) *(Undetected)*
    *   [2f320af9f57f7b268ef662893b2f18fd4ec68a58ec6f0794950c3b7a4ec79693](https://www.virustotal.com/gui/url/2f320af9f57f7b268ef662893b2f18fd4ec68a58ec6f0794950c3b7a4ec79693) *(Undetected)*
    *   [407dc945d8f48b27a8f57e35b5bb35637c1f2ce84719796973430752a451fa3b](https://www.virustotal.com/gui/url/407dc945d8f48b27a8f57e35b5bb35637c1f2ce84719796973430752a451fa3b) *(Undetected)*
    *   [038e5935deb9014d234bf9744bfde4c704b21b8e0b3dd7be0be69804e2f18ef4](https://www.virustotal.com/gui/url/038e5935deb9014d234bf9744bfde4c704b21b8e0b3dd7be0be69804e2f18ef4) *(Undetected)*
*   **IP Resolutions**:
    *   [130.185.147.133](https://www.virustotal.com/gui/ip-address/130.185.147.133) *(2019-09-20)*
    *   [130.185.147.92](https://www.virustotal.com/gui/ip-address/130.185.147.92) *(2017-08-31)*
    *   [83.223.124.226](https://www.virustotal.com/gui/ip-address/83.223.124.226) *(2016-12-29)*
    *   [5.153.21.206](https://www.virustotal.com/gui/ip-address/5.153.21.206) *(2016-06-05)*
*   **Subdomains**:
    *   [staging.tavistockrelationships.ac.uk](https://www.virustotal.com/gui/domain/staging.tavistockrelationships.ac.uk)
    *   [imap2.tavistockrelationships.ac.uk](https://www.virustotal.com/gui/domain/imap2.tavistockrelationships.ac.uk)
    *   [spam.tavistockrelationships.ac.uk](https://www.virustotal.com/gui/domain/spam.tavistockrelationships.ac.uk)
    *   [smtps.tavistockrelationships.ac.uk](https://www.virustotal.com/gui/domain/smtps.tavistockrelationships.ac.uk)
    *   [crm.tavistockrelationships.ac.uk](https://www.virustotal.com/gui/domain/crm.tavistockrelationships.ac.uk)
    *   [www.tavistockrelationships.ac.uk](https://www.virustotal.com/gui/domain/www.tavistockrelationships.ac.uk)
    *   [tavistockrelationships.ac.uk](https://www.virustotal.com/gui/domain/tavistockrelationships.ac.uk)

---

## Target (DOMAIN): [tavi-port.ac.uk](https://www.virustotal.com/gui/domain/tavi-port.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://tavi-port.ac.uk/](https://www.virustotal.com/gui/url/b45467b05ed6c86da7e37f37a52215edcf8ae4e8532deb657f4661c327a5cab6) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [141.193.213.11](https://www.virustotal.com/gui/ip-address/141.193.213.11) *(Date: 2026-01-19)*
  - [141.193.213.10](https://www.virustotal.com/gui/ip-address/141.193.213.10) *(Date: 2026-01-19)*
- **Subdomains**:
  - [www.tavi-port.ac.uk](https://www.virustotal.com/gui/domain/www.tavi-port.ac.uk)
  - [clicks.tavi-port.ac.uk](https://www.virustotal.com/gui/domain/clicks.tavi-port.ac.uk)
  - [autodiscover.tavi-port.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.tavi-port.ac.uk)
  - [mail.tavi-port.ac.uk](https://www.virustotal.com/gui/domain/mail.tavi-port.ac.uk)
---
## Target (DOMAIN): [tavistockandportman.ac.uk](https://www.virustotal.com/gui/domain/tavistockandportman.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://tavistockandportman.ac.uk/](https://www.virustotal.com/gui/url/8d56ad1686b5bfb63ea311a58eaba1fce998115cb62d8be95fc3e45d68133beb) *(Verdict: 0/92 malicious)*
  - [https://tavistockandportman.ac.uk/courses/consulting-leading-organisations-doctorate/](https://www.virustotal.com/gui/url/e736ecf2ef9bce29dbce69837c33777c5617c3207406bf706ba935d41e2789f9) *(Verdict: 0/92 malicious)*
  - [https://tavistockandportman.ac.uk/courses/the-tavistock-adult-psychoanalytic-psychotherapy-training-m1/](https://www.virustotal.com/gui/url/1249c2a022e58e50a0457bb3b645056c0e45362a1860b61a1793c9c39304a778) *(Verdict: 0/93 malicious)*
  - [https://tavistockandportman.ac.uk/courses/social-work](https://www.virustotal.com/gui/url/f5433b2abbe5f6f3e1af092c0ce4c0128fd68b2b3ca4d40155fa76d33ce0f1c2) *(Verdict: 0/92 malicious)*
  - [https://www.tavistockandportman.ac.uk/](https://www.virustotal.com/gui/url/c276ba15635471d1b5fb0f8c2526d02db2f567c378139eb9f452cf45e27086a9) *(Verdict: 0/92 malicious)*
  - [http://digitalacademy.tavistockandportman.ac.uk/](https://www.virustotal.com/gui/url/003efa48a34e6d44b12310b088ea33e54fed6874e3be7ab872675c9356d9bc40) *(Verdict: 0/91 malicious)*
  - [https://tavistockandportman.ac.uk/privacy/](https://www.virustotal.com/gui/url/88bc8feeb472b8e10d8eefca88459da0db3d9a79bc5298a1a2be86551a22d201) *(Verdict: 0/95 malicious)*
  - [http://repository.tavistockandportman.ac.uk/](https://www.virustotal.com/gui/url/19533a25256d9ab296177607891aa54d45d599aa13931f3d05a1a1e319447e1c) *(Verdict: 0/95 malicious)*
  - [https://repository.tavistockandportman.ac.uk/](https://www.virustotal.com/gui/url/ce24ed625426f0fb9ed523005ead73a6c0dfc7df38391845d43a264dfe2f6dbf) *(Verdict: 0/95 malicious)*
  - [http://idp.tavistockandportman.ac.uk/](https://www.virustotal.com/gui/url/babf94c111d0ffebe4677415a1d1e272028a6e697d1670323ea1b478612821e4) *(Verdict: 0/95 malicious)*
  - [https://tavistockandportman.ac.uk/courses/psychodynamic-psychotherapy-london/?utm_source=mail+&utm_medium=newsletter&utm_campaign=general&utm_content=amh-newsletter-march-2026](https://www.virustotal.com/gui/url/b28620a6c72f6d8e6ff33192a8889e4dd92d8dc850502534f84c186e8fae8583) *(Verdict: 0/95 malicious)*
  - [https://tavistockandportman.ac.uk/events/skills-and-research-week/](https://www.virustotal.com/gui/url/07282fc1dc3e8ded6822af10ef6739d036b7f34279b19f4de3c68d7cd4ddba8f) *(Verdict: 0/95 malicious)*
  - [https://idp.tavistockandportman.ac.uk/](https://www.virustotal.com/gui/url/a303a187a2e1b48e6c973bbc3c343f1bc6e19dc904d1a54de668f65a3f3305fe) *(Verdict: 0/95 malicious)*
  - [https://tavistockandportman.ac.uk/courses/?course_filter_qualification=CPD%20certificate](https://www.virustotal.com/gui/url/3ed146580e4236203260646d32216edcf119feb3ee7714fb5326b5c175d66180) *(Verdict: 0/95 malicious)*
  - [https://tavistockandportman.ac.uk/library/help-with-resources/using-ai-appropriately](https://www.virustotal.com/gui/url/5a8f974aaecd724b76acbd1ac8b5aee0b908970aa298a75bc0299a6f1d4b2a51) *(Verdict: 0/94 malicious)*
- **IP / Domain Resolutions**:
  - [34.89.104.23](https://www.virustotal.com/gui/ip-address/34.89.104.23) *(Date: 2022-07-12)*
  - [141.193.213.11](https://www.virustotal.com/gui/ip-address/141.193.213.11) *(Date: 2022-07-11)*
  - [141.193.213.10](https://www.virustotal.com/gui/ip-address/141.193.213.10) *(Date: 2022-07-11)*
  - [87.117.240.182](https://www.virustotal.com/gui/ip-address/87.117.240.182) *(Date: 2019-08-20)*
  - [193.61.71.78](https://www.virustotal.com/gui/ip-address/193.61.71.78) *(Date: 2015-06-15)*
- **Subdomains**:
  - [mylearning.tavistockandportman.ac.uk](https://www.virustotal.com/gui/domain/mylearning.tavistockandportman.ac.uk)
  - [tavistockandportman.ac.uk](https://www.virustotal.com/gui/domain/tavistockandportman.ac.uk)
  - [catalogue.tavistockandportman.ac.uk](https://www.virustotal.com/gui/domain/catalogue.tavistockandportman.ac.uk)
  - [mytap.tavistockandportman.ac.uk](https://www.virustotal.com/gui/domain/mytap.tavistockandportman.ac.uk)
  - [uatmoodle.tavistockandportman.ac.uk](https://www.virustotal.com/gui/domain/uatmoodle.tavistockandportman.ac.uk)
  - [dev.tavistockandportman.ac.uk](https://www.virustotal.com/gui/domain/dev.tavistockandportman.ac.uk)
  - [digitalacademy.tavistockandportman.ac.uk](https://www.virustotal.com/gui/domain/digitalacademy.tavistockandportman.ac.uk)
  - [library.tavistockandportman.ac.uk](https://www.virustotal.com/gui/domain/library.tavistockandportman.ac.uk)
  - [www.tavistockandportman.ac.uk](https://www.virustotal.com/gui/domain/www.tavistockandportman.ac.uk)
  - [www3.tavistockandportman.ac.uk](https://www.virustotal.com/gui/domain/www3.tavistockandportman.ac.uk)
  - [docstore.tavistockandportman.ac.uk](https://www.virustotal.com/gui/domain/docstore.tavistockandportman.ac.uk)
  - [idp.tavistockandportman.ac.uk](https://www.virustotal.com/gui/domain/idp.tavistockandportman.ac.uk)
  - [repository.tavistockandportman.ac.uk](https://www.virustotal.com/gui/domain/repository.tavistockandportman.ac.uk)
  - [moodle.tavistockandportman.ac.uk](https://www.virustotal.com/gui/domain/moodle.tavistockandportman.ac.uk)
---
## Target (DOMAIN): [tavistockrelationships.ac.uk](https://www.virustotal.com/gui/domain/tavistockrelationships.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://tavistockrelationships.ac.uk/](https://www.virustotal.com/gui/url/d0a7ae29368e1bfb55228ff0ea2304fd644d49096aa606dc0c83941bd4f912c7) *(Verdict: 0/92 malicious)*
  - [https://tavistockrelationships.ac.uk/](https://www.virustotal.com/gui/url/5505afbada04ab2cfaecda7635471044903dfb83b498902b07f69744d2cc2ca9) *(Verdict: 0/92 malicious)*
  - [a66944c9991d5ba7d7242bd70e4b306cebcc347f60010db189af2ff24242d701](https://www.virustotal.com/gui/url/a66944c9991d5ba7d7242bd70e4b306cebcc347f60010db189af2ff24242d701) *(Verdict: Undetected)*
  - [2f320af9f57f7b268ef662893b2f18fd4ec68a58ec6f0794950c3b7a4ec79693](https://www.virustotal.com/gui/url/2f320af9f57f7b268ef662893b2f18fd4ec68a58ec6f0794950c3b7a4ec79693) *(Verdict: Undetected)*
  - [https://tavistockrelationships.ac.uk/policy-research/policy-briefings/969-impact-couple-conflict-children](https://www.virustotal.com/gui/url/5196977f94c3e8f09d0cc61f425b3049ccf0ddd3d36add534cbdc6841e2f23f8) *(Verdict: 0/90 malicious)*
  - [407dc945d8f48b27a8f57e35b5bb35637c1f2ce84719796973430752a451fa3b](https://www.virustotal.com/gui/url/407dc945d8f48b27a8f57e35b5bb35637c1f2ce84719796973430752a451fa3b) *(Verdict: Undetected)*
  - [038e5935deb9014d234bf9744bfde4c704b21b8e0b3dd7be0be69804e2f18ef4](https://www.virustotal.com/gui/url/038e5935deb9014d234bf9744bfde4c704b21b8e0b3dd7be0be69804e2f18ef4) *(Verdict: Undetected)*
  - [https://tavistockrelationships.ac.uk/policy-research/appg/1334-sort-it-out-campaign](https://www.virustotal.com/gui/url/51dc4819d29dc92b8ca3ca5c41661f17270b6fb04f6df2b9a3399664be82a4f7) *(Verdict: 0/93 malicious)*
  - [http://tavistockrelationships.ac.uk/images/uploads/Working_at_Tavistock_Relationships_-_staff_benefits.pdf](https://www.virustotal.com/gui/url/ff72217799e996afffa199a4083f35d4383acec0786824454db973ac50e80e4d) *(Verdict: 0/89 malicious)*
  - [https://tavistockrelationships.ac.uk/courses](https://www.virustotal.com/gui/url/05e3dc90e637021c20d804115e5218a5c15e4189964c5e93d3d806183ed3c778) *(Verdict: 0/87 malicious)*
  - [https://tavistockrelationships.ac.uk/contact-us](https://www.virustotal.com/gui/url/8e17aea8551d5b289a74143cb5ec3c718a28e17a411975c1641177a75c7be088) *(Verdict: 0/82 malicious)*
  - [https://tavistockrelationships.ac.uk/forthcoming-events/1356-exploring-race-clinical](https://www.virustotal.com/gui/url/d074122c73b1bc2ca50bd447af430a3ca84f4a3ae3c93122dc6f799dd7f304d2) *(Verdict: 0/82 malicious)*
  - [https://tavistockrelationships.ac.uk/policy-research/books/631-couple-therapy-depression-clinicians-guide](https://www.virustotal.com/gui/url/8cb41f6fc711423af920f906a95cf6d78b31b29aa9781fd5cf0465ea83729332) *(Verdict: 0/80 malicious)*
- **IP / Domain Resolutions**:
  - [130.185.147.133](https://www.virustotal.com/gui/ip-address/130.185.147.133) *(Date: 2019-09-20)*
  - [130.185.147.92](https://www.virustotal.com/gui/ip-address/130.185.147.92) *(Date: 2017-08-31)*
  - [83.223.124.226](https://www.virustotal.com/gui/ip-address/83.223.124.226) *(Date: 2016-12-29)*
  - [5.153.21.206](https://www.virustotal.com/gui/ip-address/5.153.21.206) *(Date: 2016-06-05)*
- **Subdomains**:
  - [staging.tavistockrelationships.ac.uk](https://www.virustotal.com/gui/domain/staging.tavistockrelationships.ac.uk)
  - [imap2.tavistockrelationships.ac.uk](https://www.virustotal.com/gui/domain/imap2.tavistockrelationships.ac.uk)
  - [spam.tavistockrelationships.ac.uk](https://www.virustotal.com/gui/domain/spam.tavistockrelationships.ac.uk)
  - [smtps.tavistockrelationships.ac.uk](https://www.virustotal.com/gui/domain/smtps.tavistockrelationships.ac.uk)
  - [crm.tavistockrelationships.ac.uk](https://www.virustotal.com/gui/domain/crm.tavistockrelationships.ac.uk)
  - [www.tavistockrelationships.ac.uk](https://www.virustotal.com/gui/domain/www.tavistockrelationships.ac.uk)
  - [tavistockrelationships.ac.uk](https://www.virustotal.com/gui/domain/tavistockrelationships.ac.uk)
---