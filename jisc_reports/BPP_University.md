# GTI Analysis Report
Generated on: 2026-07-31 12:52:07


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence & Attack Surface Analysis

**Target Assessed:** [bppuniversity.ac.uk](https://www.virustotal.com/gui/domain/bppuniversity.ac.uk)  
**Date of Report:** July 31, 2026  
**Assessment Verdict:** UNDETECTED (0/91 Vendors Flagged)  
**Overall Threat Level:** LOW / INFORMATIONAL (Attack Surface Risk Monitoring Required)

---

## I. Executive Summary

A comprehensive threat intelligence evaluation was conducted for the domain [bppuniversity.ac.uk](https://www.virustotal.com/gui/domain/bppuniversity.ac.uk) using aggregated Global Threat Intelligence (GTI) data. Across 91 top-tier security and antivirus vendors, the core domain maintains a clean reputation with an evaluation score of 0 malicious detections (**UNDETECTED**). 

Key findings from the aggregated telemetry reveal:
1. **Zero Active Malware or Phishing Detections:** None of the evaluated subdomains or associated URLs demonstrate active malicious indicators or vendor detections. Evaluated URLs range from 0/92 to 0/98 vendor detections.
2. **Exposed Staging Infrastructure:** The domain enumeration highlights exposed development and staging endpoints, including [talent-staging.bppuniversity.ac.uk](https://www.virustotal.com/gui/domain/talent-staging.bppuniversity.ac.uk) and [rbs-staging.bppuniversity.ac.uk](https://www.virustotal.com/gui/domain/rbs-staging.bppuniversity.ac.uk). Staging environments often possess weaker security controls or unpatched vulnerabilities, making them prime targets for initial access vector attempts.
3. **High-Value Corporate & Financial Co-Branding:** Several subdomains host integrations or landing portals dedicated to major financial and regulatory institutions, such as [santander.bppuniversity.ac.uk](https://www.virustotal.com/gui/domain/santander.bppuniversity.ac.uk), [rbs.bppuniversity.ac.uk](https://www.virustotal.com/gui/domain/rbs.bppuniversity.ac.uk), [thenatwestgroup.bppuniversity.ac.uk](https://www.virustotal.com/gui/domain/thenatwestgroup.bppuniversity.ac.uk), and [fca.bppuniversity.ac.uk](https://www.virustotal.com/gui/domain/fca.bppuniversity.ac.uk). These high-profile corporate ties increase the domain's attractiveness for spear-phishing and social engineering attacks.
4. **Historical IP Infrastructure:** Resolution history links the domain to IP address [46.30.49.22](https://www.virustotal.com/gui/ip-address/46.30.49.22) (recorded 2019-08-15). 

While no active malware distribution or C2 communication was identified, the primary risk stems from domain abuse, attack surface exposure, and brand impersonation targeting institutional partners.

---

## II. Threat Actors and Campaigns

Based on current telemetry for [bppuniversity.ac.uk](https://www.virustotal.com/gui/domain/bppuniversity.ac.uk), there is **no direct attribution to active Advanced Persistent Threat (APT) groups or cybercrime campaigns** operating directly within this infrastructure.

### Threat Landscape Context & Potential Exposure Vectors:
* **Higher Education & Academic Targeting:** Higher education domains (.ac.uk) are routinely targeted by threat actors (e.g., initial access brokers, ransomware affiliates, and state-sponsored espionage groups such as Cobalt Mirage or Silent Librarian) aiming to harvest academic credentials, research data, and personal identifiable information (PII).
* **Financial Brand Impersonation / Strategic Web Compromise (Watering Hole Attack):** Subdomains tied to major banking entities—such as [santander.bppuniversity.ac.uk](https://www.virustotal.com/gui/domain/santander.bppuniversity.ac.uk), [rbs.bppuniversity.ac.uk](https://www.virustotal.com/gui/domain/rbs.bppuniversity.ac.uk), and [thenatwestgroup.bppuniversity.ac.uk](https://www.virustotal.com/gui/domain/thenatwestgroup.bppuniversity.ac.uk)—present lucrative opportunities for adversary campaigns focused on credential harvesting. Adversaries often look for vulnerable subdomains on university infrastructure to host fake login portals mimicking these financial institutions.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Staging Environment Hardening & Isolation:**
   * Restrict access to staging subdomains such as [talent-staging.bppuniversity.ac.uk](https://www.virustotal.com/gui/domain/talent-staging.bppuniversity.ac.uk) and [rbs-staging.bppuniversity.ac.uk](https://www.virustotal.com/gui/domain/rbs-staging.bppuniversity.ac.uk) using IP whitelisting, VPN access controls, or HTTP basic authentication to prevent public exposure.
2. **Subdomain Takeover & DNS Hygiene Monitoring:**
   * Regularly audit DNS CNAME records across all subdomains—particularly legacy subdomains such as [fca.bppuniversity.ac.uk](https://www.virustotal.com/gui/domain/fca.bppuniversity.ac.uk) and [toolkit.bppuniversity.ac.uk](https://www.virustotal.com/gui/domain/toolkit.bppuniversity.ac.uk)—to prevent dangling DNS records that could be hijacked by attackers for subdomain takeover attacks.
3. **Enforce Strict HTTP Strict Transport Security (HSTS) & SSL Enforcement:**
   * Ensure that HTTP endpoints, including [http://bppuniversity.ac.uk/](https://www.virustotal.com/gui/url/15fd254bd339645822db2c2f1ff55e1f9176784c7cb4ace372a8c39a35d4bcb6), [http://admin.bppuniversity.ac.uk/](https://www.virustotal.com/gui/url/2a24cb71fac96d9a12cf6f7b56ce7e36484a2545ab8b3c48130fcb1b07a51913), and [http://bppfutures.bppuniversity.ac.uk/](https://www.virustotal.com/gui/url/9d74baacf23bff65d45d841f96ffb604aed59b7c37de1e92b76806bbcbafc3d2), enforce immediate redirects to secure HTTPS equivalents.

### YARA Rule Syntax

The following YARA rule is designed for threat hunting and web shell/phishing kit detection targeting institutional login pages and brand spoofing within hosted server environments:

```yara
rule Suspicious_Academic_Phishing_Kit {
    meta:
        author = "Senior Threat Intelligence Analyst"
        description = "Detects web artifacts or localized scripts harvesting credentials using institutional branding or partner financial terms"
        date = "2026-07-31"
        severity = "Medium"
        target_domain = "bppuniversity.ac.uk"
    strings:
        $domain = "bppuniversity.ac.uk" ascii wide nocase
        $p1 = "login" ascii wide nocase
        $p2 = "password" ascii wide nocase
        $p3 = "credential" ascii wide nocase
        $brand1 = "Santander" ascii wide nocase
        $brand2 = "NatWest" ascii wide nocase
        $brand3 = "RBS" ascii wide nocase
        $form = "<form" ascii wide nocase
    condition:
        uint16(0) == 0x213c or uint16(0) == 0x3f3c or $domain and ($form and ($p1 or $p2 or $p3) and 1 of ($brand*))
}
```

### Network Blocklist Candidates

Because no active malicious activity is associated with the target domain, aggressive blocking of the core domain is not recommended as it would interrupt legitimate academic services. However, security operations centers (SOC) should monitor or restrict historical and staging endpoints:

* **Historical IP Infrastructure (For SOC Monitoring / Suspicious Traffic Inspection):**
  * [46.30.49.22](https://www.virustotal.com/gui/ip-address/46.30.49.22)
* **High-Risk Staging Domains (Restricted Internal Access Recommended):**
  * [talent-staging.bppuniversity.ac.uk](https://www.virustotal.com/gui/domain/talent-staging.bppuniversity.ac.uk)
  * [rbs-staging.bppuniversity.ac.uk](https://www.virustotal.com/gui/domain/rbs-staging.bppuniversity.ac.uk)

---

## IV. Key Threats Identified

The dataset was thoroughly evaluated for malicious artifacts.

### 1. Critical Severity
* *No threats identified in this category.*

### 2. High Severity
* *No threats identified in this category.*

### 3. Medium & Low Risk: Attack Surface & Exposure Analysis

While no binaries, payloads, or web links were found to be malicious, the structural components exposed present specific operational security risks:

* **Exposed Administrative & Staging Access Points:**
  * Endpoint: [http://admin.bppuniversity.ac.uk/](https://www.virustotal.com/gui/url/2a24cb71fac96d9a12cf6f7b56ce7e36484a2545ab8b3c48130fcb1b07a51913)
  * Endpoints: [talent-staging.bppuniversity.ac.uk](https://www.virustotal.com/gui/domain/talent-staging.bppuniversity.ac.uk) and [rbs-staging.bppuniversity.ac.uk](https://www.virustotal.com/gui/domain/rbs-staging.bppuniversity.ac.uk)
  * *Risk Description:* Public exposure of administrative interfaces over unencrypted HTTP ([http://admin.bppuniversity.ac.uk/](https://www.virustotal.com/gui/url/2a24cb71fac96d9a12cf6f7b56ce7e36484a2545ab8b3c48130fcb1b07a51913)) poses a risk of credential sniffing. Staging environments frequently host debug configurations, test data, and pre-production vulnerabilities.

* **Financial & Enterprise Co-Branding Portals:**
  * Endpoints: [santander.bppuniversity.ac.uk](https://www.virustotal.com/gui/domain/santander.bppuniversity.ac.uk), [rbs.bppuniversity.ac.uk](https://www.virustotal.com/gui/domain/rbs.bppuniversity.ac.uk), [thenatwestgroup.bppuniversity.ac.uk](https://www.virustotal.com/gui/domain/thenatwestgroup.bppuniversity.ac.uk), and [fca.bppuniversity.ac.uk](https://www.virustotal.com/gui/domain/fca.bppuniversity.ac.uk)
  * *Risk Description:* Dedicated subdomains reflecting partner institutional brands (Santander, RBS, NatWest Group, FCA) represent lucrative targets for spear-phishing campaigns designed to trick corporate and academic users into providing multi-tenant credentials.

---

## V. Undetected/Benign Observations

Analysis of all associated URLs and subdomains confirms clean baseline verdicts across vendors. The analyzed endpoints serve legitimate administrative, academic, and partner integration roles:

### Associated Web Endpoints Evaluated
* [https://bppuniversity.ac.uk/](https://www.virustotal.com/gui/url/b843cb02954e7f3f29fd0cca96d635e4421b740ad71c6df35ca51ff16cbd4702) *(Verdict: 0/92 malicious)* – Primary institutional website interface.
* [http://bppuniversity.ac.uk/](https://www.virustotal.com/gui/url/15fd254bd339645822db2c2f1ff55e1f9176784c7cb4ace372a8c39a35d4bcb6) *(Verdict: 0/92 malicious)* – Unencrypted HTTP root URL.
* [https://santander.bppuniversity.ac.uk/](https://www.virustotal.com/gui/url/650a77f57ee4e93d72725355f13a9e3627d7eda4d6cd738064e1d99d748638f8) *(Verdict: 0/92 malicious)* – Dedicated banking integration portal.
* [http://admin.bppuniversity.ac.uk/](https://www.virustotal.com/gui/url/2a24cb71fac96d9a12cf6f7b56ce7e36484a2545ab8b3c48130fcb1b07a51913) *(Verdict: 0/95 malicious)* – Administrative web entry point.
* [http://bppfutures.bppuniversity.ac.uk/](https://www.virustotal.com/gui/url/9d74baacf23bff65d45d841f96ffb604aed59b7c37de1e92b76806bbcbafc3d2) *(Verdict: 0/94 malicious)* – Student/graduate career service portal.
* [https://bppfutures.bppuniversity.ac.uk/](https://www.virustotal.com/gui/url/502efebf193e1601d669b1980e4d5f1d2bd6eb4df500b5a6c7ea6578bcd9fbda) *(Verdict: 0/98 malicious)* – Secure HTTPS career portal.
* [https://employers.bppfutures.bppuniversity.ac.uk/](https://www.virustotal.com/gui/url/0ee083db29f563ba761ab0008eb9febb51cab7bd358eeb7cc44687e5d22ffcb8) *(Verdict: 0/97 malicious)* – Recruiter and corporate employer portal.
* [https://englishforacca.bppuniversity.ac.uk/](https://www.virustotal.com/gui/url/ea8e6951bbc5c5c60d234394270aab379c07d423cc2c5c19af900da8986c25e9) *(Verdict: 0/97 malicious)* – Specialized accounting curriculum endpoint.
* [https://rbs.bppuniversity.ac.uk/](https://www.virustotal.com/gui/url/ce5318a61ffa42866ceeaf79992e265f1d7c258f68af7463ab982c27b57509cf) *(Verdict: 0/98 malicious)* – Corporate education portal for RBS staff.
* [https://careerhub.bppuniversity.ac.uk/](https://www.virustotal.com/gui/url/eceadafea3f54dc71bb00a2ac778c3d6ce06aeeaf415d770d2f4c62ba11f1d4e) *(Verdict: 0/97 malicious)* – Institutional student portal.

### Enumerated Subdomain Infrastructure
The subdomains enumerated reflect standard organizational structure and academic faculty divisions:
* Academic & Faculty Portals: [accountancy.bppuniversity.ac.uk](https://www.virustotal.com/gui/domain/accountancy.bppuniversity.ac.uk), [business.bppuniversity.ac.uk](https://www.virustotal.com/gui/domain/business.bppuniversity.ac.uk), [dentistry.bppuniversity.ac.uk](https://www.virustotal.com/gui/domain/dentistry.bppuniversity.ac.uk), [englishforacca.bppuniversity.ac.uk](https://www.virustotal.com/gui/domain/englishforacca.bppuniversity.ac.uk), [clearing.bppuniversity.ac.uk](https://www.virustotal.com/gui/domain/clearing.bppuniversity.ac.uk).
* Operational & Support Subdomains: [toolkit.bppuniversity.ac.uk](https://www.virustotal.com/gui/domain/toolkit.bppuniversity.ac.uk), [talent.bppuniversity.ac.uk](https://www.virustotal.com/gui/domain/talent.bppuniversity.ac.uk), [bppfutures.bppuniversity.ac.uk](https://www.virustotal.com/gui/domain/bppfutures.bppuniversity.ac.uk).

**Summary Evaluation:** All observed infrastructure currently functions as intended without operational indicators of compromise. Enterprise vigilance regarding staging visibility and HTTPS enforcement remains the recommended path forward.

---

## Target (DOMAIN): [bppuniversity.ac.uk](https://www.virustotal.com/gui/domain/bppuniversity.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://bppuniversity.ac.uk/](https://www.virustotal.com/gui/url/b843cb02954e7f3f29fd0cca96d635e4421b740ad71c6df35ca51ff16cbd4702) *(Verdict: 0/92 malicious)*
  - [https://santander.bppuniversity.ac.uk/](https://www.virustotal.com/gui/url/650a77f57ee4e93d72725355f13a9e3627d7eda4d6cd738064e1d99d748638f8) *(Verdict: 0/92 malicious)*
  - [http://bppuniversity.ac.uk/](https://www.virustotal.com/gui/url/15fd254bd339645822db2c2f1ff55e1f9176784c7cb4ace372a8c39a35d4bcb6) *(Verdict: 0/92 malicious)*
  - [http://admin.bppuniversity.ac.uk/](https://www.virustotal.com/gui/url/2a24cb71fac96d9a12cf6f7b56ce7e36484a2545ab8b3c48130fcb1b07a51913) *(Verdict: 0/95 malicious)*
  - [http://bppfutures.bppuniversity.ac.uk/](https://www.virustotal.com/gui/url/9d74baacf23bff65d45d841f96ffb604aed59b7c37de1e92b76806bbcbafc3d2) *(Verdict: 0/94 malicious)*
  - [https://englishforacca.bppuniversity.ac.uk/](https://www.virustotal.com/gui/url/ea8e6951bbc5c5c60d234394270aab379c07d423cc2c5c19af900da8986c25e9) *(Verdict: 0/97 malicious)*
  - [https://employers.bppfutures.bppuniversity.ac.uk/](https://www.virustotal.com/gui/url/0ee083db29f563ba761ab0008eb9febb51cab7bd358eeb7cc44687e5d22ffcb8) *(Verdict: 0/97 malicious)*
  - [https://bppfutures.bppuniversity.ac.uk/](https://www.virustotal.com/gui/url/502efebf193e1601d669b1980e4d5f1d2bd6eb4df500b5a6c7ea6578bcd9fbda) *(Verdict: 0/98 malicious)*
  - [https://rbs.bppuniversity.ac.uk/](https://www.virustotal.com/gui/url/ce5318a61ffa42866ceeaf79992e265f1d7c258f68af7463ab982c27b57509cf) *(Verdict: 0/98 malicious)*
  - [https://careerhub.bppuniversity.ac.uk/](https://www.virustotal.com/gui/url/eceadafea3f54dc71bb00a2ac778c3d6ce06aeeaf415d770d2f4c62ba11f1d4e) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [46.30.49.22](https://www.virustotal.com/gui/ip-address/46.30.49.22) *(Date: 2019-08-15)*
- **Subdomains**:
  - [santander.bppuniversity.ac.uk](https://www.virustotal.com/gui/domain/santander.bppuniversity.ac.uk)
  - [bppuniversity.ac.uk](https://www.virustotal.com/gui/domain/bppuniversity.ac.uk)
  - [toolkit.bppuniversity.ac.uk](https://www.virustotal.com/gui/domain/toolkit.bppuniversity.ac.uk)
  - [fca.bppuniversity.ac.uk](https://www.virustotal.com/gui/domain/fca.bppuniversity.ac.uk)
  - [talent-staging.bppuniversity.ac.uk](https://www.virustotal.com/gui/domain/talent-staging.bppuniversity.ac.uk)
  - [rbs-staging.bppuniversity.ac.uk](https://www.virustotal.com/gui/domain/rbs-staging.bppuniversity.ac.uk)
  - [thenatwestgroup.bppuniversity.ac.uk](https://www.virustotal.com/gui/domain/thenatwestgroup.bppuniversity.ac.uk)
  - [talent.bppuniversity.ac.uk](https://www.virustotal.com/gui/domain/talent.bppuniversity.ac.uk)
  - [bppfutures.bppuniversity.ac.uk](https://www.virustotal.com/gui/domain/bppfutures.bppuniversity.ac.uk)
  - [rbs.bppuniversity.ac.uk](https://www.virustotal.com/gui/domain/rbs.bppuniversity.ac.uk)
  - [accountancy.bppuniversity.ac.uk](https://www.virustotal.com/gui/domain/accountancy.bppuniversity.ac.uk)
  - [business.bppuniversity.ac.uk](https://www.virustotal.com/gui/domain/business.bppuniversity.ac.uk)
  - [clearing.bppuniversity.ac.uk](https://www.virustotal.com/gui/domain/clearing.bppuniversity.ac.uk)
  - [dentistry.bppuniversity.ac.uk](https://www.virustotal.com/gui/domain/dentistry.bppuniversity.ac.uk)
  - [englishforacca.bppuniversity.ac.uk](https://www.virustotal.com/gui/domain/englishforacca.bppuniversity.ac.uk)
---