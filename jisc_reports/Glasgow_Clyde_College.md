# GTI Analysis Report
Generated on: 2026-07-31 13:06:33


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Academic Infrastructure Analysis

**Date:** July 31, 2026  
**Prepared by:** Senior Cyber Threat Intelligence Analyst  
**Source Telemetry:** VirusTotal / Google Threat Intelligence (GTI)

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted across seven target academic domains and associated digital infrastructure related to Glasgow Clyde College and its legacy constituent entities: [anniesland-fe.ac.uk](https://www.virustotal.com/gui/domain/anniesland-fe.ac.uk), [anniesland.ac.uk](https://www.virustotal.com/gui/domain/anniesland.ac.uk), [cardonald.ac.uk](https://www.virustotal.com/gui/domain/cardonald.ac.uk), [gclg.ac.uk](https://www.virustotal.com/gui/domain/gclg.ac.uk), [glasgowclyde.ac.uk](https://www.virustotal.com/gui/domain/glasgowclyde.ac.uk), [langside.ac.uk](https://www.virustotal.com/gui/domain/langside.ac.uk), and [myclyde.ac.uk](https://www.virustotal.com/gui/domain/myclyde.ac.uk).

The overall risk exposure across all primary evaluated domains is categorized as **NONE / LOW**. Every primary domain evaluated returned an assessment verdict of **UNDETECTED**, with 0 out of 91 security vendors flagging the domains as malicious. 

Telemetry indicates minimal anomalous activity across the subdomains and associated URLs evaluated:
- Out of 27 associated URL endpoints analyzed across all targets, 26 were confirmed completely clean by up to 98 security engines.
- A single isolated endpoint—[http://remote.glasgowclyde.ac.uk/](https://www.virustotal.com/gui/url/6baddbf389232e598950405c4c9a633b88b1ffdd2833f508bbce6ef40e5b6dce)—received a minimal detection flag (1 out of 93 security vendors), assessing it as a low-confidence false positive or low-severity flag on remote access web portal infrastructure.

Infrastructure resolution data shows a transition from legacy IP infrastructure shared across former institutional domains (such as [212.219.5.136](https://www.virustotal.com/gui/ip-address/212.219.5.136) active between 2015-01-11 and 2015-08-07) to modern server resolutions such as [139.162.197.215](https://www.virustotal.com/gui/ip-address/139.162.197.215) and [195.194.215.117](https://www.virustotal.com/gui/ip-address/195.194.215.117) recorded in late 2019.

---

## II. Threat Actors and Campaigns

Based strictly on the provided VirusTotal/GTI threat intelligence telemetry, **no explicit Threat Actors or Advanced Persistent Threat (APT) campaigns** were identified or linked to any of the primary targets, subdomains, or communication endpoints evaluated.

The absence of threat actor profiles, intrusion set mappings, or adversary attribution tags in the telemetry confirms that these educational domain assets are not currently observed operating as command-and-control (C2) nodes, active malware distribution vectors, or campaign targets within the analyzed dataset.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps

1. **Verify Remote Access Infrastructure Configuration**:
   Inspect the configuration and access controls on [http://remote.glasgowclyde.ac.uk/](https://www.virustotal.com/gui/url/6baddbf389232e598950405c4c9a633b88b1ffdd2833f508bbce6ef40e5b6dce). Ensure that unencrypted HTTP access is forced to HTTPS with modern TLS cipher suites and that appropriate Multi-Factor Authentication (MFA) is enforced on all remote access login interface endpoints.
2. **Review Legacy Domain DNS & Routing**:
   Audit the DNS records and hosting status for legacy institutional domains such as [anniesland.ac.uk](https://www.virustotal.com/gui/domain/anniesland.ac.uk), [cardonald.ac.uk](https://www.virustotal.com/gui/domain/cardonald.ac.uk), and [langside.ac.uk](https://www.virustotal.com/gui/domain/langside.ac.uk) that historically resolved to [212.219.5.136](https://www.virustotal.com/gui/ip-address/212.219.5.136). Ensure dangling DNS records are purged to prevent domain hijacking or subdomain takeover risks.
3. **Subdomain Access Control & Monitoring**:
   Conduct routine security assessments on sensitive operational subdomains including developer, internal administrative, and portal services such as [gcagitlab.glasgowclyde.ac.uk](https://www.virustotal.com/gui/domain/gcagitlab.glasgowclyde.ac.uk), [sysdev-apps2.glasgowclyde.ac.uk](https://www.virustotal.com/gui/domain/sysdev-apps2.glasgowclyde.ac.uk), and [enterpriseenrollment.myclyde.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.myclyde.ac.uk).

### Draft YARA Rule Syntax

While no malicious binary payloads or file samples were present in the provided dataset, the following detection rule detects references or configuration strings related to the flagged remote infrastructure in network streams or memory space:

```yara
rule Detect_GlasgowClyde_Remote_Endpoint {
    meta:
        description = "Detects references to Glasgow Clyde remote access portal infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Low"
    strings:
        $remote_url = "remote.glasgowclyde.ac.uk" ascii wide
    condition:
        $remote_url
}
```

### Network Indicator Monitoring Candidates

The following infrastructure endpoints and resolution addresses should be monitored or reviewed in perimeter logging:

* **URL Candidates for Review**:
  * [http://remote.glasgowclyde.ac.uk/](https://www.virustotal.com/gui/url/6baddbf389232e598950405c4c9a633b88b1ffdd2833f508bbce6ef40e5b6dce) *(1/93 vendor detections)*
* **Historical Infrastructure IP Addresses (Monitoring/Audit)**:
  * [139.162.197.215](https://www.virustotal.com/gui/ip-address/139.162.197.215) *(Resolved: 2019-11-14)*
  * [195.194.215.117](https://www.virustotal.com/gui/ip-address/195.194.215.117) *(Resolved: 2019-10-22)*
  * [212.219.5.136](https://www.virustotal.com/gui/ip-address/212.219.5.136) *(Legacy Resolution: 2015)*

---

## IV. Key Threats Identified

A thorough breakdown of threats categorized by severity based on vendor detection counts and telemetry data:

### Critical Severity
*No threats identified in this category.* No malicious executable binary files, malware payloads, file hashes, or high-confidence malicious targets were detected.

### High Severity
*No threats identified in this category.*

### Medium Severity
*No threats identified in this category.*

### Low / Suspicious Severity

* **[http://remote.glasgowclyde.ac.uk/](https://www.virustotal.com/gui/url/6baddbf389232e598950405c4c9a633b88b1ffdd2833f508bbce6ef40e5b6dce)**
  * **Verdict**: 1 / 93 Security Vendors Flagged
  * **Category**: Remote Access Endpoint / Login Portal
  * **Analysis**: This URL represents an unencrypted HTTP remote access interface for Glasgow Clyde College. Single-vendor flagging on high-volume security vendor engines typically signifies a low-confidence false positive, heuristic URL reputation flag, or automated flagging based on exposed remote portal login pages over non-SSL HTTP. No executable file hashes or malicious artifacts are directly associated with this URL in the provided telemetry.

---

## V. Undetected / Benign Observations

The vast majority of the aggregated telemetry data consists of benign administrative, learning management, and enterprise educational web infrastructure. All 7 root target domains maintained a **0/91 (UNDETECTED)** score with a severity rating of **NONE**.

### 1. Primary Target Domains Assessment
* **[anniesland-fe.ac.uk](https://www.virustotal.com/gui/domain/anniesland-fe.ac.uk)**: Verdict 0/91 (Undetected, Severity: NONE).
* **[anniesland.ac.uk](https://www.virustotal.com/gui/domain/anniesland.ac.uk)**: Verdict 0/91 (Undetected, Severity: NONE). Communicates with [http://anniesland.ac.uk/](https://www.virustotal.com/gui/url/5ea25f5640b0f435eadfde8209a2340a61e4747f53955aaa40f8dba32e7adf9f) (0/96 malicious). Historically resolved to [212.219.5.136](https://www.virustotal.com/gui/ip-address/212.219.5.136) (2015-01-11). Subdomains include [learn.anniesland.ac.uk](https://www.virustotal.com/gui/domain/learn.anniesland.ac.uk) and [www.anniesland.ac.uk](https://www.virustotal.com/gui/domain/www.anniesland.ac.uk).
* **[cardonald.ac.uk](https://www.virustotal.com/gui/domain/cardonald.ac.uk)**: Verdict 0/91 (Undetected, Severity: NONE). Communicates with [http://www.cardonald.ac.uk/](https://www.virustotal.com/gui/url/e791648172a30897622ad2aa5dc33ef13b43f71fa3d520f3a35b7e4c9ff70c77) (0/96) and [http://cardonald.ac.uk/](https://www.virustotal.com/gui/url/3da1e892c97873ebff67d367e9dd8688c31349cd3f5df16d66a751aa660c8b59) (0/96). Historically resolved to [212.219.5.136](https://www.virustotal.com/gui/ip-address/212.219.5.136) (2015-06-30). Subdomains include [cardshibidp.cardonald.ac.uk](https://www.virustotal.com/gui/domain/cardshibidp.cardonald.ac.uk), [commerce.cardonald.ac.uk](https://www.virustotal.com/gui/domain/commerce.cardonald.ac.uk), and [www.cardonald.ac.uk](https://www.virustotal.com/gui/domain/www.cardonald.ac.uk).
* **[gclg.ac.uk](https://www.virustotal.com/gui/domain/gclg.ac.uk)**: Verdict 0/91 (Undetected, Severity: NONE).
* **[glasgowclyde.ac.uk](https://www.virustotal.com/gui/domain/glasgowclyde.ac.uk)**: Verdict 0/91 (Undetected, Severity: NONE). Resolves to [139.162.197.215](https://www.virustotal.com/gui/ip-address/139.162.197.215) (2019-11-14) and [212.219.5.136](https://www.virustotal.com/gui/ip-address/212.219.5.136) (2015-02-03).
* **[langside.ac.uk](https://www.virustotal.com/gui/domain/langside.ac.uk)**: Verdict 0/91 (Undetected, Severity: NONE). Resolved to [212.219.5.136](https://www.virustotal.com/gui/ip-address/212.219.5.136) (2015-08-07). Subdomains include [email.langside.ac.uk](https://www.virustotal.com/gui/domain/email.langside.ac.uk), [langsidens1.langside.ac.uk](https://www.virustotal.com/gui/domain/langsidens1.langside.ac.uk), [langsidens2.langside.ac.uk](https://www.virustotal.com/gui/domain/langsidens2.langside.ac.uk), and [www.langside.ac.uk](https://www.virustotal.com/gui/domain/www.langside.ac.uk).
* **[myclyde.ac.uk](https://www.virustotal.com/gui/domain/myclyde.ac.uk)**: Verdict 0/91 (Undetected, Severity: NONE). Resolves to [195.194.215.117](https://www.virustotal.com/gui/ip-address/195.194.215.117) (2019-10-22). Subdomains include [myclyde.ac.uk](https://www.virustotal.com/gui/domain/myclyde.ac.uk) and [enterpriseenrollment.myclyde.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.myclyde.ac.uk).

### 2. Benign Associated URLs Assessment
All evaluated operational and user URLs demonstrated clean vendor verdicts across security scanners:
* **Main & Student Web Resources**:
  * [https://glasgowclyde.ac.uk/](https://www.virustotal.com/gui/url/fd78714f61e1b3066341e6a8c4eb58f11eab7f53b4c7d876dca7b61f23a3d968) *(0/92 malicious)*
  * [https://www.glasgowclyde.ac.uk/](https://www.virustotal.com/gui/url/bcd2a56a555a20c82e615a5c297074edb3eb9a28b248b11da3bb5f359550a412) *(0/98 malicious)*
  * [http://www.glasgowclyde.ac.uk/](https://www.virustotal.com/gui/url/e3e6519c0e2de53a898147e803168f0d4ed0c0b05b229c39c324a6c947b82ada) *(0/98 malicious)*
  * [http://glasgowclyde.ac.uk/](https://www.virustotal.com/gui/url/17e942dcc33533b956050023068962033a5e3f850169085693fa1bb15ddfbbba) *(0/92 malicious)*
  * [https://students.glasgowclyde.ac.uk/](https://www.virustotal.com/gui/url/dc69744137f269553db2ba2ba0f651c594ede8b831f707b5d39b8a81cd64c197) *(0/98 malicious)*
* **Operational & Identity Portals**:
  * [https://idp.glasgowclyde.ac.uk/](https://www.virustotal.com/gui/url/9b6b2a05df65176238553873dcb1be0a980bae76f4ab12a7335d88633f62d729) *(0/96 malicious)*
  * [https://buspass.glasgowclyde.ac.uk/](https://www.virustotal.com/gui/url/b6ff7fd4c7dea2927f6fccb66c709fdd0a1dc0aed33098559221812950c03e34) *(0/98 malicious)*
  * [http://roombooking.glasgowclyde.ac.uk/](https://www.virustotal.com/gui/url/fcca0e4061693304604f73565b9907999bf69bd5cf82ffc6d2c9bc1c340b8efb) *(0/98 malicious)*
  * [https://reportandsupport.glasgowclyde.ac.uk/](https://www.virustotal.com/gui/url/15095fde57e7e32a277641908b3faea164cdf9cff26f0f68a539f6bb151bb963) *(0/97 malicious)*
  * [http://funding.glasgowclyde.ac.uk/](https://www.virustotal.com/gui/url/5de237bd7ff4d47303eae8b6409ee46dae0ea9cbff35f27f96cf80a517524415) *(0/97 malicious)*
  * User endpoints: [http://emaclean@glasgowclyde.ac.uk/](https://www.virustotal.com/gui/url/202d44d07b331175756de25baf07432d5671145aa147640a8c0f3aa7b416f6f5) *(0/98)*, [http://sspence@glasgowclyde.ac.uk/](https://www.virustotal.com/gui/url/c8f3a845fe066bb41551fcbbf69a143364ff9c0668c0b6595953d16820e49e89) *(0/98)*
* **MyClyde Educational LMS Platform Services**:
  * [http://myclyde.ac.uk/](https://www.virustotal.com/gui/url/3dc3021e4e4047b30a291c543d53c0364002a7fbdfa1fc11d70f76dab8320169) *(0/91)*
  * [92db7f4eb144a3df6697923088992139d82d4547d79e033f39b984d944ac319c](https://www.virustotal.com/gui/url/92db7f4eb144a3df6697923088992139d82d4547d79e033f39b984d944ac319c) *(Undetected)*
  * [https://myclyde.ac.uk/](https://www.virustotal.com/gui/url/3f8050c66a995d38248690ab14c91f01c907565b0506e388b06fe8243cc20f34) *(0/83)*
  * [https://myclyde.ac.uk/my/](https://www.virustotal.com/gui/url/aa418dfcb0ad37625af3919a6afcdbed1758f9cc42c6dc1af3b2ae6ad2f79b23) *(0/82)*
  * [https://myclyde.ac.uk/mod/book/view.php?id=7410](https://www.virustotal.com/gui/url/9bfc15703e0e936e6d3a50d46968705a1fd1f567505d74ad25943153781749a7) *(0/91)*
  * [https://myclyde.ac.uk/user/view.php?id=952](https://www.virustotal.com/gui/url/1bbb0e7392e922bde198f638589f9b929e62e1073eeb00c3e91b0a25b30da9f7) *(0/93)*
  * [https://myclyde.ac.uk/course/view.php?id=139](https://www.virustotal.com/gui/url/7dc1dc6f11d627d7026dda906528c7b463f9b2fa14169c5657fa5e01582f9ee6) *(0/93)*
  * [https://myclyde.ac.uk/mod/book/view.php?id=7431](https://www.virustotal.com/gui/url/1a54b2b683821ac21fc5c46bb8dc1dcc5d5689b8ec5b07fec9b35512add3c1ce) *(0/93)*
  * [https://myclyde.ac.uk/my/index.php?time=1604188800](https://www.virustotal.com/gui/url/f59b4ceb8e1e941affef18f7a78ceb01982c8e25ad62485814c319213e62f037) *(0/93)*
  * [https://myclyde.ac.uk/my/index.php?time=1546300800](https://www.virustotal.com/gui/url/5a3c6a1052ef69cfb370a94a1d3a766920356a356d7614649ba28cece250c615) *(0/93)*
  * [https://myclyde.ac.uk/message/index.php?user=2895&id=2897](https://www.virustotal.com/gui/url/a4228c3457d15aca3218ab63325506df51172834d5e5bb25ed553660e9b00419) *(0/79)*
  * [http://myclyde.ac.uk/mod/folder/download_folder.php](https://www.virustotal.com/gui/url/c4577daf667da45fa5e5fcccfa7084f4ae219fd4cc2d51ed78548d0b2c0f87db) *(0/68)*

### 3. Active Subdomain Infrastructure
Additional benign subdomains identified in network topology include administrative, internal systems development, and training platforms:
* [actionforchildren.glasgowclyde.ac.uk](https://www.virustotal.com/gui/domain/actionforchildren.glasgowclyde.ac.uk)
* [sysdev-stafftrain.glasgowclyde.ac.uk](https://www.virustotal.com/gui/domain/sysdev-stafftrain.glasgowclyde.ac.uk)
* [sport.glasgowclyde.ac.uk](https://www.virustotal.com/gui/domain/sport.glasgowclyde.ac.uk)
* [coach.glasgowclyde.ac.uk](https://www.virustotal.com/gui/domain/coach.glasgowclyde.ac.uk)
* [unitelive.glasgowclyde.ac.uk](https://www.virustotal.com/gui/domain/unitelive.glasgowclyde.ac.uk)
* [sysdev-apps2.glasgowclyde.ac.uk](https://www.virustotal.com/gui/domain/sysdev-apps2.glasgowclyde.ac.uk)
* [sysdev-eventsadmin.glasgowclyde.ac.uk](https://www.virustotal.com/gui/domain/sysdev-eventsadmin.glasgowclyde.ac.uk)
* [buspass.glasgowclyde.ac.uk](https://www.virustotal.com/gui/domain/buspass.glasgowclyde.ac.uk)
* [register.glasgowclyde.ac.uk](https://www.virustotal.com/gui/domain/register.glasgowclyde.ac.uk)
* [devicesecurity.glasgowclyde.ac.uk](https://www.virustotal.com/gui/domain/devicesecurity.glasgowclyde.ac.uk)
* [gcc-webdev-acme.glasgowclyde.ac.uk](https://www.virustotal.com/gui/domain/gcc-webdev-acme.glasgowclyde.ac.uk)
* [gcagitlab.glasgowclyde.ac.uk](https://www.virustotal.com/gui/domain/gcagitlab.glasgowclyde.ac.uk)
* [gccvolunteer.glasgowclyde.ac.uk](https://www.virustotal.com/gui/domain/gccvolunteer.glasgowclyde.ac.uk)
* [idcards.glasgowclyde.ac.uk](https://www.virustotal.com/gui/domain/idcards.glasgowclyde.ac.uk)
* [cpd.glasgowclyde.ac.uk](https://www.virustotal.com/gui/domain/cpd.glasgowclyde.ac.uk)

---

## Target (DOMAIN): [anniesland-fe.ac.uk](https://www.virustotal.com/gui/domain/anniesland-fe.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [anniesland.ac.uk](https://www.virustotal.com/gui/domain/anniesland.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://anniesland.ac.uk/](https://www.virustotal.com/gui/url/5ea25f5640b0f435eadfde8209a2340a61e4747f53955aaa40f8dba32e7adf9f) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [212.219.5.136](https://www.virustotal.com/gui/ip-address/212.219.5.136) *(Date: 2015-01-11)*
- **Subdomains**:
  - [learn.anniesland.ac.uk](https://www.virustotal.com/gui/domain/learn.anniesland.ac.uk)
  - [www.anniesland.ac.uk](https://www.virustotal.com/gui/domain/www.anniesland.ac.uk)
---
## Target (DOMAIN): [cardonald.ac.uk](https://www.virustotal.com/gui/domain/cardonald.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.cardonald.ac.uk/](https://www.virustotal.com/gui/url/e791648172a30897622ad2aa5dc33ef13b43f71fa3d520f3a35b7e4c9ff70c77) *(Verdict: 0/96 malicious)*
  - [http://cardonald.ac.uk/](https://www.virustotal.com/gui/url/3da1e892c97873ebff67d367e9dd8688c31349cd3f5df16d66a751aa660c8b59) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [212.219.5.136](https://www.virustotal.com/gui/ip-address/212.219.5.136) *(Date: 2015-06-30)*
- **Subdomains**:
  - [cardshibidp.cardonald.ac.uk](https://www.virustotal.com/gui/domain/cardshibidp.cardonald.ac.uk)
  - [commerce.cardonald.ac.uk](https://www.virustotal.com/gui/domain/commerce.cardonald.ac.uk)
  - [www.cardonald.ac.uk](https://www.virustotal.com/gui/domain/www.cardonald.ac.uk)
---
## Target (DOMAIN): [gclg.ac.uk](https://www.virustotal.com/gui/domain/gclg.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [glasgowclyde.ac.uk](https://www.virustotal.com/gui/domain/glasgowclyde.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://remote.glasgowclyde.ac.uk/](https://www.virustotal.com/gui/url/6baddbf389232e598950405c4c9a633b88b1ffdd2833f508bbce6ef40e5b6dce) *(Verdict: 1/93 malicious)*
  - [https://glasgowclyde.ac.uk/](https://www.virustotal.com/gui/url/fd78714f61e1b3066341e6a8c4eb58f11eab7f53b4c7d876dca7b61f23a3d968) *(Verdict: 0/92 malicious)*
  - [https://students.glasgowclyde.ac.uk/](https://www.virustotal.com/gui/url/dc69744137f269553db2ba2ba0f651c594ede8b831f707b5d39b8a81cd64c197) *(Verdict: 0/98 malicious)*
  - [http://www.glasgowclyde.ac.uk/](https://www.virustotal.com/gui/url/e3e6519c0e2de53a898147e803168f0d4ed0c0b05b229c39c324a6c947b82ada) *(Verdict: 0/98 malicious)*
  - [http://emaclean@glasgowclyde.ac.uk/](https://www.virustotal.com/gui/url/202d44d07b331175756de25baf07432d5671145aa147640a8c0f3aa7b416f6f5) *(Verdict: 0/98 malicious)*
  - [https://buspass.glasgowclyde.ac.uk/](https://www.virustotal.com/gui/url/b6ff7fd4c7dea2927f6fccb66c709fdd0a1dc0aed33098559221812950c03e34) *(Verdict: 0/98 malicious)*
  - [https://www.glasgowclyde.ac.uk/](https://www.virustotal.com/gui/url/bcd2a56a555a20c82e615a5c297074edb3eb9a28b248b11da3bb5f359550a412) *(Verdict: 0/98 malicious)*
  - [http://roombooking.glasgowclyde.ac.uk/](https://www.virustotal.com/gui/url/fcca0e4061693304604f73565b9907999bf69bd5cf82ffc6d2c9bc1c340b8efb) *(Verdict: 0/98 malicious)*
  - [http://glasgowclyde.ac.uk/](https://www.virustotal.com/gui/url/17e942dcc33533b956050023068962033a5e3f850169085693fa1bb15ddfbbba) *(Verdict: 0/92 malicious)*
  - [http://sspence@glasgowclyde.ac.uk/](https://www.virustotal.com/gui/url/c8f3a845fe066bb41551fcbbf69a143364ff9c0668c0b6595953d16820e49e89) *(Verdict: 0/98 malicious)*
  - [https://reportandsupport.glasgowclyde.ac.uk/](https://www.virustotal.com/gui/url/15095fde57e7e32a277641908b3faea164cdf9cff26f0f68a539f6bb151bb963) *(Verdict: 0/97 malicious)*
  - [http://funding.glasgowclyde.ac.uk/](https://www.virustotal.com/gui/url/5de237bd7ff4d47303eae8b6409ee46dae0ea9cbff35f27f96cf80a517524415) *(Verdict: 0/97 malicious)*
  - [https://idp.glasgowclyde.ac.uk/](https://www.virustotal.com/gui/url/9b6b2a05df65176238553873dcb1be0a980bae76f4ab12a7335d88633f62d729) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [139.162.197.215](https://www.virustotal.com/gui/ip-address/139.162.197.215) *(Date: 2019-11-14)*
  - [212.219.5.136](https://www.virustotal.com/gui/ip-address/212.219.5.136) *(Date: 2015-02-03)*
- **Subdomains**:
  - [actionforchildren.glasgowclyde.ac.uk](https://www.virustotal.com/gui/domain/actionforchildren.glasgowclyde.ac.uk)
  - [sysdev-stafftrain.glasgowclyde.ac.uk](https://www.virustotal.com/gui/domain/sysdev-stafftrain.glasgowclyde.ac.uk)
  - [sport.glasgowclyde.ac.uk](https://www.virustotal.com/gui/domain/sport.glasgowclyde.ac.uk)
  - [coach.glasgowclyde.ac.uk](https://www.virustotal.com/gui/domain/coach.glasgowclyde.ac.uk)
  - [unitelive.glasgowclyde.ac.uk](https://www.virustotal.com/gui/domain/unitelive.glasgowclyde.ac.uk)
  - [sysdev-apps2.glasgowclyde.ac.uk](https://www.virustotal.com/gui/domain/sysdev-apps2.glasgowclyde.ac.uk)
  - [sysdev-eventsadmin.glasgowclyde.ac.uk](https://www.virustotal.com/gui/domain/sysdev-eventsadmin.glasgowclyde.ac.uk)
  - [buspass.glasgowclyde.ac.uk](https://www.virustotal.com/gui/domain/buspass.glasgowclyde.ac.uk)
  - [register.glasgowclyde.ac.uk](https://www.virustotal.com/gui/domain/register.glasgowclyde.ac.uk)
  - [devicesecurity.glasgowclyde.ac.uk](https://www.virustotal.com/gui/domain/devicesecurity.glasgowclyde.ac.uk)
  - [gcc-webdev-acme.glasgowclyde.ac.uk](https://www.virustotal.com/gui/domain/gcc-webdev-acme.glasgowclyde.ac.uk)
  - [gcagitlab.glasgowclyde.ac.uk](https://www.virustotal.com/gui/domain/gcagitlab.glasgowclyde.ac.uk)
  - [gccvolunteer.glasgowclyde.ac.uk](https://www.virustotal.com/gui/domain/gccvolunteer.glasgowclyde.ac.uk)
  - [idcards.glasgowclyde.ac.uk](https://www.virustotal.com/gui/domain/idcards.glasgowclyde.ac.uk)
  - [cpd.glasgowclyde.ac.uk](https://www.virustotal.com/gui/domain/cpd.glasgowclyde.ac.uk)
---
## Target (DOMAIN): [langside.ac.uk](https://www.virustotal.com/gui/domain/langside.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [212.219.5.136](https://www.virustotal.com/gui/ip-address/212.219.5.136) *(Date: 2015-08-07)*
- **Subdomains**:
  - [email.langside.ac.uk](https://www.virustotal.com/gui/domain/email.langside.ac.uk)
  - [langsidens1.langside.ac.uk](https://www.virustotal.com/gui/domain/langsidens1.langside.ac.uk)
  - [langsidens2.langside.ac.uk](https://www.virustotal.com/gui/domain/langsidens2.langside.ac.uk)
  - [www.langside.ac.uk](https://www.virustotal.com/gui/domain/www.langside.ac.uk)
---
## Target (DOMAIN): [myclyde.ac.uk](https://www.virustotal.com/gui/domain/myclyde.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://myclyde.ac.uk/](https://www.virustotal.com/gui/url/3dc3021e4e4047b30a291c543d53c0364002a7fbdfa1fc11d70f76dab8320169) *(Verdict: 0/91 malicious)*
  - [92db7f4eb144a3df6697923088992139d82d4547d79e033f39b984d944ac319c](https://www.virustotal.com/gui/url/92db7f4eb144a3df6697923088992139d82d4547d79e033f39b984d944ac319c) *(Verdict: Undetected)*
  - [https://myclyde.ac.uk/mod/book/view.php?id=7410](https://www.virustotal.com/gui/url/9bfc15703e0e936e6d3a50d46968705a1fd1f567505d74ad25943153781749a7) *(Verdict: 0/91 malicious)*
  - [https://myclyde.ac.uk/user/view.php?id=952](https://www.virustotal.com/gui/url/1bbb0e7392e922bde198f638589f9b929e62e1073eeb00c3e91b0a25b30da9f7) *(Verdict: 0/93 malicious)*
  - [https://myclyde.ac.uk/course/view.php?id=139](https://www.virustotal.com/gui/url/7dc1dc6f11d627d7026dda906528c7b463f9b2fa14169c5657fa5e01582f9ee6) *(Verdict: 0/93 malicious)*
  - [https://myclyde.ac.uk/mod/book/view.php?id=7431](https://www.virustotal.com/gui/url/1a54b2b683821ac21fc5c46bb8dc1dcc5d5689b8ec5b07fec9b35512add3c1ce) *(Verdict: 0/93 malicious)*
  - [https://myclyde.ac.uk/my/index.php?time=1604188800](https://www.virustotal.com/gui/url/f59b4ceb8e1e941affef18f7a78ceb01982c8e25ad62485814c319213e62f037) *(Verdict: 0/93 malicious)*
  - [https://myclyde.ac.uk/my/index.php?time=1546300800](https://www.virustotal.com/gui/url/5a3c6a1052ef69cfb370a94a1d3a766920356a356d7614649ba28cece250c615) *(Verdict: 0/93 malicious)*
  - [https://myclyde.ac.uk/](https://www.virustotal.com/gui/url/3f8050c66a995d38248690ab14c91f01c907565b0506e388b06fe8243cc20f34) *(Verdict: 0/83 malicious)*
  - [https://myclyde.ac.uk/my/](https://www.virustotal.com/gui/url/aa418dfcb0ad37625af3919a6afcdbed1758f9cc42c6dc1af3b2ae6ad2f79b23) *(Verdict: 0/82 malicious)*
  - [https://myclyde.ac.uk/message/index.php?user=2895&id=2897](https://www.virustotal.com/gui/url/a4228c3457d15aca3218ab63325506df51172834d5e5bb25ed553660e9b00419) *(Verdict: 0/79 malicious)*
  - [http://myclyde.ac.uk/mod/folder/download_folder.php](https://www.virustotal.com/gui/url/c4577daf667da45fa5e5fcccfa7084f4ae219fd4cc2d51ed78548d0b2c0f87db) *(Verdict: 0/68 malicious)*
- **IP / Domain Resolutions**:
  - [195.194.215.117](https://www.virustotal.com/gui/ip-address/195.194.215.117) *(Date: 2019-10-22)*
- **Subdomains**:
  - [myclyde.ac.uk](https://www.virustotal.com/gui/domain/myclyde.ac.uk)
  - [enterpriseenrollment.myclyde.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.myclyde.ac.uk)
---