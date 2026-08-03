# GTI Analysis Report
Generated on: 2026-07-31 13:16:52


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence & Attack Surface Analysis

**Date:** July 31, 2026  
**Prepared by:** Senior Cyber Threat Intelligence Analyst  
**Focus Targets:** [londonscreenacademy.ac.uk](https://www.virustotal.com/gui/domain/londonscreenacademy.ac.uk) | [lsa.ac.uk](https://www.virustotal.com/gui/domain/lsa.ac.uk)

---

## I. Executive Summary

A comprehensive threat intelligence evaluation was performed on the web infrastructure associated with London Screen Academy, specifically analyzing the domains [londonscreenacademy.ac.uk](https://www.virustotal.com/gui/domain/londonscreenacademy.ac.uk) and [lsa.ac.uk](https://www.virustotal.com/gui/domain/lsa.ac.uk). 

Across both target domains, multi-vendor security analysis resulted in an overall verdict of **UNDETECTED** with a **0/91 security vendor detection rate** and a risk severity rating of **NONE**. Threat telemetry confirms that none of the public-facing URLs, associated IP addresses, or registered subdomains are currently flagged for malicious hosting, command-and-control (C2) activity, phishing, or malware distribution.

The organization's infrastructure is hosted across legitimate enterprise Cloud Delivery Networks (CDNs) and cloud hosting services, primarily Amazon Web Services (AWS CloudFront) and Squarespace. While no malicious activity was detected, the presence of operational subdomains handling remote access, code repositories, and user portals presents a potential attack surface that requires ongoing security monitoring and access controls.

---

## II. Threat Actors and Campaigns

Based strictly on the aggregated telemetry provided in the dataset, **no active Threat Actors or malicious Campaigns** were identified in association with [londonscreenacademy.ac.uk](https://www.virustotal.com/gui/domain/londonscreenacademy.ac.uk) or [lsa.ac.uk](https://www.virustotal.com/gui/domain/lsa.ac.uk).

### Operational Context Analysis:
* **No Advanced Persistent Threat (APT) Attribution:** There are no correlations pointing to known state-sponsored or cybercrime actors leveraging this infrastructure as compromised relays, dead-drop resolvers, or phishing mirrors.
* **No Typosquatting / Malicious Infrastructure Mapping:** The domains and subdomains listed represent official educational assets and legitimate third-party content delivery networks (e.g., AWS CloudFront, Squarespace).

---

## III. Actionable Summary

To maintain the clean security posture of the environment and mitigate future attack surface vulnerabilities, the following prioritized remediation and posture management steps are recommended:

### Prioritized Remediation & Hardening Steps

1. **Secure Administrative & Development Subdomains (High Priority)**
   * Enforce Multi-Factor Authentication (MFA) and IP whitelisting or Zero Trust Network Access (ZTNA) solutions on administrative subdomains such as [remote.lsa.ac.uk](https://www.virustotal.com/gui/domain/remote.lsa.ac.uk), [gateway.lsa.ac.uk](https://www.virustotal.com/gui/domain/gateway.lsa.ac.uk), and [gitlab.lsa.ac.uk](https://www.virustotal.com/gui/domain/gitlab.lsa.ac.uk). Ensure these interfaces are not vulnerable to credential stuffing or unauthenticated remote code execution.

2. **Subdomain Hijacking & DNS Hygiene (Medium Priority)**
   * Conduct periodic audits of legacy subdomains (e.g., [af.lsa.ac.uk](https://www.virustotal.com/gui/domain/af.lsa.ac.uk), [sites.londonscreenacademy.ac.uk](https://www.virustotal.com/gui/domain/sites.londonscreenacademy.ac.uk)) to ensure CNAME records do not point to decommissioned cloud instances (preventing dangling DNS / subdomain takeover risks).

3. **Cloud Edge & CDN Configuration Rules (Medium Priority)**
   * Ensure AWS CloudFront distributions routing to IPs such as [52.85.79.66](https://www.virustotal.com/gui/ip-address/52.85.79.66) and [13.249.87.21](https://www.virustotal.com/gui/ip-address/13.249.87.21) enforce TLS 1.2+ encryption, strict HTTP Strict Transport Security (HSTS) headers, and Cloud WAF protections against web application attacks.

### Proactive Threat Hunting YARA Rule

Since no malicious payload files were detected in the threat telemetry, the following proactive threat hunting YARA rule is provided to detect potential phishing landing pages or rogue HTML templates designed to impersonate London Screen Academy login interfaces:

```yara
rule ThreatHunting_LSA_Phishing_LandingPage {
    meta:
        description = "Detects potential credential phishing pages or unauthorized web portals targeting London Screen Academy"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
    strings:
        $org1 = "London Screen Academy" ascii wide nocase
        $org2 = "lsa.ac.uk" ascii wide nocase
        $form1 = "type=\"password\"" ascii wide nocase
        $form2 = "type='password'" ascii wide nocase
        $auth1 = "login" ascii wide nocase
        $auth2 = "sign in" ascii wide nocase
    condition:
        all of ($org*) and any of ($form*) and any of ($auth*)
}
```

### Network Blocklist Candidates

* **Malicious IPs & Domains:** **None**. There are zero malicious IPs or domains identified in the analyzed dataset.
* **Network Monitoring Watchlist (Legitimate Infrastructure):** Do **NOT** block these IPs/domains automatically, as doing so will disrupt operational availability. However, monitor traffic to these endpoints for unusual outbound data volumes or anomalous authorization requests:
  * AWS CloudFront IP Pools: [52.85.79.66](https://www.virustotal.com/gui/ip-address/52.85.79.66), [52.85.79.75](https://www.virustotal.com/gui/ip-address/52.85.79.75), [13.227.44.92](https://www.virustotal.com/gui/ip-address/13.227.44.92), [13.249.87.21](https://www.virustotal.com/gui/ip-address/13.249.87.21), [13.249.134.25](https://www.virustotal.com/gui/ip-address/13.249.134.25), [99.84.254.111](https://www.virustotal.com/gui/ip-address/99.84.254.111)
  * Squarespace Hosting IPs: [198.49.23.144](https://www.virustotal.com/gui/ip-address/198.49.23.144), [198.49.23.145](https://www.virustotal.com/gui/ip-address/198.49.23.145), [198.185.159.144](https://www.virustotal.com/gui/ip-address/198.185.159.144), [198.185.159.145](https://www.virustotal.com/gui/ip-address/198.185.159.145)

---

## IV. Key Threats Identified

The risk assessment of the infrastructure reveals no active malware or threat actor indicators. The overall threat profile is categorized below by risk severity:

### Critical Severity Threats
* **None Identified** (0/91 security vendors flagged target domains).

### High Severity Threats
* **None Identified**.

### Medium Severity Threats
* **None Identified**.

### Low / Informational Vulnerabilities (Attack Surface Risk)

While no malicious behavior is present, exposure of sensitive internal infrastructure subdomains presents a reconnaissance opportunity for external adversaries:

| Target Endpoint / Subdomain | Threat Classification | Risk Factor & Description |
| :--- | :--- | :--- |
| [remote.lsa.ac.uk](https://www.virustotal.com/gui/domain/remote.lsa.ac.uk) | Informational Risk | Public remote access portal; potential target for targeted password spraying and brute-force campaigns. |
| [gitlab.lsa.ac.uk](https://www.virustotal.com/gui/domain/gitlab.lsa.ac.uk) | Informational Risk | Source code repository instance; exposure of repository login endpoints could risk intellectual property leak if misconfigured. |
| [gateway.lsa.ac.uk](https://www.virustotal.com/gui/domain/gateway.lsa.ac.uk) | Informational Risk | Internal network gateway; vulnerable to edge device scanning and exploitation attempts. |
| [portal.lsa.ac.uk](https://www.virustotal.com/gui/domain/portal.lsa.ac.uk) / [selfservice.lsa.ac.uk](https://www.virustotal.com/gui/domain/selfservice.lsa.ac.uk) | Informational Risk | User identity management and student/staff self-service portals; high-value targets for credential phishing pages. |

---

## V. Undetected/Benign Observations

Detailed breakdown of verified benign assets, web URLs, IP resolutions, and subdomain structure.

### 1. Primary Target Domain Analysis
* **[londonscreenacademy.ac.uk](https://www.virustotal.com/gui/domain/londonscreenacademy.ac.uk)**
  * **Detection Status:** 0/91 Vendors (UNDETECTED)
  * **Severity:** NONE
  * **Associated URL:** [http://londonscreenacademy.ac.uk/](https://www.virustotal.com/gui/url/b09023d51a6b45ef98405e9064b9f9df8f34e8a502b0abc47f016c76ae5527ca) (0/71 detection rate)
* **[lsa.ac.uk](https://www.virustotal.com/gui/domain/lsa.ac.uk)**
  * **Detection Status:** 0/91 Vendors (UNDETECTED)
  * **Severity:** NONE

### 2. Communicating URLs & Web Endpoints
All scanned web paths associated with [lsa.ac.uk](https://www.virustotal.com/gui/domain/lsa.ac.uk) returned completely benign vendor results:
* [https://lsa.ac.uk/](https://www.virustotal.com/gui/url/fe63eafcc76aac75e5dfb40e167ebd293e8b5705ea314792f17c5785246565a8) *(0/92 malicious)*
* [http://www.lsa.ac.uk/](https://www.virustotal.com/gui/url/e44983014b51f046115ed6fe87c4668de7c9edbfd04a041338ba804cac704caa) *(0/93 malicious)*
* [https://www.lsa.ac.uk/](https://www.virustotal.com/gui/url/c3fe9ada499a0e81215c21da6fae6b69b5c2193818a18e6ef302b372e20d7979) *(0/95 malicious)*
* [http://lsa.ac.uk/](https://www.virustotal.com/gui/url/2e748571707d0978b06683357b5358be59074a3e0d1133ba72f82ed0e1cf2736) *(0/92 malicious)*
* [https://lsa.ac.uk/term-dates](https://www.virustotal.com/gui/url/e04f42b4ba8906b2923cec34a186c0a072dbd76b0c6e716f91e02301d8a08c3e) *(0/96 malicious)*
* [https://lsa.ac.uk/community](https://www.virustotal.com/gui/url/ed73199ccc4c58bef26c45bded98f38bcd68fab44fcd643ecdb4679dc2bd6098) *(0/95 malicious)*
* [https://lsa.ac.uk/technical](https://www.virustotal.com/gui/url/980e16903715105ed2e66ab23df4025d89776a4065027befa256c1bb8d78ac46) *(0/90 malicious)*
* [https://lsa.ac.uk/team](https://www.virustotal.com/gui/url/12084ae9dd46c557efc6e1227fe8ee96a3bcc5cc1ba89ba66beaef96fd2e72c4) *(0/90 malicious)*
* [https://lsa.ac.uk/academy/](https://www.virustotal.com/gui/url/54713f6d1dd200bb085924a2a5b0a2f041c00d4f10abd3291bd9727dc54ce485) *(0/95 malicious)*
* [https://lsa.ac.uk/apply/](https://www.virustotal.com/gui/url/5a01b0c4503bc88127aa86e500805f7c933e6759b36157a5f2a666c22ed9af55) *(0/92 malicious)*
* [https://lsa.ac.uk/admissions](https://www.virustotal.com/gui/url/57060b4b2c28bd4840377d8133101859fccc3bec6bf36ab3a1ae058332a9a315) *(0/93 malicious)*
* [https://lsa.ac.uk/careers](https://www.virustotal.com/gui/url/d3ea39a47fa110a92eba43345e78b62c457276c2490ef9d8dbd9c4cdff7aa7b3) *(0/85 malicious)*

### 3. IP Infrastructure Resolutions

#### Amazon Web Services (AWS) CloudFront Nodes
* **[londonscreenacademy.ac.uk](https://www.virustotal.com/gui/domain/londonscreenacademy.ac.uk) Resolutions:**
  * [52.85.79.66](https://www.virustotal.com/gui/ip-address/52.85.79.66), [52.85.79.75](https://www.virustotal.com/gui/ip-address/52.85.79.75), [52.85.79.65](https://www.virustotal.com/gui/ip-address/52.85.79.65), [52.85.79.77](https://www.virustotal.com/gui/ip-address/52.85.79.77)
  * [13.227.44.92](https://www.virustotal.com/gui/ip-address/13.227.44.92), [13.227.44.105](https://www.virustotal.com/gui/ip-address/13.227.44.105), [13.227.44.46](https://www.virustotal.com/gui/ip-address/13.227.44.46), [13.227.44.51](https://www.virustotal.com/gui/ip-address/13.227.44.51)
  * [99.86.58.18](https://www.virustotal.com/gui/ip-address/99.86.58.18), [99.86.58.85](https://www.virustotal.com/gui/ip-address/99.86.58.85), [99.86.58.27](https://www.virustotal.com/gui/ip-address/99.86.58.27), [99.86.58.25](https://www.virustotal.com/gui/ip-address/99.86.58.25)
  * [13.226.15.45](https://www.virustotal.com/gui/ip-address/13.226.15.45), [13.226.15.15](https://www.virustotal.com/gui/ip-address/13.226.15.15), [13.226.15.23](https://www.virustotal.com/gui/ip-address/13.226.15.23)
* **[lsa.ac.uk](https://www.virustotal.com/gui/domain/lsa.ac.uk) Resolutions:**
  * [13.249.87.21](https://www.virustotal.com/gui/ip-address/13.249.87.21), [13.249.87.38](https://www.virustotal.com/gui/ip-address/13.249.87.38), [13.249.87.109](https://www.virustotal.com/gui/ip-address/13.249.87.109), [13.249.87.114](https://www.virustotal.com/gui/ip-address/13.249.87.114)
  * [13.249.134.25](https://www.virustotal.com/gui/ip-address/13.249.134.25), [13.249.134.76](https://www.virustotal.com/gui/ip-address/13.249.134.76), [13.249.134.55](https://www.virustotal.com/gui/ip-address/13.249.134.55), [13.249.134.18](https://www.virustotal.com/gui/ip-address/13.249.134.18)
  * [99.84.254.111](https://www.virustotal.com/gui/ip-address/99.84.254.111), [99.84.254.22](https://www.virustotal.com/gui/ip-address/99.84.254.22), [99.84.254.122](https://www.virustotal.com/gui/ip-address/99.84.254.122)

#### Squarespace Web Hosting Nodes
* **[lsa.ac.uk](https://www.virustotal.com/gui/domain/lsa.ac.uk) Resolutions:**
  * [198.49.23.144](https://www.virustotal.com/gui/ip-address/198.49.23.144), [198.49.23.145](https://www.virustotal.com/gui/ip-address/198.49.23.145)
  * [198.185.159.144](https://www.virustotal.com/gui/ip-address/198.185.159.144), [198.185.159.145](https://www.virustotal.com/gui/ip-address/198.185.159.145)

### 4. Complete Subdomain Inventory

* **Subdomains for [londonscreenacademy.ac.uk](https://www.virustotal.com/gui/domain/londonscreenacademy.ac.uk):**
  * [sites.londonscreenacademy.ac.uk](https://www.virustotal.com/gui/domain/sites.londonscreenacademy.ac.uk)
  * [services.londonscreenacademy.ac.uk](https://www.virustotal.com/gui/domain/services.londonscreenacademy.ac.uk)
  * [www.londonscreenacademy.ac.uk](https://www.virustotal.com/gui/domain/www.londonscreenacademy.ac.uk)

* **Subdomains for [lsa.ac.uk](https://www.virustotal.com/gui/domain/lsa.ac.uk):**
  * [portal.lsa.ac.uk](https://www.virustotal.com/gui/domain/portal.lsa.ac.uk)
  * [help.lsa.ac.uk](https://www.virustotal.com/gui/domain/help.lsa.ac.uk)
  * [lsa.ac.uk](https://www.virustotal.com/gui/domain/lsa.ac.uk)
  * [analytics.lsa.ac.uk](https://www.virustotal.com/gui/domain/analytics.lsa.ac.uk)
  * [library.lsa.ac.uk](https://www.virustotal.com/gui/domain/library.lsa.ac.uk)
  * [status.lsa.ac.uk](https://www.virustotal.com/gui/domain/status.lsa.ac.uk)
  * [remote.lsa.ac.uk](https://www.virustotal.com/gui/domain/remote.lsa.ac.uk)
  * [selfservice.lsa.ac.uk](https://www.virustotal.com/gui/domain/selfservice.lsa.ac.uk)
  * [helpdesk.lsa.ac.uk](https://www.virustotal.com/gui/domain/helpdesk.lsa.ac.uk)
  * [gitlab.lsa.ac.uk](https://www.virustotal.com/gui/domain/gitlab.lsa.ac.uk)
  * [af.lsa.ac.uk](https://www.virustotal.com/gui/domain/af.lsa.ac.uk)
  * [gateway.lsa.ac.uk](https://www.virustotal.com/gui/domain/gateway.lsa.ac.uk)
  * [www.lsa.ac.uk](https://www.virustotal.com/gui/domain/www.lsa.ac.uk)

---

## Target (DOMAIN): [londonscreenacademy.ac.uk](https://www.virustotal.com/gui/domain/londonscreenacademy.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://londonscreenacademy.ac.uk/](https://www.virustotal.com/gui/url/b09023d51a6b45ef98405e9064b9f9df8f34e8a502b0abc47f016c76ae5527ca) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [52.85.79.66](https://www.virustotal.com/gui/ip-address/52.85.79.66) *(Date: 2020-06-20)*
  - [52.85.79.75](https://www.virustotal.com/gui/ip-address/52.85.79.75) *(Date: 2020-06-20)*
  - [52.85.79.65](https://www.virustotal.com/gui/ip-address/52.85.79.65) *(Date: 2020-06-20)*
  - [52.85.79.77](https://www.virustotal.com/gui/ip-address/52.85.79.77) *(Date: 2020-06-20)*
  - [13.227.44.92](https://www.virustotal.com/gui/ip-address/13.227.44.92) *(Date: 2020-06-20)*
  - [13.227.44.105](https://www.virustotal.com/gui/ip-address/13.227.44.105) *(Date: 2020-06-20)*
  - [13.227.44.46](https://www.virustotal.com/gui/ip-address/13.227.44.46) *(Date: 2020-06-20)*
  - [13.227.44.51](https://www.virustotal.com/gui/ip-address/13.227.44.51) *(Date: 2020-06-20)*
  - [99.86.58.18](https://www.virustotal.com/gui/ip-address/99.86.58.18) *(Date: 2019-10-18)*
  - [99.86.58.85](https://www.virustotal.com/gui/ip-address/99.86.58.85) *(Date: 2019-10-18)*
  - [99.86.58.27](https://www.virustotal.com/gui/ip-address/99.86.58.27) *(Date: 2019-10-18)*
  - [99.86.58.25](https://www.virustotal.com/gui/ip-address/99.86.58.25) *(Date: 2019-10-18)*
  - [13.226.15.45](https://www.virustotal.com/gui/ip-address/13.226.15.45) *(Date: 2019-07-18)*
  - [13.226.15.15](https://www.virustotal.com/gui/ip-address/13.226.15.15) *(Date: 2019-07-18)*
  - [13.226.15.23](https://www.virustotal.com/gui/ip-address/13.226.15.23) *(Date: 2019-07-18)*
- **Subdomains**:
  - [sites.londonscreenacademy.ac.uk](https://www.virustotal.com/gui/domain/sites.londonscreenacademy.ac.uk)
  - [services.londonscreenacademy.ac.uk](https://www.virustotal.com/gui/domain/services.londonscreenacademy.ac.uk)
  - [www.londonscreenacademy.ac.uk](https://www.virustotal.com/gui/domain/www.londonscreenacademy.ac.uk)
---
## Target (DOMAIN): [lsa.ac.uk](https://www.virustotal.com/gui/domain/lsa.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://lsa.ac.uk/](https://www.virustotal.com/gui/url/fe63eafcc76aac75e5dfb40e167ebd293e8b5705ea314792f17c5785246565a8) *(Verdict: 0/92 malicious)*
  - [http://www.lsa.ac.uk/](https://www.virustotal.com/gui/url/e44983014b51f046115ed6fe87c4668de7c9edbfd04a041338ba804cac704caa) *(Verdict: 0/93 malicious)*
  - [https://www.lsa.ac.uk/](https://www.virustotal.com/gui/url/c3fe9ada499a0e81215c21da6fae6b69b5c2193818a18e6ef302b372e20d7979) *(Verdict: 0/95 malicious)*
  - [http://lsa.ac.uk/](https://www.virustotal.com/gui/url/2e748571707d0978b06683357b5358be59074a3e0d1133ba72f82ed0e1cf2736) *(Verdict: 0/92 malicious)*
  - [https://lsa.ac.uk/term-dates](https://www.virustotal.com/gui/url/e04f42b4ba8906b2923cec34a186c0a072dbd76b0c6e716f91e02301d8a08c3e) *(Verdict: 0/96 malicious)*
  - [https://lsa.ac.uk/community](https://www.virustotal.com/gui/url/ed73199ccc4c58bef26c45bded98f38bcd68fab44fcd643ecdb4679dc2bd6098) *(Verdict: 0/95 malicious)*
  - [https://lsa.ac.uk/technical](https://www.virustotal.com/gui/url/980e16903715105ed2e66ab23df4025d89776a4065027befa256c1bb8d78ac46) *(Verdict: 0/90 malicious)*
  - [https://lsa.ac.uk/team](https://www.virustotal.com/gui/url/12084ae9dd46c557efc6e1227fe8ee96a3bcc5cc1ba89ba66beaef96fd2e72c4) *(Verdict: 0/90 malicious)*
  - [https://lsa.ac.uk/academy/](https://www.virustotal.com/gui/url/54713f6d1dd200bb085924a2a5b0a2f041c00d4f10abd3291bd9727dc54ce485) *(Verdict: 0/95 malicious)*
  - [https://lsa.ac.uk/apply/](https://www.virustotal.com/gui/url/5a01b0c4503bc88127aa86e500805f7c933e6759b36157a5f2a666c22ed9af55) *(Verdict: 0/92 malicious)*
  - [https://lsa.ac.uk/admissions](https://www.virustotal.com/gui/url/57060b4b2c28bd4840377d8133101859fccc3bec6bf36ab3a1ae058332a9a315) *(Verdict: 0/93 malicious)*
  - [https://lsa.ac.uk/careers](https://www.virustotal.com/gui/url/d3ea39a47fa110a92eba43345e78b62c457276c2490ef9d8dbd9c4cdff7aa7b3) *(Verdict: 0/85 malicious)*
- **IP / Domain Resolutions**:
  - [198.49.23.144](https://www.virustotal.com/gui/ip-address/198.49.23.144) *(Date: 2019-10-22)*
  - [198.49.23.145](https://www.virustotal.com/gui/ip-address/198.49.23.145) *(Date: 2019-10-22)*
  - [198.185.159.144](https://www.virustotal.com/gui/ip-address/198.185.159.144) *(Date: 2019-10-22)*
  - [198.185.159.145](https://www.virustotal.com/gui/ip-address/198.185.159.145) *(Date: 2019-10-22)*
  - [13.249.87.21](https://www.virustotal.com/gui/ip-address/13.249.87.21) *(Date: 2019-08-10)*
  - [13.249.87.38](https://www.virustotal.com/gui/ip-address/13.249.87.38) *(Date: 2019-08-10)*
  - [13.249.87.109](https://www.virustotal.com/gui/ip-address/13.249.87.109) *(Date: 2019-08-10)*
  - [13.249.87.114](https://www.virustotal.com/gui/ip-address/13.249.87.114) *(Date: 2019-08-10)*
  - [13.249.134.25](https://www.virustotal.com/gui/ip-address/13.249.134.25) *(Date: 2019-08-09)*
  - [13.249.134.76](https://www.virustotal.com/gui/ip-address/13.249.134.76) *(Date: 2019-08-09)*
  - [13.249.134.55](https://www.virustotal.com/gui/ip-address/13.249.134.55) *(Date: 2019-08-09)*
  - [13.249.134.18](https://www.virustotal.com/gui/ip-address/13.249.134.18) *(Date: 2019-08-09)*
  - [99.84.254.111](https://www.virustotal.com/gui/ip-address/99.84.254.111) *(Date: 2019-07-18)*
  - [99.84.254.22](https://www.virustotal.com/gui/ip-address/99.84.254.22) *(Date: 2019-07-18)*
  - [99.84.254.122](https://www.virustotal.com/gui/ip-address/99.84.254.122) *(Date: 2019-07-18)*
- **Subdomains**:
  - [portal.lsa.ac.uk](https://www.virustotal.com/gui/domain/portal.lsa.ac.uk)
  - [help.lsa.ac.uk](https://www.virustotal.com/gui/domain/help.lsa.ac.uk)
  - [lsa.ac.uk](https://www.virustotal.com/gui/domain/lsa.ac.uk)
  - [analytics.lsa.ac.uk](https://www.virustotal.com/gui/domain/analytics.lsa.ac.uk)
  - [library.lsa.ac.uk](https://www.virustotal.com/gui/domain/library.lsa.ac.uk)
  - [status.lsa.ac.uk](https://www.virustotal.com/gui/domain/status.lsa.ac.uk)
  - [remote.lsa.ac.uk](https://www.virustotal.com/gui/domain/remote.lsa.ac.uk)
  - [selfservice.lsa.ac.uk](https://www.virustotal.com/gui/domain/selfservice.lsa.ac.uk)
  - [helpdesk.lsa.ac.uk](https://www.virustotal.com/gui/domain/helpdesk.lsa.ac.uk)
  - [gitlab.lsa.ac.uk](https://www.virustotal.com/gui/domain/gitlab.lsa.ac.uk)
  - [af.lsa.ac.uk](https://www.virustotal.com/gui/domain/af.lsa.ac.uk)
  - [gateway.lsa.ac.uk](https://www.virustotal.com/gui/domain/gateway.lsa.ac.uk)
  - [www.lsa.ac.uk](https://www.virustotal.com/gui/domain/www.lsa.ac.uk)
---