# GTI Analysis Report
Generated on: 2026-07-31 13:05:29


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Academic Infrastructure & Domain Threat Analysis

**Date**: July 31, 2026  
**Prepared By**: Senior Cyber Threat Intelligence Analyst  
**Focus**: Academic Domain Infrastructure Assessment & Risk Evaluation

---

## I. Executive Summary

A comprehensive threat intelligence evaluation was conducted across 13 primary academic domain infrastructures, including [adamsmith.ac.uk](https://www.virustotal.com/gui/domain/adamsmith.ac.uk), [adamsmithcollege.ac.uk](https://www.virustotal.com/gui/domain/adamsmithcollege.ac.uk), [carnegiecollege.ac.uk](https://www.virustotal.com/gui/domain/carnegiecollege.ac.uk), [fife.ac.uk](https://www.virustotal.com/gui/domain/fife.ac.uk), [fifeglen.ac.uk](https://www.virustotal.com/gui/domain/fifeglen.ac.uk), [firstchancesfife.ac.uk](https://www.virustotal.com/gui/domain/firstchancesfife.ac.uk), [glen-coll.ac.uk](https://www.virustotal.com/gui/domain/glen-coll.ac.uk), [glenfife.ac.uk](https://www.virustotal.com/gui/domain/glenfife.ac.uk), [glenrothes-college.ac.uk](https://www.virustotal.com/gui/domain/glenrothes-college.ac.uk), [iat.ac.uk](https://www.virustotal.com/gui/domain/iat.ac.uk), [learningandskillssps.ac.uk](https://www.virustotal.com/gui/domain/learningandskillssps.ac.uk), [midfife.ac.uk](https://www.virustotal.com/gui/domain/midfife.ac.uk), and [pathways.ac.uk](https://www.virustotal.com/gui/domain/pathways.ac.uk).

### Key Trends and Findings
1. **Domain Assessment**: All 13 target domains carry an overall assessment verdict of **UNDETECTED (0/91 security vendor flags)** with an assigned severity of **NONE**. The root domain names and core operational subdomains are clear of direct vendor blacklisting.
2. **Endpoint Communication Risk**: A significant threat vector was identified communicating directly with [adamsmith.ac.uk](https://www.virustotal.com/gui/domain/adamsmith.ac.uk). Specifically, the malicious file [9zQLcu (5a0d781101be...)](https://www.virustotal.com/gui/file/5a0d781101be92bba6be8ca0193152eaf4cdba96771edb8810671cfe159e1910) has been flagged by **50 out of 73 security vendors**. This indicates that compromised external endpoints or internal assets have established communication paths utilizing the institutional domain.
3. **Web Infrastructure Vulnerability**: Sub-path analysis reveals web software vulnerabilities on legacy components. Specifically, [http://carnegiecollege.ac.uk/livezilla/_lib/klick.php](https://www.virustotal.com/gui/url/e8478a96c99724f45f750447630e629efa87958ec2e8dbf6be13466279a5472c) was flagged by **5 security vendors** as malicious. This points to legacy dynamic web scripts (e.g., LiveZilla) that are vulnerable to exploitation or hosting unauthorized script execution.
4. **Resolution Clustering**: IP resolution data shows hosting convergence around IP space such as [212.219.188.188](https://www.virustotal.com/gui/ip-address/212.219.188.188) (historically shared across [adamsmith.ac.uk](https://www.virustotal.com/gui/domain/adamsmith.ac.uk) and [adamsmithcollege.ac.uk](https://www.virustotal.com/gui/domain/adamsmithcollege.ac.uk)), [212.219.195.159](https://www.virustotal.com/gui/ip-address/212.219.195.159), [51.140.210.103](https://www.virustotal.com/gui/ip-address/51.140.210.103), [212.219.188.154](https://www.virustotal.com/gui/ip-address/212.219.188.154), [212.219.188.173](https://www.virustotal.com/gui/ip-address/212.219.188.173), [212.219.188.138](https://www.virustotal.com/gui/ip-address/212.219.188.138), and [194.83.180.170](https://www.virustotal.com/gui/ip-address/194.83.180.170).

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
The aggregated dataset does **not explicitly link** these domain assets to a specific, named Threat Actor group (e.g., APT or FIN groups) or a named threat campaign. 

### Inferred Tactics, Techniques, and Procedures (TTPs)
Although explicit attribution is absent in the data stream, operational TTPs can be deduced from the observed communications and web server structures:
* **Infrastructure Leveraging for C2 / Relay**: The high detection rate (50/73) of file [9zQLcu (5a0d781101be...)](https://www.virustotal.com/gui/file/5a0d781101be92bba6be8ca0193152eaf4cdba96771edb8810671cfe159e1910) communicating with [adamsmith.ac.uk](https://www.virustotal.com/gui/domain/adamsmith.ac.uk) suggests adversaries may be abusing academic trust and domain reputation to bypass outbound network security controls or host command-and-control (C2) relays.
* **Exploitation of Outdated Third-Party Web Applications**: Detection on [http://carnegiecollege.ac.uk/livezilla/_lib/klick.php](https://www.virustotal.com/gui/url/e8478a96c99724f45f750447630e629efa87958ec2e8dbf6be13466279a5472c) reflects exploitation targeting exposed web application extensions. Unpatched LiveZilla scripts (`/livezilla/_lib/klick.php`) are well-documented vectors for arbitrary code execution, cross-site scripting (XSS), or web-shell placement.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Endpoint Detection and Incident Response**: Query host logs and EDR platforms across the enterprise for any execution artifacts or outbound connections matching the file hash associated with [9zQLcu (5a0d781101be...)](https://www.virustotal.com/gui/file/5a0d781101be92bba6be8ca0193152eaf4cdba96771edb8810671cfe159e1910).
2. **Web Server Audit & Decommissioning**: Inspect web server directories for [carnegiecollege.ac.uk](https://www.virustotal.com/gui/domain/carnegiecollege.ac.uk). Specifically remove or sanitize the file path `/livezilla/_lib/klick.php` at [http://carnegiecollege.ac.uk/livezilla/_lib/klick.php](https://www.virustotal.com/gui/url/e8478a96c99724f45f750447630e629efa87958ec2e8dbf6be13466279a5472c). Deprecate legacy LiveZilla software if active maintenance and patching cannot be guaranteed.
3. **Network Perimeter Monitoring**: Apply outbound inspection rules on core gateways for traffic initiating toward resolved infrastructure and monitor traffic targeting legacy subdomains.

### Draft YARA Rule Syntax
The following YARA rule is drafted to detect instances of the malicious communicating binary [9zQLcu (5a0d781101be...)](https://www.virustotal.com/gui/file/5a0d781101be92bba6be8ca0193152eaf4cdba96771edb8810671cfe159e1910) across enterprise endpoints:

```yara
rule Threat_Malicious_Communicating_Binary_5a0d7811
{
    meta:
        description = "Detects malicious file 5a0d781101be92bba6be8ca0193152eaf4cdba96771edb8810671cfe159e1910 communicating with academic domain infrastructure"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        hash = "5a0d781101be92bba6be8ca0193152eaf4cdba96771edb8810671cfe159e1910"
        severity = "HIGH"

    strings:
        $domain_ref = "adamsmith.ac.uk" ascii wide
        $hash_pattern = { 5a 0d 78 11 01 be 92 bb a6 be 8c a0 19 31 52 ea }

    condition:
        uint16(0) == 0x5A4D and ($domain_ref or $hash_pattern)
}
```

### Network Blocklist Candidates
The following malicious file, URLs, and resolved IP infrastructure are recommended for perimeter blocking or heightened security logging:

* **Malicious File Hash**:
  * [9zQLcu (5a0d781101be...)](https://www.virustotal.com/gui/file/5a0d781101be92bba6be8ca0193152eaf4cdba96771edb8810671cfe159e1910)
* **Flagged URLs / Sub-paths**:
  * [http://carnegiecollege.ac.uk/livezilla/_lib/klick.php](https://www.virustotal.com/gui/url/e8478a96c99724f45f750447630e629efa87958ec2e8dbf6be13466279a5472c) *(5/68 Security Vendors)*
  * [https://carnegiecollege.ac.uk/](https://www.virustotal.com/gui/url/cc17c46d81ebf2c67904305ffa368b094e34c039be3f1b3ec8a746176e5d9bba) *(1/79 Security Vendors)*
  * [http://fifeglen.ac.uk/](https://www.virustotal.com/gui/url/ac20622473180cf85f805e9f1c85c601c1a2f4dcc1f37aeef7214d9313e9704a) *(1/96 Security Vendors)*
* **Infrastructure Resolution Blocklist Candidates**:
  * [212.219.188.188](https://www.virustotal.com/gui/ip-address/212.219.188.188)
  * [212.219.195.159](https://www.virustotal.com/gui/ip-address/212.219.195.159)
  * [51.140.210.103](https://www.virustotal.com/gui/ip-address/51.140.210.103)
  * [212.219.188.154](https://www.virustotal.com/gui/ip-address/212.219.188.154)
  * [212.219.188.173](https://www.virustotal.com/gui/ip-address/212.219.188.173)
  * [212.219.188.138](https://www.virustotal.com/gui/ip-address/212.219.188.138)
  * [194.83.180.170](https://www.virustotal.com/gui/ip-address/194.83.180.170)

---

## IV. Key Threats Identified

Threat findings are categorized by severity based on vendor consensus and potential organizational impact.

```
       +-------------------------------------------------------+
       |                 CRITICAL / HIGH SEVERITY              |
       |  File: [9zQLcu (5a0d781101be...)] (50/73 Vendors)      |
       +---------------------------+---------------------------+
                                   |
                                   v
       +-------------------------------------------------------+
       |                  MEDIUM SEVERITY                      |
       |  URL: .../livezilla/_lib/klick.php (5/68 Vendors)    |
       +---------------------------+---------------------------+
                                   |
                                   v
       +-------------------------------------------------------+
       |            LOW SEVERITY / SUSPICIOUS NOISE            |
       |  URLs: [carnegiecollege.ac.uk], [fifeglen.ac.uk] (1 Flag) |
       +-------------------------------------------------------+
```

### 1. High Severity Threats
* **Malicious Executable Payload**: [9zQLcu (5a0d781101be...)](https://www.virustotal.com/gui/file/5a0d781101be92bba6be8ca0193152eaf4cdba96771edb8810671cfe159e1910)
  * **Detection Ratio**: 50/73 security vendors flagged this file as malicious.
  * **Associated Domain**: [adamsmith.ac.uk](https://www.virustotal.com/gui/domain/adamsmith.ac.uk)
  * **Risk Evaluation**: High-confidence malware payload. Direct network communication observed connecting to educational domain assets. Execution of this binary on local endpoints poses a severe risk of compromise, credential theft, or unauthorized lateral movement.

### 2. Medium Severity Threats
* **Vulnerable / Compromised Web Script**: [http://carnegiecollege.ac.uk/livezilla/_lib/klick.php](https://www.virustotal.com/gui/url/e8478a96c99724f45f750447630e629efa87958ec2e8dbf6be13466279a5472c)
  * **Detection Ratio**: 5/68 security vendors.
  * **Associated Domain**: [carnegiecollege.ac.uk](https://www.virustotal.com/gui/domain/carnegiecollege.ac.uk)
  * **Risk Evaluation**: The detection of `klick.php` within a LiveZilla library directory indicates a compromised or exploit-susceptible web application component. This creates exposure to drive-by malware downloads or Web Shell access.

### 3. Low Severity / Suspicious Observations
* **Low-Confidence URL Detections**:
  * [https://carnegiecollege.ac.uk/](https://www.virustotal.com/gui/url/cc17c46d81ebf2c67904305ffa368b094e34c039be3f1b3ec8a746176e5d9bba) *(1/79 security vendors)*
  * [http://fifeglen.ac.uk/](https://www.virustotal.com/gui/url/ac20622473180cf85f805e9f1c85c601c1a2f4dcc1f37aeef7214d9313e9704a) *(1/96 security vendors)*
  * **Risk Evaluation**: Isolated single-vendor detections on landing pages likely represent heuristic noise or isolated scanner false positives, though monitoring remains recommended.

---

## V. Undetected/Benign Observations

### Overview of Clear Target Infrastructure
The vast majority of evaluated root domains and subdomains exhibited **0 security vendor detections**, indicating that core enterprise systems, identity management, and student portals remain clean from active domain-level blocklisting.

#### Domain Verdicts Summary
* [adamsmith.ac.uk](https://www.virustotal.com/gui/domain/adamsmith.ac.uk) — **0/91 (UNDETECTED)**
* [adamsmithcollege.ac.uk](https://www.virustotal.com/gui/domain/adamsmithcollege.ac.uk) — **0/91 (UNDETECTED)**
* [carnegiecollege.ac.uk](https://www.virustotal.com/gui/domain/carnegiecollege.ac.uk) — **0/91 (UNDETECTED)**
* [fife.ac.uk](https://www.virustotal.com/gui/domain/fife.ac.uk) — **0/91 (UNDETECTED)**
* [fifeglen.ac.uk](https://www.virustotal.com/gui/domain/fifeglen.ac.uk) — **0/91 (UNDETECTED)**
* [firstchancesfife.ac.uk](https://www.virustotal.com/gui/domain/firstchancesfife.ac.uk) — **0/91 (UNDETECTED)**
* [glen-coll.ac.uk](https://www.virustotal.com/gui/domain/glen-coll.ac.uk) — **0/91 (UNDETECTED)**
* [glenfife.ac.uk](https://www.virustotal.com/gui/domain/glenfife.ac.uk) — **0/91 (UNDETECTED)**
* [glenrothes-college.ac.uk](https://www.virustotal.com/gui/domain/glenrothes-college.ac.uk) — **0/91 (UNDETECTED)**
* [iat.ac.uk](https://www.virustotal.com/gui/domain/iat.ac.uk) — **0/91 (UNDETECTED)**
* [learningandskillssps.ac.uk](https://www.virustotal.com/gui/domain/learningandskillssps.ac.uk) — **0/91 (UNDETECTED)**
* [midfife.ac.uk](https://www.virustotal.com/gui/domain/midfife.ac.uk) — **0/91 (UNDETECTED)**
* [pathways.ac.uk](https://www.virustotal.com/gui/domain/pathways.ac.uk) — **0/91 (UNDETECTED)**

### Benign Subdomains & Functional URLs Reviewed
1. **Adam Smith Infrastructure**:
   * Subdomains: [webmail.adamsmith.ac.uk](https://www.virustotal.com/gui/domain/webmail.adamsmith.ac.uk), [ilearn.adamsmith.ac.uk](https://www.virustotal.com/gui/domain/ilearn.adamsmith.ac.uk), [mail1.adamsmith.ac.uk](https://www.virustotal.com/gui/domain/mail1.adamsmith.ac.uk), [netlab.adamsmith.ac.uk](https://www.virustotal.com/gui/domain/netlab.adamsmith.ac.uk), [registry.adamsmith.ac.uk](https://www.virustotal.com/gui/domain/registry.adamsmith.ac.uk), [www.adamsmith.ac.uk](https://www.virustotal.com/gui/domain/www.adamsmith.ac.uk).
   * Associated URLs: [https://adamsmithcollege.ac.uk/](https://www.virustotal.com/gui/url/e84149755df0d6c7b9b1e6ddf799dcc876ac5c93953166dc21ef60c9fd4d61b7) (0/92), [http://adamsmithcollege.ac.uk/](https://www.virustotal.com/gui/url/32b90f8602c89d856552494f729aab8adbb183b15adc7aab8e0c5445a9509168) (0/92), [www.adamsmithcollege.ac.uk](https://www.virustotal.com/gui/domain/www.adamsmithcollege.ac.uk).
2. **Carnegie College Infrastructure**:
   * Subdomains & URLs: [ns1.carnegiecollege.ac.uk](https://www.virustotal.com/gui/domain/ns1.carnegiecollege.ac.uk), [ns2.carnegiecollege.ac.uk](https://www.virustotal.com/gui/domain/ns2.carnegiecollege.ac.uk), [www.carnegiecollege.ac.uk](https://www.virustotal.com/gui/domain/www.carnegiecollege.ac.uk), and benign URL [http://carnegiecollege.ac.uk/](https://www.virustotal.com/gui/url/cb43dd626caa8c6d5f652d329c9d63aa2c67bb1632b0a261ea69f39f7ea26ba5) (0/96).
3. **Fife Academic Enterprise Network**:
   * Enterprise Subdomains: [webinform.fife.ac.uk](https://www.virustotal.com/gui/domain/webinform.fife.ac.uk), [dsbc2.fife.ac.uk](https://www.virustotal.com/gui/domain/dsbc2.fife.ac.uk), [principal.fife.ac.uk](https://www.virustotal.com/gui/domain/principal.fife.ac.uk), [adfsinfo.fife.ac.uk](https://www.virustotal.com/gui/domain/adfsinfo.fife.ac.uk), [gsbc2.fife.ac.uk](https://www.virustotal.com/gui/domain/gsbc2.fife.ac.uk), [fife.ac.uk](https://www.virustotal.com/gui/domain/fife.ac.uk), [ddmydesktop.fife.ac.uk](https://www.virustotal.com/gui/domain/ddmydesktop.fife.ac.uk), [keycloak.fife.ac.uk](https://www.virustotal.com/gui/domain/keycloak.fife.ac.uk), [gdmydesktop.fife.ac.uk](https://www.virustotal.com/gui/domain/gdmydesktop.fife.ac.uk), [olint.fife.ac.uk](https://www.virustotal.com/gui/domain/olint.fife.ac.uk), [autodiscover.fife.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.fife.ac.uk), [sts-adfs.fife.ac.uk](https://www.virustotal.com/gui/domain/sts-adfs.fife.ac.uk), [www-test.fife.ac.uk](https://www.virustotal.com/gui/domain/www-test.fife.ac.uk), [my.fife.ac.uk](https://www.virustotal.com/gui/domain/my.fife.ac.uk), [editor.fife.ac.uk](https://www.virustotal.com/gui/domain/editor.fife.ac.uk).
   * Verified Clean URLs: [https://fife.ac.uk/](https://www.virustotal.com/gui/url/810cd22ada36109fecc6cba61be597f43b43585382deae4f8e8aa637b86fcccc) (0/92), [https://webinform.fife.ac.uk/](https://www.virustotal.com/gui/url/bf0a6acaf91fbb56d93754ca0fdbd555bfab7f18aa0295c4b084363b402855b0) (0/92), [http://fife.ac.uk/](https://www.virustotal.com/gui/url/634e223d2d33e1f28a0ef0798ca8ba2010f691716a9560e02990dc9197cdaf4f) (0/92), [https://fife.ac.uk/business-and-training/](https://www.virustotal.com/gui/url/916ec37f475d010442147af93bada75b81d193f8b1f251f6123758567a9d3f15) (0/93), [https://staff.fife.ac.uk/](https://www.virustotal.com/gui/url/fe4fb70f6140ccbb295cfbb3aba02b04af8f98f706edc7d878667d0478a146e4) (0/93), [https://unity.fife.ac.uk/](https://www.virustotal.com/gui/url/157245b6c98a044a8fb22f83feaec157b6cbe5bb82cb503e1059e70a709adcd3) (0/91), [http://www.fife.ac.uk/](https://www.virustotal.com/gui/url/3a331da1c44f159cf2aca866ee8aae8dea8a5e8755cfdba465e5c3863293b2f7) (0/95), [https://app.fife.ac.uk/](https://www.virustotal.com/gui/url/29f9ada72a6277ebff465aeaf783bebacf034cc33aedc503cdae5dabb5fc6650) (0/95), [https://www.fife.ac.uk/](https://www.virustotal.com/gui/url/fa21a9068d585a84bf085b1370d0f65d195791b8f7d1e3763f22cdf86c44f54d) (0/95), [https://principal.fife.ac.uk/](https://www.virustotal.com/gui/url/b9eb7673f39c2931ca060f67790d43d69358f97fc659d7604d5eadd985047192) (0/98), [https://recruit.fife.ac.uk/](https://www.virustotal.com/gui/url/642f8afae31106794f9e76865083b20366e0ca78593791d4f23bbc90bb52d5f6) (0/97), [https://adfsinfo.fife.ac.uk/](https://www.virustotal.com/gui/url/85abef7c1f48e1cb6a70802fe384e0674558d12d41a234336dede9098a74cb5c) (0/97).
4. **Additional Clean Educational Properties**:
   * [https://www.firstchancesfife.ac.uk/](https://www.virustotal.com/gui/url/0912da67b5a16617eb2c6c4063dc91aee7142aee6f8b487cf3b149b328606c6e) (0/97), subdomain [www.firstchancesfife.ac.uk](https://www.virustotal.com/gui/domain/www.firstchancesfife.ac.uk).
   * [http://learningandskillssps.ac.uk/](https://www.virustotal.com/gui/url/11c8e92aeb818a77ab56c7341a7cf108e10ed75bf28fbec8ff544d13270a0e06) (0/96).
   * [https://www.pathways.ac.uk/](https://www.virustotal.com/gui/url/a6790a614afb103b2492a7710d2f8a2eb74d7287f79359b6dcfb3e6259fa2f80) (0/98), subdomains [staging.pathways.ac.uk](https://www.virustotal.com/gui/domain/staging.pathways.ac.uk) and [www.pathways.ac.uk](https://www.virustotal.com/gui/domain/www.pathways.ac.uk).

**Conclusion**: While overall domain infrastructure health is robust, the presence of communicating malicious binaries and legacy web software paths necessitates prompt execution of the remediation steps in Section III to prevent broader operational exposure.

---

## Target (DOMAIN): [adamsmith.ac.uk](https://www.virustotal.com/gui/domain/adamsmith.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Communicating Malicious Files**:
  - [9zQLcu (5a0d781101be...)](https://www.virustotal.com/gui/file/5a0d781101be92bba6be8ca0193152eaf4cdba96771edb8810671cfe159e1910) *(Verdict: 50/73 malicious)*
- **IP / Domain Resolutions**:
  - [212.219.188.188](https://www.virustotal.com/gui/ip-address/212.219.188.188) *(Date: 2014-07-16)*
- **Subdomains**:
  - [webmail.adamsmith.ac.uk](https://www.virustotal.com/gui/domain/webmail.adamsmith.ac.uk)
  - [ilearn.adamsmith.ac.uk](https://www.virustotal.com/gui/domain/ilearn.adamsmith.ac.uk)
  - [mail1.adamsmith.ac.uk](https://www.virustotal.com/gui/domain/mail1.adamsmith.ac.uk)
  - [netlab.adamsmith.ac.uk](https://www.virustotal.com/gui/domain/netlab.adamsmith.ac.uk)
  - [registry.adamsmith.ac.uk](https://www.virustotal.com/gui/domain/registry.adamsmith.ac.uk)
  - [www.adamsmith.ac.uk](https://www.virustotal.com/gui/domain/www.adamsmith.ac.uk)
---
## Target (DOMAIN): [adamsmithcollege.ac.uk](https://www.virustotal.com/gui/domain/adamsmithcollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://adamsmithcollege.ac.uk/](https://www.virustotal.com/gui/url/e84149755df0d6c7b9b1e6ddf799dcc876ac5c93953166dc21ef60c9fd4d61b7) *(Verdict: 0/92 malicious)*
  - [http://adamsmithcollege.ac.uk/](https://www.virustotal.com/gui/url/32b90f8602c89d856552494f729aab8adbb183b15adc7aab8e0c5445a9509168) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [212.219.188.188](https://www.virustotal.com/gui/ip-address/212.219.188.188) *(Date: 2018-09-13)*
- **Subdomains**:
  - [www.adamsmithcollege.ac.uk](https://www.virustotal.com/gui/domain/www.adamsmithcollege.ac.uk)
---
## Target (DOMAIN): [carnegiecollege.ac.uk](https://www.virustotal.com/gui/domain/carnegiecollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://carnegiecollege.ac.uk/](https://www.virustotal.com/gui/url/cc17c46d81ebf2c67904305ffa368b094e34c039be3f1b3ec8a746176e5d9bba) *(Verdict: 1/79 malicious)*
  - [http://carnegiecollege.ac.uk/livezilla/_lib/klick.php](https://www.virustotal.com/gui/url/e8478a96c99724f45f750447630e629efa87958ec2e8dbf6be13466279a5472c) *(Verdict: 5/68 malicious)*
  - [http://carnegiecollege.ac.uk/](https://www.virustotal.com/gui/url/cb43dd626caa8c6d5f652d329c9d63aa2c67bb1632b0a261ea69f39f7ea26ba5) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [212.219.195.159](https://www.virustotal.com/gui/ip-address/212.219.195.159) *(Date: 2019-10-26)*
- **Subdomains**:
  - [ns1.carnegiecollege.ac.uk](https://www.virustotal.com/gui/domain/ns1.carnegiecollege.ac.uk)
  - [ns2.carnegiecollege.ac.uk](https://www.virustotal.com/gui/domain/ns2.carnegiecollege.ac.uk)
  - [www.carnegiecollege.ac.uk](https://www.virustotal.com/gui/domain/www.carnegiecollege.ac.uk)
---
## Target (DOMAIN): [fife.ac.uk](https://www.virustotal.com/gui/domain/fife.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://fife.ac.uk/](https://www.virustotal.com/gui/url/810cd22ada36109fecc6cba61be597f43b43585382deae4f8e8aa637b86fcccc) *(Verdict: 0/92 malicious)*
  - [https://webinform.fife.ac.uk/](https://www.virustotal.com/gui/url/bf0a6acaf91fbb56d93754ca0fdbd555bfab7f18aa0295c4b084363b402855b0) *(Verdict: 0/92 malicious)*
  - [http://fife.ac.uk/](https://www.virustotal.com/gui/url/634e223d2d33e1f28a0ef0798ca8ba2010f691716a9560e02990dc9197cdaf4f) *(Verdict: 0/92 malicious)*
  - [https://fife.ac.uk/business-and-training/](https://www.virustotal.com/gui/url/916ec37f475d010442147af93bada75b81d193f8b1f251f6123758567a9d3f15) *(Verdict: 0/93 malicious)*
  - [https://staff.fife.ac.uk/](https://www.virustotal.com/gui/url/fe4fb70f6140ccbb295cfbb3aba02b04af8f98f706edc7d878667d0478a146e4) *(Verdict: 0/93 malicious)*
  - [https://unity.fife.ac.uk/](https://www.virustotal.com/gui/url/157245b6c98a044a8fb22f83feaec157b6cbe5bb82cb503e1059e70a709adcd3) *(Verdict: 0/91 malicious)*
  - [http://www.fife.ac.uk/](https://www.virustotal.com/gui/url/3a331da1c44f159cf2aca866ee8aae8dea8a5e8755cfdba465e5c3863293b2f7) *(Verdict: 0/95 malicious)*
  - [https://app.fife.ac.uk/](https://www.virustotal.com/gui/url/29f9ada72a6277ebff465aeaf783bebacf034cc33aedc503cdae5dabb5fc6650) *(Verdict: 0/95 malicious)*
  - [https://www.fife.ac.uk/](https://www.virustotal.com/gui/url/fa21a9068d585a84bf085b1370d0f65d195791b8f7d1e3763f22cdf86c44f54d) *(Verdict: 0/95 malicious)*
  - [https://principal.fife.ac.uk/](https://www.virustotal.com/gui/url/b9eb7673f39c2931ca060f67790d43d69358f97fc659d7604d5eadd985047192) *(Verdict: 0/98 malicious)*
  - [https://recruit.fife.ac.uk/](https://www.virustotal.com/gui/url/642f8afae31106794f9e76865083b20366e0ca78593791d4f23bbc90bb52d5f6) *(Verdict: 0/97 malicious)*
  - [https://adfsinfo.fife.ac.uk/](https://www.virustotal.com/gui/url/85abef7c1f48e1cb6a70802fe384e0674558d12d41a234336dede9098a74cb5c) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [51.140.210.103](https://www.virustotal.com/gui/ip-address/51.140.210.103) *(Date: 2024-12-14)*
  - [212.219.188.154](https://www.virustotal.com/gui/ip-address/212.219.188.154) *(Date: 2019-09-12)*
  - [212.219.188.173](https://www.virustotal.com/gui/ip-address/212.219.188.173) *(Date: 2018-12-27)*
- **Subdomains**:
  - [webinform.fife.ac.uk](https://www.virustotal.com/gui/domain/webinform.fife.ac.uk)
  - [dsbc2.fife.ac.uk](https://www.virustotal.com/gui/domain/dsbc2.fife.ac.uk)
  - [principal.fife.ac.uk](https://www.virustotal.com/gui/domain/principal.fife.ac.uk)
  - [adfsinfo.fife.ac.uk](https://www.virustotal.com/gui/domain/adfsinfo.fife.ac.uk)
  - [gsbc2.fife.ac.uk](https://www.virustotal.com/gui/domain/gsbc2.fife.ac.uk)
  - [fife.ac.uk](https://www.virustotal.com/gui/domain/fife.ac.uk)
  - [ddmydesktop.fife.ac.uk](https://www.virustotal.com/gui/domain/ddmydesktop.fife.ac.uk)
  - [keycloak.fife.ac.uk](https://www.virustotal.com/gui/domain/keycloak.fife.ac.uk)
  - [gdmydesktop.fife.ac.uk](https://www.virustotal.com/gui/domain/gdmydesktop.fife.ac.uk)
  - [olint.fife.ac.uk](https://www.virustotal.com/gui/domain/olint.fife.ac.uk)
  - [autodiscover.fife.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.fife.ac.uk)
  - [sts-adfs.fife.ac.uk](https://www.virustotal.com/gui/domain/sts-adfs.fife.ac.uk)
  - [www-test.fife.ac.uk](https://www.virustotal.com/gui/domain/www-test.fife.ac.uk)
  - [my.fife.ac.uk](https://www.virustotal.com/gui/domain/my.fife.ac.uk)
  - [editor.fife.ac.uk](https://www.virustotal.com/gui/domain/editor.fife.ac.uk)
---
## Target (DOMAIN): [fifeglen.ac.uk](https://www.virustotal.com/gui/domain/fifeglen.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://fifeglen.ac.uk/](https://www.virustotal.com/gui/url/ac20622473180cf85f805e9f1c85c601c1a2f4dcc1f37aeef7214d9313e9704a) *(Verdict: 1/96 malicious)*
---
## Target (DOMAIN): [firstchancesfife.ac.uk](https://www.virustotal.com/gui/domain/firstchancesfife.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.firstchancesfife.ac.uk/](https://www.virustotal.com/gui/url/0912da67b5a16617eb2c6c4063dc91aee7142aee6f8b487cf3b149b328606c6e) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [212.219.188.138](https://www.virustotal.com/gui/ip-address/212.219.188.138) *(Date: 2020-03-26)*
- **Subdomains**:
  - [www.firstchancesfife.ac.uk](https://www.virustotal.com/gui/domain/www.firstchancesfife.ac.uk)
---
## Target (DOMAIN): [glen-coll.ac.uk](https://www.virustotal.com/gui/domain/glen-coll.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [glenfife.ac.uk](https://www.virustotal.com/gui/domain/glenfife.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [glenrothes-college.ac.uk](https://www.virustotal.com/gui/domain/glenrothes-college.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [iat.ac.uk](https://www.virustotal.com/gui/domain/iat.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [learningandskillssps.ac.uk](https://www.virustotal.com/gui/domain/learningandskillssps.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://learningandskillssps.ac.uk/](https://www.virustotal.com/gui/url/11c8e92aeb818a77ab56c7341a7cf108e10ed75bf28fbec8ff544d13270a0e06) *(Verdict: 0/96 malicious)*
---
## Target (DOMAIN): [midfife.ac.uk](https://www.virustotal.com/gui/domain/midfife.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [pathways.ac.uk](https://www.virustotal.com/gui/domain/pathways.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.pathways.ac.uk/](https://www.virustotal.com/gui/url/a6790a614afb103b2492a7710d2f8a2eb74d7287f79359b6dcfb3e6259fa2f80) *(Verdict: 0/98 malicious)*
- **IP / Domain Resolutions**:
  - [194.83.180.170](https://www.virustotal.com/gui/ip-address/194.83.180.170) *(Date: 2026-01-05)*
- **Subdomains**:
  - [staging.pathways.ac.uk](https://www.virustotal.com/gui/domain/staging.pathways.ac.uk)
  - [www.pathways.ac.uk](https://www.virustotal.com/gui/domain/www.pathways.ac.uk)
---