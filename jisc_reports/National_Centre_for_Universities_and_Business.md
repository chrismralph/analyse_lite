# GTI Analysis Report
Generated on: 2026-07-31 13:20:44


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Infrastructure & Threat Analysis

## I. Executive Summary

A threat intelligence assessment was conducted on the domain [keconcordat.ac.uk](https://www.virustotal.com/gui/domain/keconcordat.ac.uk). Based on aggregate threat telemetry collected from VirusTotal and Global Threat Intelligence (GTI) engines, the targeted infrastructure presents an overall assessment verdict of **UNDETECTED** with **0 out of 91 security vendors** flagging the domain as malicious. The overall risk level associated with this asset is currently **NONE**.

Historical resolution data indicates that the domain utilizes dynamic cloud infrastructure (primarily mapped across Amazon Web Services IP ranges in the `3.5.x.x` subnet). The associated subdomains—[www.keconcordat.ac.uk](https://www.virustotal.com/gui/domain/www.keconcordat.ac.uk) and [support.keconcordat.ac.uk](https://www.virustotal.com/gui/domain/support.keconcordat.ac.uk)—as well as the primary entry URL [https://www.keconcordat.ac.uk/](https://www.virustotal.com/gui/url/42bfa3863fdf61bc6e402ed6db8972fcb2803627322bee32e51c27f5e6e54de7), show no active indicators of compromise (IoCs), malicious hosting, or phishing activity. Continuous passive monitoring is recommended to ensure infrastructure integrity remains uncompromised.

---

## II. Threat Actors and Campaigns

Based on the dataset analyzed:
* **Identified Threat Actors**: **None**. No known Advanced Persistent Threat (APT) groups, threat actor profiles, or cybercrime syndicates are currently linked to [keconcordat.ac.uk](https://www.virustotal.com/gui/domain/keconcordat.ac.uk) or its resolved IP infrastructure.
* **Identified Campaigns**: **None**. There is no observed mapping to active malicious campaigns, targeted spear-phishing operations, or credential-harvesting pushes.

The domain represents standard academic/institutional web infrastructure without telemetry suggesting exposure to coordinated adversary operations.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Maintain Defensive Posture**: Continue routine threat hunting and DNS monitoring for domain impersonation or lookalike registered domains targeting [keconcordat.ac.uk](https://www.virustotal.com/gui/domain/keconcordat.ac.uk).
2. **Subdomain Auditing**: Secure administrative endpoints associated with subdomains, specifically monitoring [support.keconcordat.ac.uk](https://www.virustotal.com/gui/domain/support.keconcordat.ac.uk) for unpatched web applications or open relay vulnerabilities.
3. **Infrastructure Monitoring**: Track dynamic IP rotations across Amazon AWS infrastructure to ensure no IP space overlap with malicious actors.

### Proactive YARA Detection Rule
While no malicious payload was identified in the provided dataset, the following detection rule can be deployed within endpoint or network monitoring solutions to hunt for potential brand spoofing or unauthorized credential landing pages referencing the target domain.

```yara
rule Hunt_Academic_Domain_Impersonation {
    meta:
        description = "Detects web pages or files containing potential credential harvesting strings referencing keconcordat.ac.uk"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        severity = "Informational"
    strings:
        $target_domain = "keconcordat.ac.uk" ascii wide nocase
        $phish_kw1 = "login" ascii wide nocase
        $phish_kw2 = "password" ascii wide nocase
        $phish_kw3 = "account verification" ascii wide nocase
    condition:
        $target_domain and 1 of ($phish_kw*)
}
```

### Network Blocklist Candidates
* **Malicious IPs**: **None**. None of the historical IPs resolved for this domain exhibit malicious activity.
* **Malicious Domains**: **None**. Neither [keconcordat.ac.uk](https://www.virustotal.com/gui/domain/keconcordat.ac.uk) nor its subdomains [www.keconcordat.ac.uk](https://www.virustotal.com/gui/domain/www.keconcordat.ac.uk) and [support.keconcordat.ac.uk](https://www.virustotal.com/gui/domain/support.keconcordat.ac.uk) qualify for blocklisting.

---

## IV. Key Threats Identified

No file artifacts or network indicators in the evaluated dataset were categorized as malicious.

* **Critical Severity**: None
* **High Severity**: None
* **Medium Severity**: None
* **Low Severity**: None

---

## V. Undetected/Benign Observations

The evaluated infrastructure consists entirely of legitimate, benign assets:

### 1. Primary Target Domain & URLs
* **Domain**: [keconcordat.ac.uk](https://www.virustotal.com/gui/domain/keconcordat.ac.uk)
  * **Status**: Clean (0/91 security vendor detections).
  * **Purpose**: Primary institutional/academic web domain for the Knowledge Exchange Concordat.
* **Associated URL**: [https://www.keconcordat.ac.uk/](https://www.virustotal.com/gui/url/42bfa3863fdf61bc6e402ed6db8972fcb2803627322bee32e51c27f5e6e54de7)
  * **Status**: Clean (0/98 security vendor detections).

### 2. Resolved Infrastructure (IP Addresses)
The target domain resolves to dynamic IP space hosted within Amazon AWS (`3.5.x.x` network range). These IP resolutions represent benign load-balancer or cloud-hosting egress points:
* [3.5.72.108](https://www.virustotal.com/gui/ip-address/3.5.72.108) (Observed: 2026-02-27)
* [3.5.74.53](https://www.virustotal.com/gui/ip-address/3.5.74.53) (Observed: 2026-02-27)
* [3.5.75.92](https://www.virustotal.com/gui/ip-address/3.5.75.92) (Observed: 2026-02-27)
* [3.5.67.246](https://www.virustotal.com/gui/ip-address/3.5.67.246) (Observed: 2026-02-27)
* [3.5.74.40](https://www.virustotal.com/gui/ip-address/3.5.74.40) (Observed: 2026-02-27)
* [3.5.73.104](https://www.virustotal.com/gui/ip-address/3.5.73.104) (Observed: 2026-02-20)
* [3.5.75.51](https://www.virustotal.com/gui/ip-address/3.5.75.51) (Observed: 2026-02-18)
* [3.5.71.76](https://www.virustotal.com/gui/ip-address/3.5.71.76) (Observed: 2026-02-18)
* [3.5.67.249](https://www.virustotal.com/gui/ip-address/3.5.67.249) (Observed: 2026-02-18)
* [3.5.64.229](https://www.virustotal.com/gui/ip-address/3.5.64.229) (Observed: 2026-02-18)
* [3.5.66.21](https://www.virustotal.com/gui/ip-address/3.5.66.21) (Observed: 2026-02-14)
* [3.5.75.7](https://www.virustotal.com/gui/ip-address/3.5.75.7) (Observed: 2026-02-14)
* [3.5.71.126](https://www.virustotal.com/gui/ip-address/3.5.71.126) (Observed: 2026-02-14)
* [3.5.71.71](https://www.virustotal.com/gui/ip-address/3.5.71.71) (Observed: 2026-02-14)
* [3.5.64.200](https://www.virustotal.com/gui/ip-address/3.5.64.200) (Observed: 2026-02-12)

### 3. Subdomains
* [www.keconcordat.ac.uk](https://www.virustotal.com/gui/domain/www.keconcordat.ac.uk) - Standard web host alias.
* [support.keconcordat.ac.uk](https://www.virustotal.com/gui/domain/support.keconcordat.ac.uk) - Dedicated portal endpoint, benign posture confirmed.

---

## Target (DOMAIN): [keconcordat.ac.uk](https://www.virustotal.com/gui/domain/keconcordat.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.keconcordat.ac.uk/](https://www.virustotal.com/gui/url/42bfa3863fdf61bc6e402ed6db8972fcb2803627322bee32e51c27f5e6e54de7) *(Verdict: 0/98 malicious)*
- **IP / Domain Resolutions**:
  - [3.5.72.108](https://www.virustotal.com/gui/ip-address/3.5.72.108) *(Date: 2026-02-27)*
  - [3.5.74.53](https://www.virustotal.com/gui/ip-address/3.5.74.53) *(Date: 2026-02-27)*
  - [3.5.75.92](https://www.virustotal.com/gui/ip-address/3.5.75.92) *(Date: 2026-02-27)*
  - [3.5.67.246](https://www.virustotal.com/gui/ip-address/3.5.67.246) *(Date: 2026-02-27)*
  - [3.5.74.40](https://www.virustotal.com/gui/ip-address/3.5.74.40) *(Date: 2026-02-27)*
  - [3.5.73.104](https://www.virustotal.com/gui/ip-address/3.5.73.104) *(Date: 2026-02-20)*
  - [3.5.75.51](https://www.virustotal.com/gui/ip-address/3.5.75.51) *(Date: 2026-02-18)*
  - [3.5.71.76](https://www.virustotal.com/gui/ip-address/3.5.71.76) *(Date: 2026-02-18)*
  - [3.5.67.249](https://www.virustotal.com/gui/ip-address/3.5.67.249) *(Date: 2026-02-18)*
  - [3.5.64.229](https://www.virustotal.com/gui/ip-address/3.5.64.229) *(Date: 2026-02-18)*
  - [3.5.66.21](https://www.virustotal.com/gui/ip-address/3.5.66.21) *(Date: 2026-02-14)*
  - [3.5.75.7](https://www.virustotal.com/gui/ip-address/3.5.75.7) *(Date: 2026-02-14)*
  - [3.5.71.126](https://www.virustotal.com/gui/ip-address/3.5.71.126) *(Date: 2026-02-14)*
  - [3.5.71.71](https://www.virustotal.com/gui/ip-address/3.5.71.71) *(Date: 2026-02-14)*
  - [3.5.64.200](https://www.virustotal.com/gui/ip-address/3.5.64.200) *(Date: 2026-02-12)*
- **Subdomains**:
  - [www.keconcordat.ac.uk](https://www.virustotal.com/gui/domain/www.keconcordat.ac.uk)
  - [support.keconcordat.ac.uk](https://www.virustotal.com/gui/domain/support.keconcordat.ac.uk)
---