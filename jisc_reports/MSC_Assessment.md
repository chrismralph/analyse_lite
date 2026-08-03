# GTI Analysis Report
Generated on: 2026-07-31 13:20:25


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

**Target Domain:** [prescribingsafetyassessment.ac.uk](https://www.virustotal.com/gui/domain/prescribingsafetyassessment.ac.uk)  
**Assessment Date:** July 31, 2026  
**Overall Threat Level:** **NONE / UNDETECTED** (0/91 Security Vendor Detections)  

---

## I. Executive Summary

A comprehensive threat intelligence evaluation was conducted for the target domain [prescribingsafetyassessment.ac.uk](https://www.virustotal.com/gui/domain/prescribingsafetyassessment.ac.uk) based on aggregated threat telemetry from VirusTotal and Google Threat Intelligence (GTI). The domain serves as an educational assessment platform utilized within the UK academic and healthcare framework (Prescribing Safety Assessment).

Out of 91 security vendors evaluated, **0 vendors flagged the target domain as malicious or suspicious**. All associated URLs, downloadable document resources (e.g., PDF blueprints and manuals), and subdomains evaluated return an **UNDETECTED** or **BENIGN** verdict. Network infrastructure analysis shows dynamic DNS resolutions across Amazon Web Services (AWS) infrastructure located predominantly in the Europe region.

While no active malintent, C2 infrastructure, or compromise indicators were identified, administrative and authentication subdomains—such as [admin.prescribingsafetyassessment.ac.uk](https://www.virustotal.com/gui/domain/admin.prescribingsafetyassessment.ac.uk) and [auth.prescribingsafetyassessment.ac.uk](https://www.virustotal.com/gui/domain/auth.prescribingsafetyassessment.ac.uk)—represent high-value attack surfaces requiring strict access controls and continuous monitoring.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
Currently, **no threat actors** have been linked to [prescribingsafetyassessment.ac.uk](https://www.virustotal.com/gui/domain/prescribingsafetyassessment.ac.uk) or its sub-infrastructure in the analyzed telemetry.

### Campaign Analysis
There are **no active threat campaigns** associated with this target domain. 

*Contextual Threat Intelligence Note:* Academic (`.ac.uk`) and medical certification platforms are frequent targets for credential harvesting campaigns (e.g., spear-phishing aimed at healthcare personnel or students). Although no malicious activity or impersonation campaigns have been identified in this dataset, monitoring for typosquatted domains and unauthorized access attempts on endpoints like [auth.prescribingsafetyassessment.ac.uk](https://www.virustotal.com/gui/domain/auth.prescribingsafetyassessment.ac.uk) remains essential.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Maintain Defensive Posture on Authentication Endpoints:** Ensure robust multi-factor authentication (MFA) and strict rate-limiting on sensitive subdomains such as [auth.prescribingsafetyassessment.ac.uk](https://www.virustotal.com/gui/domain/auth.prescribingsafetyassessment.ac.uk) and [admin.prescribingsafetyassessment.ac.uk](https://www.virustotal.com/gui/domain/admin.prescribingsafetyassessment.ac.uk).
2. **Resource Integrity Verification:** Implement periodic automated integrity checks on hosted PDF documentation (e.g., [https://prescribingsafetyassessment.ac.uk/resources/PSA-Blueprint-August-2018.pdf](https://www.virustotal.com/gui/url/faa982860b7922b8522f005e31002990c141216a2fa1ac36353d0a1199258a03)) to ensure public-facing educational resources are not altered or replaced with malicious payloads.
3. **Monitor Infrastructure Dynamic IPs:** Monitor AWS IP transitions to detect potential IP hijacking or unintended DNS misconfigurations across associated AWS endpoints.

### Proactive Detection Rules (YARA)
To proactively detect potential file injection or document weaponization (e.g., malicious embedded scripts inside PDF manuals), the following proactive YARA rule is provided:

```yara
rule Proactive_PDF_Malware_Hunting
{
    meta:
        description = "Proactively detects suspicious executable actions and embedded JavaScript in academic PDF documents"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Low"
    strings:
        $pdf_header = "%PDF-"
        $js = "/JavaScript"
        $action = "/JS"
        $openaction = "/OpenAction"
    condition:
        $pdf_header at 0 and ($js or $action or $openaction)
}
```

### Network Blocklist & Allowlist Candidates

* **Blocklist Candidates:** **None**. Blocking these IPs or domains is **not recommended** as doing so would interrupt legitimate operational access to the UK Prescribing Safety Assessment portal.
* **Monitored Infrastructure / IP Telemetry Allowlist:**
  * [99.80.225.86](https://www.virustotal.com/gui/ip-address/99.80.225.86)
  * [54.217.210.228](https://www.virustotal.com/gui/ip-address/54.217.210.228)
  * [63.33.28.198](https://www.virustotal.com/gui/ip-address/63.33.28.198)
  * [54.247.62.2](https://www.virustotal.com/gui/ip-address/54.247.62.2)
  * [52.213.80.201](https://www.virustotal.com/gui/ip-address/52.213.80.201)
  * [108.133.44.90](https://www.virustotal.com/gui/ip-address/108.133.44.90)
  * [99.81.226.89](https://www.virustotal.com/gui/ip-address/99.81.226.89)
  * [52.49.226.85](https://www.virustotal.com/gui/ip-address/52.49.226.85)
  * [18.202.44.31](https://www.virustotal.com/gui/ip-address/18.202.44.31)
  * [34.246.151.46](https://www.virustotal.com/gui/ip-address/34.246.151.46)
  * [34.247.141.253](https://www.virustotal.com/gui/ip-address/34.247.141.253)
  * [54.229.45.111](https://www.virustotal.com/gui/ip-address/54.229.45.111)
  * [108.131.180.57](https://www.virustotal.com/gui/ip-address/108.131.180.57)
  * [52.16.222.186](https://www.virustotal.com/gui/ip-address/52.16.222.186)
  * [63.35.153.110](https://www.virustotal.com/gui/ip-address/63.35.153.110)

---

## IV. Key Threats Identified

### Malicious Files Assessment
No malicious files, scripts, or payloads were identified in the telemetry dataset.

| Severity Level | Threat Count | Status / Details |
| :--- | :--- | :--- |
| **Critical** | 0 | No critical threats identified |
| **High** | 0 | No high severity threats identified |
| **Medium** | 0 | No medium severity threats identified |
| **Low / Informational** | 0 | All evaluated objects are benign/undetected |

The domain [prescribingsafetyassessment.ac.uk](https://www.virustotal.com/gui/domain/prescribingsafetyassessment.ac.uk) scored **0/91** security vendor flags, placing it in a clean risk category.

---

## V. Undetected/Benign Observations

Analysis of associated web URLs, documents, and subdomains reveals typical operational behavior for a web platform. All observed URLs and subdomains show clean records across all scanning engines.

### Evaluated Web Resources & Files
1. **Core Web Index & Portal Paths:**
   * [https://prescribingsafetyassessment.ac.uk/](https://www.virustotal.com/gui/url/3251c3e8ffc8df57bd10904f34638bf488a5057809d1a6f9eb55784e7398d633) *(0/92 malicious)*
   * [http://prescribingsafetyassessment.ac.uk/](https://www.virustotal.com/gui/url/03645a66802e9e81227f031b73e8bae4db2d9797b3fa073eada11c5cdb4134a6) *(0/92 malicious)*
   * [https://prescribingsafetyassessment.ac.uk/Assessment/Index](https://www.virustotal.com/gui/url/4b2819be2d0654cbed474180acd449fb9ff4fc51e60fb45ba76b028fd47eb11c) *(0/95 malicious)*
   * [https://prescribingsafetyassessment.ac.uk/resources](https://www.virustotal.com/gui/url/567085ea32272eda606ea63d499b7bf311a2328bc89f4ae5c6141b6fe1d305da) *(0/84 malicious)*
   * [https://prescribingsafetyassessment.ac.uk/icons/Envelope.png](https://www.virustotal.com/gui/url/a0b58e17b98b76668a31087f9f66494d41b93642ef217b1b6b5076bfeb3f7785) *(0/76 malicious)*
   * URL Hash Reference [181f5d85c5ba8bf545f03df10233752dedce031aa6ef0f2fddcf2c26efaa6bf9](https://www.virustotal.com/gui/url/181f5d85c5ba8bf545f03df10233752dedce031aa6ef0f2fddcf2c26efaa6bf9) *(Undetected)*

2. **Educational & Guidance Documents:**
   * [https://prescribingsafetyassessment.ac.uk/resources/PSA-Blueprint-Aug%202017%20final.pdf](https://www.virustotal.com/gui/url/64933ac53a6267862085244e4b43975c679b6744e6db51712e58cf50013e3898) *(0/97 malicious)*
   * [https://prescribingsafetyassessment.ac.uk/resources/PSA-Blueprint-August-2018.pdf](https://www.virustotal.com/gui/url/faa982860b7922b8522f005e31002990c141216a2fa1ac36353d0a1199258a03) *(0/96 malicious)*
   * [https://prescribingsafetyassessment.ac.uk/resources/PSA-Item-Writing-Manual.pdf](https://www.virustotal.com/gui/url/09fa5d72b02c29226be64605ae1c2f1cafacbcbecbcd603967335c626f62ee07) *(0/94 malicious)*

### Discovered Subdomains
The following subdomains belong to the primary domain network and reflect legitimate staging, administration, authentication, and resource distribution infrastructure:
* [www.prescribingsafetyassessment.ac.uk](https://www.virustotal.com/gui/domain/www.prescribingsafetyassessment.ac.uk)
* [admin.prescribingsafetyassessment.ac.uk](https://www.virustotal.com/gui/domain/admin.prescribingsafetyassessment.ac.uk)
* [auth.prescribingsafetyassessment.ac.uk](https://www.virustotal.com/gui/domain/auth.prescribingsafetyassessment.ac.uk)
* [hub.prescribingsafetyassessment.ac.uk](https://www.virustotal.com/gui/domain/hub.prescribingsafetyassessment.ac.uk)
* [archive.prescribingsafetyassessment.ac.uk](https://www.virustotal.com/gui/domain/archive.prescribingsafetyassessment.ac.uk)
* [uk-production-resources.prescribingsafetyassessment.ac.uk](https://www.virustotal.com/gui/domain/uk-production-resources.prescribingsafetyassessment.ac.uk)
* [beta.prescribingsafetyassessment.ac.uk](https://www.virustotal.com/gui/domain/beta.prescribingsafetyassessment.ac.uk)
* [testpsa2.prescribingsafetyassessment.ac.uk](https://www.virustotal.com/gui/domain/testpsa2.prescribingsafetyassessment.ac.uk)
* [testpsa3.prescribingsafetyassessment.ac.uk](https://www.virustotal.com/gui/domain/testpsa3.prescribingsafetyassessment.ac.uk)

**Conclusion:** The infrastructure mapped to [prescribingsafetyassessment.ac.uk](https://www.virustotal.com/gui/domain/prescribingsafetyassessment.ac.uk) currently poses no cyber security threat to the organization. Standard posture management and routine monitoring are recommended.

---

## Target (DOMAIN): [prescribingsafetyassessment.ac.uk](https://www.virustotal.com/gui/domain/prescribingsafetyassessment.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://prescribingsafetyassessment.ac.uk/](https://www.virustotal.com/gui/url/3251c3e8ffc8df57bd10904f34638bf488a5057809d1a6f9eb55784e7398d633) *(Verdict: 0/92 malicious)*
  - [https://prescribingsafetyassessment.ac.uk/Assessment/Index](https://www.virustotal.com/gui/url/4b2819be2d0654cbed474180acd449fb9ff4fc51e60fb45ba76b028fd47eb11c) *(Verdict: 0/95 malicious)*
  - [http://prescribingsafetyassessment.ac.uk/](https://www.virustotal.com/gui/url/03645a66802e9e81227f031b73e8bae4db2d9797b3fa073eada11c5cdb4134a6) *(Verdict: 0/92 malicious)*
  - [https://prescribingsafetyassessment.ac.uk/resources/PSA-Blueprint-Aug%202017%20final.pdf](https://www.virustotal.com/gui/url/64933ac53a6267862085244e4b43975c679b6744e6db51712e58cf50013e3898) *(Verdict: 0/97 malicious)*
  - [https://prescribingsafetyassessment.ac.uk/resources/PSA-Blueprint-August-2018.pdf](https://www.virustotal.com/gui/url/faa982860b7922b8522f005e31002990c141216a2fa1ac36353d0a1199258a03) *(Verdict: 0/96 malicious)*
  - [https://prescribingsafetyassessment.ac.uk/resources/PSA-Item-Writing-Manual.pdf](https://www.virustotal.com/gui/url/09fa5d72b02c29226be64605ae1c2f1cafacbcbecbcd603967335c626f62ee07) *(Verdict: 0/94 malicious)*
  - [181f5d85c5ba8bf545f03df10233752dedce031aa6ef0f2fddcf2c26efaa6bf9](https://www.virustotal.com/gui/url/181f5d85c5ba8bf545f03df10233752dedce031aa6ef0f2fddcf2c26efaa6bf9) *(Verdict: Undetected)*
  - [https://prescribingsafetyassessment.ac.uk/resources](https://www.virustotal.com/gui/url/567085ea32272eda606ea63d499b7bf311a2328bc89f4ae5c6141b6fe1d305da) *(Verdict: 0/84 malicious)*
  - [https://prescribingsafetyassessment.ac.uk/icons/Envelope.png](https://www.virustotal.com/gui/url/a0b58e17b98b76668a31087f9f66494d41b93642ef217b1b6b5076bfeb3f7785) *(Verdict: 0/76 malicious)*
- **IP / Domain Resolutions**:
  - [99.80.225.86](https://www.virustotal.com/gui/ip-address/99.80.225.86) *(Date: 2026-07-26)*
  - [54.217.210.228](https://www.virustotal.com/gui/ip-address/54.217.210.228) *(Date: 2026-07-23)*
  - [63.33.28.198](https://www.virustotal.com/gui/ip-address/63.33.28.198) *(Date: 2026-07-12)*
  - [54.247.62.2](https://www.virustotal.com/gui/ip-address/54.247.62.2) *(Date: 2026-07-05)*
  - [52.213.80.201](https://www.virustotal.com/gui/ip-address/52.213.80.201) *(Date: 2026-06-30)*
  - [108.133.44.90](https://www.virustotal.com/gui/ip-address/108.133.44.90) *(Date: 2026-06-18)*
  - [99.81.226.89](https://www.virustotal.com/gui/ip-address/99.81.226.89) *(Date: 2026-06-18)*
  - [52.49.226.85](https://www.virustotal.com/gui/ip-address/52.49.226.85) *(Date: 2026-06-12)*
  - [18.202.44.31](https://www.virustotal.com/gui/ip-address/18.202.44.31) *(Date: 2026-06-07)*
  - [34.246.151.46](https://www.virustotal.com/gui/ip-address/34.246.151.46) *(Date: 2026-06-03)*
  - [34.247.141.253](https://www.virustotal.com/gui/ip-address/34.247.141.253) *(Date: 2026-06-03)*
  - [54.229.45.111](https://www.virustotal.com/gui/ip-address/54.229.45.111) *(Date: 2026-05-21)*
  - [108.131.180.57](https://www.virustotal.com/gui/ip-address/108.131.180.57) *(Date: 2026-05-21)*
  - [52.16.222.186](https://www.virustotal.com/gui/ip-address/52.16.222.186) *(Date: 2026-05-14)*
  - [63.35.153.110](https://www.virustotal.com/gui/ip-address/63.35.153.110) *(Date: 2026-05-10)*
- **Subdomains**:
  - [admin.prescribingsafetyassessment.ac.uk](https://www.virustotal.com/gui/domain/admin.prescribingsafetyassessment.ac.uk)
  - [hub.prescribingsafetyassessment.ac.uk](https://www.virustotal.com/gui/domain/hub.prescribingsafetyassessment.ac.uk)
  - [uk-production-resources.prescribingsafetyassessment.ac.uk](https://www.virustotal.com/gui/domain/uk-production-resources.prescribingsafetyassessment.ac.uk)
  - [archive.prescribingsafetyassessment.ac.uk](https://www.virustotal.com/gui/domain/archive.prescribingsafetyassessment.ac.uk)
  - [auth.prescribingsafetyassessment.ac.uk](https://www.virustotal.com/gui/domain/auth.prescribingsafetyassessment.ac.uk)
  - [beta.prescribingsafetyassessment.ac.uk](https://www.virustotal.com/gui/domain/beta.prescribingsafetyassessment.ac.uk)
  - [testpsa2.prescribingsafetyassessment.ac.uk](https://www.virustotal.com/gui/domain/testpsa2.prescribingsafetyassessment.ac.uk)
  - [www.prescribingsafetyassessment.ac.uk](https://www.virustotal.com/gui/domain/www.prescribingsafetyassessment.ac.uk)
  - [testpsa3.prescribingsafetyassessment.ac.uk](https://www.virustotal.com/gui/domain/testpsa3.prescribingsafetyassessment.ac.uk)
  - [prescribingsafetyassessment.ac.uk](https://www.virustotal.com/gui/domain/prescribingsafetyassessment.ac.uk)
---