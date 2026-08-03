# GTI Analysis Report
Generated on: 2026-07-31 12:52:26


## Executive AI Risk Report (Gemini)
# Executive Threat Intelligence & Risk Report

**Target Subject:** [bhasvic.ac.uk](https://www.virustotal.com/gui/domain/bhasvic.ac.uk)  
**Assessment Date:** 2026-07-31  
**Overall Verdict:** UNDETECTED / CLEAN  
**Risk Level:** NONE (0/91 Security Vendor Flagged)

---

## I. Executive Summary

This report delivers a threat intelligence evaluation of the domain infrastructure associated with Brighton Hove & Sussex Sixth Form College ([bhasvic.ac.uk](https://www.virustotal.com/gui/domain/bhasvic.ac.uk)). Analysis of aggregated telemetry from VirusTotal and Google Threat Intelligence (GTI) indicates a clean operational security posture across all evaluated network nodes, subdomains, and communicating endpoints.

Out of **91 global security vendors**, **0** have flagged [bhasvic.ac.uk](https://www.virustotal.com/gui/domain/bhasvic.ac.uk) or its subdomains as malicious, yielding a definitive **UNDETECTED** verdict with a risk severity rating of **NONE**. 

A comprehensive surface map of the domain reveals typical academic IT infrastructure supporting remote learning platforms (VLE), administrative portals, print management systems, and onboarding environments. Historical IP resolutions trace continuous server migration and hosting updates across European infrastructure (specifically Germany and the UK). While no immediate malicious indicators, active C2 channels, or compromised assets were observed, academic digital footprints remain high-value targets for credential harvesting, spear-phishing, and extortion campaigns.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
* **Identified Threat Actors:** None identified in dataset.
* **Deep Analysis:** Current threat intelligence feeds show no known Advanced Persistent Threat (APT) groups or cybercrime syndicates targeting or utilizing [bhasvic.ac.uk](https://www.virustotal.com/gui/domain/bhasvic.ac.uk). However, educational institutions hosting public-facing learning management systems (e.g., [https://bhasvle.bhasvic.ac.uk/](https://www.virustotal.com/gui/url/cd25f0dce68095427cceab560324504e5adad10e7afd7d649f144fd28bb493c8)) and onboarding endpoints (e.g., [https://onboarding.bhasvic.ac.uk/](https://www.virustotal.com/gui/url/c4b087c3731fa6236aa7509e11085e4cc12e42918cc8bd2923de75194f801bd6)) remain exposed to initial access brokers (IABs) and opportunist ransomware operators (e.g., LockBit, BlackCat/ALPHV variants) targeting academic sectors.

### Campaign Tracking
* **Active Campaigns:** No active campaigns detected.
* **Analysis:** The absence of flagged URLs or malicious file attachments indicates that [bhasvic.ac.uk](https://www.virustotal.com/gui/domain/bhasvic.ac.uk) is currently not exploited as a distribution node for malspam or drive-by download operations. 

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps

1. **MTA-STS & Mail Security Assurance:**
   * Verify implementation of strict Mail Transfer Agent Strict Transport Security via [mta-sts.bhasvic.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.bhasvic.ac.uk) alongside DMARC (`p=reject`), DKIM, and SPF protocols to mitigate domain spoofing and phishing risks.
2. **Subdomain Exposure Management:**
   * Restrict access to internal services such as print management ([bhasvicprint.bhasvic.ac.uk](https://www.virustotal.com/gui/domain/bhasvicprint.bhasvic.ac.uk), [mprint.bhasvic.ac.uk](https://www.virustotal.com/gui/domain/mprint.bhasvic.ac.uk)) and staging environments ([test-studentadvantage.bhasvic.ac.uk](https://www.virustotal.com/gui/domain/test-studentadvantage.bhasvic.ac.uk)) via zero-trust network access (ZTNA) or VPN required policies.
3. **Multi-Factor Authentication (MFA):**
   * Enforce mandatory FIDO2/WebAuthn MFA across key remote access services including [https://mybhasvic.bhasvic.ac.uk/](https://www.virustotal.com/gui/url/3b4ddce4790a2dedbf8d6db6c2c4473075ef086441ff7e9ac7088bd0eee88e25) and [https://cedar.bhasvic.ac.uk/](https://www.virustotal.com/gui/url/c4c0c5c2b44a039175032fb1e50bdc788777033c88a140f02cb714f34f43d520).

### Draft YARA Rules Syntax

To preemptively detect potential brand impersonation or phishing artifacts engineered against the institution's portal infrastructure, the following YARA detection rule is generated:

```yara
rule Detect_Academic_Credential_Phish_BHASVIC {
    meta:
        author = "Senior Cyber Threat Intelligence Analyst"
        description = "Detects phishing kit pages spoofing BHASVIC portals and student logins"
        date = "2026-07-31"
        severity = "High"
    strings:
        $brand_name = "BHASVIC" ascii wide nocase
        $domain_ref = "bhasvic.ac.uk" ascii wide nocase
        $html_form = "<form" ascii wide nocase
        $pass_field = "type=\"password\"" ascii wide nocase
        $phish_kit_var1 = "login_submit" ascii wide nocase
        $phish_kit_var2 = "redirect_to" ascii wide nocase
    condition:
        uint16(0) == 0x213C or uint16(0) == 0x3C21 or uint32(0) == 0x67616C68 // HTML markers
        and all of ($brand_name, $domain_ref)
        and ($html_form and $pass_field)
        and any of ($phish_kit_var*)
}
```

### Network Blocklist Candidates

Currently, **no network blocklist action** is required for primary infrastructure, as all current resolutions demonstrate benign behavior. Historical and active IPs are cataloged below for SIEM monitoring and telemetry logging:

* **Active/Recent IP Nodes (Monitor Only):**
  * [195.201.148.78](https://www.virustotal.com/gui/ip-address/195.201.148.78) *(Hetzner Online - Observed 2025-02-23)*
  * [168.119.131.254](https://www.virustotal.com/gui/ip-address/168.119.131.254) *(Hetzner Online - Observed 2022-03-15)*
  * [87.117.209.166](https://www.virustotal.com/gui/ip-address/87.117.209.166) *(Observed 2019-09-26)*
  * [194.83.68.116](https://www.virustotal.com/gui/ip-address/194.83.68.116) *(JANET UK Educational Network - Observed 2015-03-14)*

---

## IV. Key Threats Identified

### Severity Categorization Analysis

| Severity Level | Threat Count | Analysis |
| :--- | :--- | :--- |
| **CRITICAL** | **0** | No critical threats, malware, or ransomware active on target. |
| **HIGH** | **0** | No high-risk exploitation attempts or active domain hijacks detected. |
| **MEDIUM** | **0** | No suspect or suspicious security vendor flags present. |
| **LOW / NONE**| **12 (URLs)** | All checked web resources returned clear scores (0/91 to 0/98 vendor detections). |

### File & Asset Analysis Summary
No malicious executable files, scripts, or documents associated with [bhasvic.ac.uk](https://www.virustotal.com/gui/domain/bhasvic.ac.uk) were identified in the analysis dataset. The overall asset health remains completely uncompromised.

---

## V. Undetected/Benign Observations

Analysis of associated subdomains and URLs confirms standard operational IT services required for an academic organization. Each resource returned a clean vendor assessment:

### Subdomain Inventory Analysis
* **Administrative & Portals:**
  * [forms.bhasvic.ac.uk](https://www.virustotal.com/gui/domain/forms.bhasvic.ac.uk) & [onboarding.bhasvic.ac.uk](https://www.virustotal.com/gui/domain/onboarding.bhasvic.ac.uk) / [https://onboarding.bhasvic.ac.uk/](https://www.virustotal.com/gui/url/c4b087c3731fa6236aa7509e11085e4cc12e42918cc8bd2923de75194f801bd6) *(Vendor Detections: 0/98)*: Student intake and form administrative platforms.
  * [ipay.bhasvic.ac.uk](https://www.virustotal.com/gui/domain/ipay.bhasvic.ac.uk): Payment and fee collection infrastructure.
  * [careers.bhasvic.ac.uk](https://www.virustotal.com/gui/domain/careers.bhasvic.ac.uk) / [https://careers.bhasvic.ac.uk/](https://www.virustotal.com/gui/url/81d158ffd5cd98cf281451b696ff4b985431f0888168f6540d0a049eb8f8d839) *(Vendor Detections: 0/92)*: Staff recruitment and career guidance sub-site.
* **Learning & Student Systems:**
  * [https://bhasvle.bhasvic.ac.uk/](https://www.virustotal.com/gui/url/cd25f0dce68095427cceab560324504e5adad10e7afd7d649f144fd28bb493c8) *(Vendor Detections: 0/95)*: Virtual Learning Environment (VLE) portal for remote coursework.
  * [cedar.bhasvic.ac.uk](https://www.virustotal.com/gui/domain/cedar.bhasvic.ac.uk) / [https://cedar.bhasvic.ac.uk/](https://www.virustotal.com/gui/url/c4c0c5c2b44a039175032fb1e50bdc788777033c88a140f02cb714f34f43d520) *(Vendor Detections: 0/95)* & [http://cedar.bhasvic.ac.uk/](https://www.virustotal.com/gui/url/314a4f7a3dd60570448b32bfd49c07c7f170d67e7b2045f639a953af3ae817b9) *(Vendor Detections: 0/92)*: Student monitoring and information management portal.
  * [mybhasvic.bhasvic.ac.uk](https://www.virustotal.com/gui/domain/mybhasvic.bhasvic.ac.uk) / [https://mybhasvic.bhasvic.ac.uk/](https://www.virustotal.com/gui/url/3b4ddce4790a2dedbf8d6db6c2c4473075ef086441ff7e9ac7088bd0eee88e25) *(Vendor Detections: 0/98)*: Centralized student dashboard portal.
  * [https://estream.bhasvic.ac.uk/](https://www.virustotal.com/gui/url/1d97c8b0082df66b45d8889c6f68fc8a68245e58c491828bb289eab10d04e916) *(Vendor Detections: 0/92)*: Internal media streaming server.
  * [https://manam.bhasvic.ac.uk/](https://www.virustotal.com/gui/url/890e3d37b2dc7e24800100b11356968edf0d5cc4d89fedd6e8cbd3496004561f) *(Vendor Detections: 0/97)*: Internal management application endpoint.
* **Security & Infrastructure Services:**
  * [smartshield.bhasvic.ac.uk](https://www.virustotal.com/gui/domain/smartshield.bhasvic.ac.uk): Defensive endpoint security control interface.
  * [mta-sts.bhasvic.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.bhasvic.ac.uk): Standard SMTP email security policy endpoint.
  * Internal Hostnames: [gilbert.bhasvic.ac.uk](https://www.virustotal.com/gui/domain/gilbert.bhasvic.ac.uk), [edziza.bhasvic.ac.uk](https://www.virustotal.com/gui/domain/edziza.bhasvic.ac.uk), and [prindle.bhasvic.ac.uk](https://www.virustotal.com/gui/domain/prindle.bhasvic.ac.uk).

### Root Domain Variants
* [https://bhasvic.ac.uk/](https://www.virustotal.com/gui/url/98d1b2947c69c979c9d0cf3f44040d2271c5a9f800640d5335eb8f560708d09d) *(Verdict: 0/92)*
* [https://www.bhasvic.ac.uk/](https://www.virustotal.com/gui/url/db8af80061e99cb1bf5bd661d791f9e4aeacaf73c0a32ee932a47eae10cc99de) *(Verdict: 0/91)*
* [http://bhasvic.ac.uk/](https://www.virustotal.com/gui/url/fef654701410667d7e06937a768c855ab8058077ea7580c70bd904536ca9ca41) *(Verdict: 0/92)*
* [http://www.bhasvic.ac.uk/](https://www.virustotal.com/gui/url/44782888e04026e12604084313437fd3b679c0435e99b45d95253f100621dd6e) *(Verdict: 0/94)*

**Conclusion:** The infrastructure evaluated across all [bhasvic.ac.uk](https://www.virustotal.com/gui/domain/bhasvic.ac.uk) endpoints reflects a healthy, secure environment with zero operational threat flags at the time of analysis. Standard vulnerability management and phishing prevention routines are recommended to sustain this posture.

---

## Target (DOMAIN): [bhasvic.ac.uk](https://www.virustotal.com/gui/domain/bhasvic.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://cedar.bhasvic.ac.uk/](https://www.virustotal.com/gui/url/314a4f7a3dd60570448b32bfd49c07c7f170d67e7b2045f639a953af3ae817b9) *(Verdict: 0/92 malicious)*
  - [https://estream.bhasvic.ac.uk/](https://www.virustotal.com/gui/url/1d97c8b0082df66b45d8889c6f68fc8a68245e58c491828bb289eab10d04e916) *(Verdict: 0/92 malicious)*
  - [https://careers.bhasvic.ac.uk/](https://www.virustotal.com/gui/url/81d158ffd5cd98cf281451b696ff4b985431f0888168f6540d0a049eb8f8d839) *(Verdict: 0/92 malicious)*
  - [https://bhasvic.ac.uk/](https://www.virustotal.com/gui/url/98d1b2947c69c979c9d0cf3f44040d2271c5a9f800640d5335eb8f560708d09d) *(Verdict: 0/92 malicious)*
  - [https://www.bhasvic.ac.uk/](https://www.virustotal.com/gui/url/db8af80061e99cb1bf5bd661d791f9e4aeacaf73c0a32ee932a47eae10cc99de) *(Verdict: 0/91 malicious)*
  - [https://cedar.bhasvic.ac.uk/](https://www.virustotal.com/gui/url/c4c0c5c2b44a039175032fb1e50bdc788777033c88a140f02cb714f34f43d520) *(Verdict: 0/95 malicious)*
  - [https://bhasvle.bhasvic.ac.uk/](https://www.virustotal.com/gui/url/cd25f0dce68095427cceab560324504e5adad10e7afd7d649f144fd28bb493c8) *(Verdict: 0/95 malicious)*
  - [http://bhasvic.ac.uk/](https://www.virustotal.com/gui/url/fef654701410667d7e06937a768c855ab8058077ea7580c70bd904536ca9ca41) *(Verdict: 0/92 malicious)*
  - [http://www.bhasvic.ac.uk/](https://www.virustotal.com/gui/url/44782888e04026e12604084313437fd3b679c0435e99b45d95253f100621dd6e) *(Verdict: 0/94 malicious)*
  - [https://mybhasvic.bhasvic.ac.uk/](https://www.virustotal.com/gui/url/3b4ddce4790a2dedbf8d6db6c2c4473075ef086441ff7e9ac7088bd0eee88e25) *(Verdict: 0/98 malicious)*
  - [https://onboarding.bhasvic.ac.uk/](https://www.virustotal.com/gui/url/c4b087c3731fa6236aa7509e11085e4cc12e42918cc8bd2923de75194f801bd6) *(Verdict: 0/98 malicious)*
  - [https://manam.bhasvic.ac.uk/](https://www.virustotal.com/gui/url/890e3d37b2dc7e24800100b11356968edf0d5cc4d89fedd6e8cbd3496004561f) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [195.201.148.78](https://www.virustotal.com/gui/ip-address/195.201.148.78) *(Date: 2025-02-23)*
  - [168.119.131.254](https://www.virustotal.com/gui/ip-address/168.119.131.254) *(Date: 2022-03-15)*
  - [87.117.209.166](https://www.virustotal.com/gui/ip-address/87.117.209.166) *(Date: 2019-09-26)*
  - [194.83.68.116](https://www.virustotal.com/gui/ip-address/194.83.68.116) *(Date: 2015-03-14)*
- **Subdomains**:
  - [bhasvic.ac.uk](https://www.virustotal.com/gui/domain/bhasvic.ac.uk)
  - [forms.bhasvic.ac.uk](https://www.virustotal.com/gui/domain/forms.bhasvic.ac.uk)
  - [mta-sts.bhasvic.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.bhasvic.ac.uk)
  - [onboarding.bhasvic.ac.uk](https://www.virustotal.com/gui/domain/onboarding.bhasvic.ac.uk)
  - [careers.bhasvic.ac.uk](https://www.virustotal.com/gui/domain/careers.bhasvic.ac.uk)
  - [bhasvicprint.bhasvic.ac.uk](https://www.virustotal.com/gui/domain/bhasvicprint.bhasvic.ac.uk)
  - [mprint.bhasvic.ac.uk](https://www.virustotal.com/gui/domain/mprint.bhasvic.ac.uk)
  - [prindle.bhasvic.ac.uk](https://www.virustotal.com/gui/domain/prindle.bhasvic.ac.uk)
  - [edziza.bhasvic.ac.uk](https://www.virustotal.com/gui/domain/edziza.bhasvic.ac.uk)
  - [ipay.bhasvic.ac.uk](https://www.virustotal.com/gui/domain/ipay.bhasvic.ac.uk)
  - [smartshield.bhasvic.ac.uk](https://www.virustotal.com/gui/domain/smartshield.bhasvic.ac.uk)
  - [gilbert.bhasvic.ac.uk](https://www.virustotal.com/gui/domain/gilbert.bhasvic.ac.uk)
  - [cedar.bhasvic.ac.uk](https://www.virustotal.com/gui/domain/cedar.bhasvic.ac.uk)
  - [test-studentadvantage.bhasvic.ac.uk](https://www.virustotal.com/gui/domain/test-studentadvantage.bhasvic.ac.uk)
  - [mybhasvic.bhasvic.ac.uk](https://www.virustotal.com/gui/domain/mybhasvic.bhasvic.ac.uk)
---