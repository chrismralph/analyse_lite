# GTI Analysis Report
Generated on: 2026-07-31 12:21:44


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation for [aits.ac.uk](https://www.virustotal.com/gui/domain/aits.ac.uk)

**Report Date:** July 31, 2026  
**Prepared By:** Senior Cyber Threat Intelligence (CTI) Analyst  
**Target Assessed:** Target Domain [aits.ac.uk](https://www.virustotal.com/gui/domain/aits.ac.uk)  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was performed on the UK academic domain [aits.ac.uk](https://www.virustotal.com/gui/domain/aits.ac.uk) and its associated infrastructure utilizing Global Threat Intelligence (GTI) data. The evaluation examined root domains, associated subdomains, web endpoints, and historical IP resolutions.

The baseline risk assessment for [aits.ac.uk](https://www.virustotal.com/gui/domain/aits.ac.uk) is **UNDETECTED** with a **NONE (0/91 security vendor flags)** overall severity score. All associated web assets—including public course endpoints, policy documents, and Virtual Learning Environment (VLE) services—yielded consistent 0-detection verdicts across security engines. 

Historical infrastructure tracking reveals IP resolutions dating back to 2021 ([77.68.89.32](https://www.virustotal.com/gui/ip-address/77.68.89.32)) and 2023 ([77.68.117.205](https://www.virustotal.com/gui/ip-address/77.68.117.205)). Current findings indicate that the infrastructure functions as legitimate UK academic web hosting and remote learning portals without active signs of compromised infrastructure, command-and-control (C2) hosting, or active phishing campaigns.

---

## II. Threat Actors and Campaigns

Based on current multi-engine security telemetry, there are **no explicit Threat Actors or active Cyber Campaigns** directly linked to [aits.ac.uk](https://www.virustotal.com/gui/domain/aits.ac.uk) or its resolved hosting infrastructure.

### Sector-Specific Threat Landscape Note:
While no active attribution exists in this data slice, academic institutions carrying `.ac.uk` top-level domains remain high-value targets for Advanced Persistent Threat (APT) groups (e.g., opportunistic credential harvesters, ransomware affiliates, and state-sponsored espionage actors targeting academic research). Common adversary TTPs (Tactics, Techniques, and Procedures) against educational environments include:
*   **Credential Harvesting via VLE Spoofing:** Mimicking portals like [vle.aits.ac.uk](https://www.virustotal.com/gui/domain/vle.aits.ac.uk) to intercept student and faculty Single Sign-On (SSO) credentials.
*   **Subdomain Hijacking:** Exploiting stale DNS records for subdomains such as [status.aits.ac.uk](https://www.virustotal.com/gui/domain/status.aits.ac.uk) if third-party hosting dependencies expire.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps

1.  **Continuous Subdomain & Infrastructure Monitoring:** Establish automated DNS monitoring for registered subdomains [status.aits.ac.uk](https://www.virustotal.com/gui/domain/status.aits.ac.uk), [www.aits.ac.uk](https://www.virustotal.com/gui/domain/www.aits.ac.uk), and [vle.aits.ac.uk](https://www.virustotal.com/gui/domain/vle.aits.ac.uk) to detect unauthorized record changes or pointing to untrusted external hosting providers.
2.  **HTTPS Enforcement & Header Security:** Ensure all HTTP endpoints such as [http://aits.ac.uk/](https://www.virustotal.com/gui/url/f8231691601f1537891929a8190e9c5fd50c9bec7e325d58be86f4c2ac3d2689) and [http://vle.aits.ac.uk/](https://www.virustotal.com/gui/url/ff2fe0fa574881ad699f132da402691605ac0f9288e975cb1c27af5cf5745f18) enforce HTTPS redirectional policies with HTTP Strict Transport Security (HSTS) enabled.
3.  **Proactive Threat Hunting:** Deploy detection mechanisms to flag domain typosquatting and unauthorized web cloning targeting the institution's VLE login services.

### Draft YARA Rule Syntax

The following proactive YARA rule can be deployed within email security gateways or Web Application Firewalls (WAF) to detect unauthorized external pages attempting to clone or phish the [aits.ac.uk](https://www.virustotal.com/gui/domain/aits.ac.uk) Virtual Learning Environment (VLE) assets.

```yara
rule Hunt_Academic_VLE_Phishing_Clones {
    meta:
        description = "Detects potential external phishing pages or unauthorized clones targeting AITS VLE academic infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        reference = "aits.ac.uk-threat-eval"
        severity = "Medium"
    strings:
        $domain = "aits.ac.uk" ascii wide nocase
        $uri_1 = "GDPR_VLE_Usage_Policy" ascii wide nocase
        $uri_2 = "CI_MODULE_L4_UCPD" ascii wide nocase
        $vle_keyword = "Virtual Learning Environment" ascii wide nocase
        $phish_form = "<form" ascii wide nocase
        $input_pass = "type=\"password\"" ascii wide nocase
    condition:
        $domain and (any of ($uri_*)) and ($phish_form and $input_pass)
}
```

### Network Blocklist & Baseline Candidates

Because telemetry yields **0 vendor detections**, these IPs and domains should **not** be aggressively blocked in network firewalls as malicious entities. Instead, they should be added to **allowlist baselines or network monitoring zones**:

*   **Infrastructure Domain Candidates for Monitoring:**
    *   [aits.ac.uk](https://www.virustotal.com/gui/domain/aits.ac.uk)
    *   [www.aits.ac.uk](https://www.virustotal.com/gui/domain/www.aits.ac.uk)
    *   [vle.aits.ac.uk](https://www.virustotal.com/gui/domain/vle.aits.ac.uk)
    *   [status.aits.ac.uk](https://www.virustotal.com/gui/domain/status.aits.ac.uk)
*   **Hosting IP Historical Baseline:**
    *   [77.68.117.205](https://www.virustotal.com/gui/ip-address/77.68.117.205) *(Historical resolution: Jan 2023)*
    *   [77.68.89.32](https://www.virustotal.com/gui/ip-address/77.68.89.32) *(Historical resolution: Feb 2021)*

---

## IV. Key Threats Identified

The assessed infrastructure was reviewed across vendor intelligence databases. Threat findings are categorized below by severity level:

### Critical Severity Threats
*   *No threats identified.*

### High Severity Threats
*   *No threats identified.*

### Medium Severity Threats
*   *No threats identified.*

### Low / Info Severity Analysis
*   **Infrastructure Asset Exposure:**  
    *   Target Domain: [aits.ac.uk](https://www.virustotal.com/gui/domain/aits.ac.uk) (0/91 vendor detections).
    *   Public facing endpoints, including academic module descriptions and privacy policies (e.g., [https://aits.ac.uk/GDPR_VLE_%20Usage_Policy.html](https://www.virustotal.com/gui/url/e624b46f3eedf24771864f4ef7d2177594b3219c310867d73127f0b2a498f9d8)), are publicly indexed. While uncompromised, unencrypted endpoints like [http://aits.ac.uk/](https://www.virustotal.com/gui/url/f8231691601f1537891929a8190e9c5fd50c9bec7e325d58be86f4c2ac3d2689) and [http://vle.aits.ac.uk/](https://www.virustotal.com/gui/url/ff2fe0fa574881ad699f132da402691605ac0f9288e975cb1c27af5cf5745f18) represent a standard informational risk if cleartext HTTP traffic is permitted without automatic TLS redirection.

---

## V. Undetected/Benign Observations

All sampled communicators, URLs, subdomains, and historical IP resolutions associated with [aits.ac.uk](https://www.virustotal.com/gui/domain/aits.ac.uk) were confirmed **benign/undetected** by security vendors.

### Detailed Telemetry Breakdown:

1.  **Analyzed Web URLs & Resources:**
    *   [http://aits.ac.uk/](https://www.virustotal.com/gui/url/f8231691601f1537891929a8190e9c5fd50c9bec7e325d58be86f4c2ac3d2689) — **Verdict:** 0/97 malicious engines. Root web service endpoint.
    *   [https://aits.ac.uk/](https://www.virustotal.com/gui/url/ef202cadfa2b21ef04686372f5db8cfdfbb5230c7da918323a46e9e037f37b25) — **Verdict:** 0/90 malicious engines. HTTPS primary portal.
    *   [http://vle.aits.ac.uk/](https://www.virustotal.com/gui/url/ff2fe0fa574881ad699f132da402691605ac0f9288e975cb1c27af5cf5745f18) — **Verdict:** 0/97 malicious engines. Learning portal web access point.
    *   [https://aits.ac.uk/CI_MODULE_L4_UCPD.html](https://www.virustotal.com/gui/url/0af07e499faab399117410b090f60e0735f887ec190fbc96377cb7a3587f9ca8) — **Verdict:** 0/98 malicious engines. Academic course module specification document.
    *   [https://aits.ac.uk/CI_DEG_FDSC_DIRECT.html](https://www.virustotal.com/gui/url/82c4b61daef3389a5312df10e769ead6517f1dfcbb9d13c1b2f98c90109f2405) — **Verdict:** 0/96 malicious engines. Academic degree documentation page.
    *   [https://aits.ac.uk/GDPR_VLE_%20Usage_Policy.html](https://www.virustotal.com/gui/url/e624b46f3eedf24771864f4ef7d2177594b3219c310867d73127f0b2a498f9d8) — **Verdict:** 0/90 malicious engines. Institutional data protection and usage policy file.

2.  **IP Resolution History:**
    *   [77.68.117.205](https://www.virustotal.com/gui/ip-address/77.68.117.205) — Recorded resolution date: January 10, 2023. Clean reputation.
    *   [77.68.89.32](https://www.virustotal.com/gui/ip-address/77.68.89.32) — Recorded resolution date: February 18, 2021. Clean reputation.

3.  **Discovered Institutional Subdomains:**
    *   [aits.ac.uk](https://www.virustotal.com/gui/domain/aits.ac.uk) — Primary academic apex domain.
    *   [www.aits.ac.uk](https://www.virustotal.com/gui/domain/www.aits.ac.uk) — Public WWW web server interface.
    *   [vle.aits.ac.uk](https://www.virustotal.com/gui/domain/vle.aits.ac.uk) — Institutional Virtual Learning Environment system.
    *   [status.aits.ac.uk](https://www.virustotal.com/gui/domain/status.aits.ac.uk) — Infrastructure health monitoring portal.

**Conclusion:**  
The overall infrastructure of [aits.ac.uk](https://www.virustotal.com/gui/domain/aits.ac.uk) presents no indication of ongoing compromise or malicious hosting. Regular security operations should maintain default posture monitoring and enforce strict HTTPS policies across all academic portals.

---

## Target (DOMAIN): [aits.ac.uk](https://www.virustotal.com/gui/domain/aits.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://aits.ac.uk/](https://www.virustotal.com/gui/url/f8231691601f1537891929a8190e9c5fd50c9bec7e325d58be86f4c2ac3d2689) *(Verdict: 0/97 malicious)*
  - [https://aits.ac.uk/CI_MODULE_L4_UCPD.html](https://www.virustotal.com/gui/url/0af07e499faab399117410b090f60e0735f887ec190fbc96377cb7a3587f9ca8) *(Verdict: 0/98 malicious)*
  - [http://vle.aits.ac.uk/](https://www.virustotal.com/gui/url/ff2fe0fa574881ad699f132da402691605ac0f9288e975cb1c27af5cf5745f18) *(Verdict: 0/97 malicious)*
  - [https://aits.ac.uk/CI_DEG_FDSC_DIRECT.html](https://www.virustotal.com/gui/url/82c4b61daef3389a5312df10e769ead6517f1dfcbb9d13c1b2f98c90109f2405) *(Verdict: 0/96 malicious)*
  - [https://aits.ac.uk/](https://www.virustotal.com/gui/url/ef202cadfa2b21ef04686372f5db8cfdfbb5230c7da918323a46e9e037f37b25) *(Verdict: 0/90 malicious)*
  - [https://aits.ac.uk/GDPR_VLE_%20Usage_Policy.html](https://www.virustotal.com/gui/url/e624b46f3eedf24771864f4ef7d2177594b3219c310867d73127f0b2a498f9d8) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [77.68.117.205](https://www.virustotal.com/gui/ip-address/77.68.117.205) *(Date: 2023-01-10)*
  - [77.68.89.32](https://www.virustotal.com/gui/ip-address/77.68.89.32) *(Date: 2021-02-18)*
- **Subdomains**:
  - [aits.ac.uk](https://www.virustotal.com/gui/domain/aits.ac.uk)
  - [status.aits.ac.uk](https://www.virustotal.com/gui/domain/status.aits.ac.uk)
  - [www.aits.ac.uk](https://www.virustotal.com/gui/domain/www.aits.ac.uk)
  - [vle.aits.ac.uk](https://www.virustotal.com/gui/domain/vle.aits.ac.uk)
---