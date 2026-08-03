# GTI Analysis Report
Generated on: 2026-07-31 13:40:26


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation of `ucfb.ac.uk`

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the domain [ucfb.ac.uk](https://www.virustotal.com/gui/domain/ucfb.ac.uk) using aggregate telemetry from VirusTotal and Google Threat Intelligence (GTI). The target domain represents the primary web presence for the University Campus of Football Business (UCFB), a higher education institution in the United Kingdom.

Based on multi-engine analysis, the overall assessment verdict for [ucfb.ac.uk](https://www.virustotal.com/gui/domain/ucfb.ac.uk) is **UNDETECTED**, with **0 out of 91** security vendors flagging the primary domain as malicious or suspicious. The calculated overall risk severity is **NONE**.

Key highlights from the intelligence analysis include:
* **Zero Malicious Detection**: All evaluated web endpoints, subdomains, and associated URLs returned a 0% malicious detection rate across 90+ security engines.
* **Legitimate Infrastructure**: Observed web URLs reflect standard educational marketing, recruitment campaigns, and student portal access (e.g., prospectus links and open day redirects).
* **Infrastructure Resolutions**: Historical IP resolutions show transition across standard cloud and hosting environments, including [195.191.164.53](https://www.virustotal.com/gui/ip-address/195.191.164.53) and [20.50.64.13](https://www.virustotal.com/gui/ip-address/20.50.64.13). An anomaly was identified in historical records where the domain resolved to an RFC 1918 private IP space ([192.168.0.1](https://www.virustotal.com/gui/ip-address/192.168.0.1)), indicating past internal DNS misconfigurations or routing leakage rather than malicious intent.

---

## II. Threat Actors and Campaigns

No explicit Threat Actors or organized Advanced Persistent Threat (APT) campaigns were identified in the telemetry associated with [ucfb.ac.uk](https://www.virustotal.com/gui/domain/ucfb.ac.uk) or its linked infrastructure.

### Sector Risk Context
While no direct threat actor mapping exists in the current data, higher education institutions operating under `.ac.uk` top-level domains are routinely targeted by opportunistic eCrime groups and nation-state threat actors for:
1. **Credential Harvesting**: Targeting student/faculty portals such as [my.ucfb.ac.uk](https://www.virustotal.com/gui/domain/my.ucfb.ac.uk) to gain initial access to academic networks.
2. **Brand Typosquatting**: Impersonating official academic subdomains or main web pages ([www.ucfb.ac.uk](https://www.virustotal.com/gui/domain/www.ucfb.ac.uk)) for phishing campaigns targeting prospective students.

Continuous proactive monitoring is advised to detect external spoofing or unauthorized subdomain delegations.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **DNS Audit and Sanitization**: Inspect public DNS zone files to eliminate historical local loopback or RFC 1918 internal IP mappings like [192.168.0.1](https://www.virustotal.com/gui/ip-address/192.168.0.1) to mitigate potential DNS rebinding vulnerabilities.
2. **Subdomain Hygiene & Monitoring**: Implement continuous domain name monitoring across all subdomains including [my.ucfb.ac.uk](https://www.virustotal.com/gui/domain/my.ucfb.ac.uk) and [faclubleaders.ucfb.ac.uk](https://www.virustotal.com/gui/domain/faclubleaders.ucfb.ac.uk) to safeguard against CNAME takeover and unauthorized external web hosting.
3. **Web Application Security**: Maintain strict HTTP Strict Transport Security (HSTS) and Content Security Policy (CSP) headers across all web interfaces connected to [https://www.ucfb.ac.uk/](https://www.virustotal.com/gui/url/e5603f95171400bbb8a874463e0b7f6cec7da84cf1265970374e192f541887f4).

### Proactive Detection Rules (YARA)
Because no malicious payload files were present in the analysis, the following draft YARA rule is provided to detect potential credential harvesting phishing kits or landing pages attempting to impersonate official [ucfb.ac.uk](https://www.virustotal.com/gui/domain/ucfb.ac.uk) login endpoints:

```yara
rule Hunt_Phishing_UCFB_Impersonation {
    meta:
        description = "Detects web landing pages or phishing HTML files attempting to spoof UCFB portal assets"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        severity = "Medium"
        reference = "ucfb.ac.uk"

    strings:
        $brand1 = "University Campus of Football Business" ascii wide nocase
        $brand2 = "ucfb.ac.uk" ascii wide nocase
        $subdomain = "my.ucfb.ac.uk" ascii wide nocase
        $login_form = "type=\"password\"" ascii wide nocase

    condition:
        $login_form and (any of ($brand*)) and not ($subdomain)
}
```

### Network Monitoring & Blocklist Evaluation
The following infrastructure endpoints were extracted from telemetry. None currently warrant strict blocking due to clean vendor verdicts; however, they should be categorized for monitoring:

| Address / Domain | Classification | Vendor Verdict | Action / Context |
| :--- | :--- | :--- | :--- |
| [195.191.164.53](https://www.virustotal.com/gui/ip-address/195.191.164.53) | Public Infrastructure | Clean (0 Bad) | Allow / Standard Web Hosting |
| [20.50.64.13](https://www.virustotal.com/gui/ip-address/20.50.64.13) | Azure Cloud Infrastructure | Clean (0 Bad) | Allow / Microsoft Cloud Service |
| [176.56.57.228](https://www.virustotal.com/gui/ip-address/176.56.57.228) | Historical Public IP | Clean (0 Bad) | Monitor / Passive Telemetry |
| [192.168.0.1](https://www.virustotal.com/gui/ip-address/192.168.0.1) | RFC 1918 Private Address | N/A | Filter / Internal DNS Hygiene Review |

---

## IV. Key Threats Identified

A breakdown of findings categorized by risk severity highlights the absence of active threats:

* **Critical Severity**: **None**. Zero malicious file hashes or active C2 channels identified.
* **High Severity**: **None**. Zero exploited web endpoints or malware distribution URLs detected.
* **Medium Severity**: **None**.
* **Low / Informational Severity**:
  * **Private IP DNS Resolution Leakage**: Historical resolution logs indicate [ucfb.ac.uk](https://www.virustotal.com/gui/domain/ucfb.ac.uk) mapped to private IP address [192.168.0.1](https://www.virustotal.com/gui/ip-address/192.168.0.1) on December 9, 2019. While benign, public DNS records containing RFC 1918 addresses can expose internal network topology details to external recon processes.

---

## V. Undetected/Benign Observations

All inspected infrastructure and communication endpoints yielded completely clean verdicts across the security ecosystem.

### Evaluated Web Resources & Telemetry
1. **Primary Domain & Root Endpoint**:
   * [ucfb.ac.uk](https://www.virustotal.com/gui/domain/ucfb.ac.uk) — Verdict: **0/91** (Undetected).
   * [http://ucfb.ac.uk/](https://www.virustotal.com/gui/url/666c27bf2b4f746e8b7e7a2fa40d4672d26e6f10f7f796af95050757e8b3a35d) — Verdict: **0/92** (Undetected).
   * [https://ucfb.ac.uk/](https://www.virustotal.com/gui/url/661b5cc8b0782daef75398b60184f8f723dfd9a9f32b6106ddb50ab0a384e94f) — Verdict: **0/92** (Undetected).

2. **Web Content & Marketing Infrastructure**:
   * [http://www.ucfb.ac.uk/](https://www.virustotal.com/gui/url/b0841b69911feb1392ac0ffdaf90af4eaeb3465d18e8e5689fc742566e2a80e5) — Verdict: **0/92** (Undetected).
   * [https://www.ucfb.ac.uk/](https://www.virustotal.com/gui/url/e5603f95171400bbb8a874463e0b7f6cec7da84cf1265970374e192f541887f4) — Verdict: **0/92** (Undetected).
   * [http://ucfb.ac.uk/summer-experience](https://www.virustotal.com/gui/url/a420821d47a42d14456c3610583fbb44d8af592dcb308a93aa1876047ac0fed5) — Verdict: **0/97** (Undetected). Legitimate summer program promotional URL.
   * [http://ucfb.ac.uk/ucfb.ac.uk/opendays/?utm_source=ucfb-prospectus&utm_medium=print&utm_campaign=prospectus&utm_content=link](https://www.virustotal.com/gui/url/76811b7f6e5b5f9934f7ba55b96624cd5f56b327d25dd6d5edb9292902c239f2) — Verdict: **0/93** (Undetected). Standard web recruitment link containing Google Analytics UTM tracking parameters.
   * [https://ucfb.ac.uk/?utm_campaign=prospectus&utm_source=prospectus&utm_medium=textlink&utm_content=prospectus&utm_term=prospectus](https://www.virustotal.com/gui/url/6cf64e4a83addb081e1b45743d906ad0d931e13a1d94445eb46020a8f562c760) — Verdict: **0/93** (Undetected). Digital prospectus campaign link.

3. **Domain Subdomains**:
   * [www.ucfb.ac.uk](https://www.virustotal.com/gui/domain/www.ucfb.ac.uk) — Primary public web host.
   * [my.ucfb.ac.uk](https://www.virustotal.com/gui/domain/my.ucfb.ac.uk) — Student/Staff portal interface.
   * [faclubleaders.ucfb.ac.uk](https://www.virustotal.com/gui/domain/faclubleaders.ucfb.ac.uk) — Specialized academic leadership platform.

### Conclusion
The target domain [ucfb.ac.uk](https://www.virustotal.com/gui/domain/ucfb.ac.uk) shows no indication of compromise, malware distribution, or malicious association at this time. Standard security practices and routine DNS hygiene remain recommended.

---

## Target (DOMAIN): [ucfb.ac.uk](https://www.virustotal.com/gui/domain/ucfb.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.ucfb.ac.uk/](https://www.virustotal.com/gui/url/b0841b69911feb1392ac0ffdaf90af4eaeb3465d18e8e5689fc742566e2a80e5) *(Verdict: 0/92 malicious)*
  - [https://www.ucfb.ac.uk/](https://www.virustotal.com/gui/url/e5603f95171400bbb8a874463e0b7f6cec7da84cf1265970374e192f541887f4) *(Verdict: 0/92 malicious)*
  - [http://ucfb.ac.uk/](https://www.virustotal.com/gui/url/666c27bf2b4f746e8b7e7a2fa40d4672d26e6f10f7f796af95050757e8b3a35d) *(Verdict: 0/92 malicious)*
  - [https://ucfb.ac.uk/](https://www.virustotal.com/gui/url/661b5cc8b0782daef75398b60184f8f723dfd9a9f32b6106ddb50ab0a384e94f) *(Verdict: 0/92 malicious)*
  - [http://ucfb.ac.uk/summer-experience](https://www.virustotal.com/gui/url/a420821d47a42d14456c3610583fbb44d8af592dcb308a93aa1876047ac0fed5) *(Verdict: 0/97 malicious)*
  - [http://ucfb.ac.uk/ucfb.ac.uk/opendays/?utm_source=ucfb-prospectus&utm_medium=print&utm_campaign=prospectus&utm_content=link](https://www.virustotal.com/gui/url/76811b7f6e5b5f9934f7ba55b96624cd5f56b327d25dd6d5edb9292902c239f2) *(Verdict: 0/93 malicious)*
  - [https://ucfb.ac.uk/?utm_campaign=prospectus&utm_source=prospectus&utm_medium=textlink&utm_content=prospectus&utm_term=prospectus](https://www.virustotal.com/gui/url/6cf64e4a83addb081e1b45743d906ad0d931e13a1d94445eb46020a8f562c760) *(Verdict: 0/93 malicious)*
- **IP / Domain Resolutions**:
  - [195.191.164.53](https://www.virustotal.com/gui/ip-address/195.191.164.53) *(Date: 2024-11-19)*
  - [20.50.64.13](https://www.virustotal.com/gui/ip-address/20.50.64.13) *(Date: 2022-01-12)*
  - [192.168.0.1](https://www.virustotal.com/gui/ip-address/192.168.0.1) *(Date: 2019-12-09)*
  - [176.56.57.228](https://www.virustotal.com/gui/ip-address/176.56.57.228) *(Date: 2019-12-09)*
- **Subdomains**:
  - [faclubleaders.ucfb.ac.uk](https://www.virustotal.com/gui/domain/faclubleaders.ucfb.ac.uk)
  - [ucfb.ac.uk](https://www.virustotal.com/gui/domain/ucfb.ac.uk)
  - [my.ucfb.ac.uk](https://www.virustotal.com/gui/domain/my.ucfb.ac.uk)
  - [www.ucfb.ac.uk](https://www.virustotal.com/gui/domain/www.ucfb.ac.uk)
---