# GTI Analysis Report
Generated on: 2026-07-31 12:55:14


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

**Target Domain:** [buila.ac.uk](https://www.virustotal.com/gui/domain/buila.ac.uk)  
**Assessment Date:** July 31, 2026  
**Overall Threat Level:** LOW / NONE DETECTED  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the academic domain [buila.ac.uk](https://www.virustotal.com/gui/domain/buila.ac.uk), representing the British Universities' International Liaison Association (BUILA). Global Threat Intelligence (GTI) aggregation across **91 security vendors** confirms a clean reputation with an overall verdict of **UNDETECTED** and a severity rating of **NONE**.

Key highlights of the analysis include:
1. **Infrastructure Health**: Neither the root domain [buila.ac.uk](https://www.virustotal.com/gui/domain/buila.ac.uk) nor its subdomains show signs of active malicious compromise, command-and-control (C2) activity, or phishing distribution.
2. **URL Integrity**: All associated URLs evaluated—including [http://buila.ac.uk/](https://www.virustotal.com/gui/url/849adcca5cdccd29d8ed8f1f91a8e561e975ff1f948bc71bd73b956a41d29429), [https://www.buila.ac.uk/](https://www.virustotal.com/gui/url/eee8830bab05d92b8a8b97c1bae73439bfcb0ff62d45d8abb49d16604d8cfb46), [https://buila.ac.uk/](https://www.virustotal.com/gui/url/ac91e104f7ed143c830445c1d6a7fed9ba5bed4484d7ce9c9cf26f395cd42aeb), and [http://www.buila.ac.uk/](https://www.virustotal.com/gui/url/50908a13eaac84652354c5d6a2df789f86cf52b92047afbea0efab58b06cdd37)—yielded 0 detections across all security vendors.
3. **Infrastructure Evolution**: Historical IP resolutions demonstrate standard infrastructure modernization, transitioning from legacy hosting providers (such as DigitalOcean and Host Europe) to a protected Cloudflare reverse-proxy infrastructure (`[172.67.129.236](https://www.virustotal.com/gui/ip-address/172.67.129.236)` and `[104.21.1.208](https://www.virustotal.com/gui/ip-address/104.21.1.208)`).

---

## II. Threat Actors and Campaigns

Based on current dataset telemetry, **no Threat Actors or active cyber campaigns** are directly linked to [buila.ac.uk](https://www.virustotal.com/gui/domain/buila.ac.uk) or its resolved IP infrastructure.

### Threat Landscape Context
While no threat groups (e.g., APT or cybercrime clusters) were identified in direct association with this telemetry, academic domains (`.ac.uk`) remain prime targets for:
* **Credential Harvesting / Phishing Campaigns**: Threat actors frequently target higher education associations to obtain administrative or student credentials.
* **Domain Typosquatting / Lookalike Domains**: Adversaries often register adjacent domain names (e.g., typosquatting) to spoof academic associations for spear-phishing.

At present, telemetry indicates [buila.ac.uk](https://www.virustotal.com/gui/domain/buila.ac.uk) is functioning strictly as legitimate organizational infrastructure without actor-driven abuse or contamination.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Infrastructure Governance**: Ensure Cloudflare security features (WAF, Rate Limiting, DDoS Mitigation) remain active for [172.67.129.236](https://www.virustotal.com/gui/ip-address/172.67.129.236) and [104.21.1.208](https://www.virustotal.com/gui/ip-address/104.21.1.208) to maintain resilience against volumetric attacks.
2. **Domain Protection Policies**: Implement and enforce strict SPF, DKIM, and DMARC (`p=reject`) policies for [buila.ac.uk](https://www.virustotal.com/gui/domain/buila.ac.uk) to prevent email spoofing campaigns.
3. **Legacy IP Cleanup**: Audit historical DNS records to ensure no residual routing or subdomains point to decommissioned servers such as [134.209.28.229](https://www.virustotal.com/gui/ip-address/134.209.28.229) or [5.153.251.24](https://www.virustotal.com/gui/ip-address/5.153.251.24).

### Detection Rules (YARA)
Because no malicious payloads were identified in this telemetry dataset, the following YARA rule is established as a proactive hunting rule to detect potential unauthorized phishing templates or unauthorized impersonation attempts involving the domain string:

```yara
rule Hunt_Academic_Domain_Impersonation {
    meta:
        description = "Proactive detection for HTML/Phishing templates referencing target domain buila.ac.uk"
        author = "Senior Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "INFORMATIONAL"
    strings:
        $domain = "buila.ac.uk" ascii wide nocase
        $p1 = "type=\"password\"" ascii wide nocase
        $p2 = "login" ascii wide nocase
        $p3 = "auth" ascii wide nocase
    condition:
        $domain and 2 of ($p*)
}
```

### Network Blocklist Candidates
* **Malicious Infrastructure Blocklist**: **None** (No malicious IPs or domains identified in the dataset).
* **Monitored / Allowlist Assets**:
  * Root Domain: [buila.ac.uk](https://www.virustotal.com/gui/domain/buila.ac.uk)
  * Subdomain: [www.buila.ac.uk](https://www.virustotal.com/gui/domain/www.buila.ac.uk)
  * Active Edge IPs (Cloudflare): [172.67.129.236](https://www.virustotal.com/gui/ip-address/172.67.129.236), [104.21.1.208](https://www.virustotal.com/gui/ip-address/104.21.1.208)
  * Historical IPs: [134.209.28.229](https://www.virustotal.com/gui/ip-address/134.209.28.229), [5.153.251.24](https://www.virustotal.com/gui/ip-address/5.153.251.24), [83.170.125.23](https://www.virustotal.com/gui/ip-address/83.170.125.23)

---

## IV. Key Threats Identified

A comprehensive evaluation of all file hashes and communication telemetry associated with [buila.ac.uk](https://www.virustotal.com/gui/domain/buila.ac.uk) revealed **no malicious files**.

### Threat Severity Breakdown
* **CRITICAL Severity**: None
* **HIGH Severity**: None
* **MEDIUM Severity**: None
* **LOW Severity**: None

The data confirms an absence of malicious binaries, web shells, drop files, or compromised scripts originating from or communicating with the analyzed assets.

---

## V. Undetected/Benign Observations

All observed infrastructure endpoints associated with [buila.ac.uk](https://www.virustotal.com/gui/domain/buila.ac.uk) demonstrate strictly benign behavior. 

### 1. Web Endpoints & URLs
* [http://buila.ac.uk/](https://www.virustotal.com/gui/url/849adcca5cdccd29d8ed8f1f91a8e561e975ff1f948bc71bd73b956a41d29429) (Detection Ratio: `0/93`)
* [https://www.buila.ac.uk/](https://www.virustotal.com/gui/url/eee8830bab05d92b8a8b97c1bae73439bfcb0ff62d45d8abb49d16604d8cfb46) (Detection Ratio: `0/92`)
* [https://buila.ac.uk/](https://www.virustotal.com/gui/url/ac91e104f7ed143c830445c1d6a7fed9ba5bed4484d7ce9c9cf26f395cd42aeb) (Detection Ratio: `0/93`)
* [http://www.buila.ac.uk/](https://www.virustotal.com/gui/url/50908a13eaac84652354c5d6a2df789f86cf52b92047afbea0efab58b06cdd37) (Detection Ratio: `0/98`)

All endpoints serve standard web content over HTTP/HTTPS, with subdomains [buila.ac.uk](https://www.virustotal.com/gui/domain/buila.ac.uk) and [www.buila.ac.uk](https://www.virustotal.com/gui/domain/www.buila.ac.uk) maintaining clean vendor reputations.

### 2. Historical IP Resolution Timeline
Analyzing DNS resolution history provides visibility into normal organizational hosting migrations:
* **2015-06-11**: Resolved to [83.170.125.23](https://www.virustotal.com/gui/ip-address/83.170.125.23) (Legacy web host).
* **2019-03-30**: Resolved to [5.153.251.24](https://www.virustotal.com/gui/ip-address/5.153.251.24) (Host Europe / GoDaddy group).
* **2019-12-03**: Resolved to [134.209.28.229](https://www.virustotal.com/gui/ip-address/134.209.28.229) (DigitalOcean cloud VPS infrastructure).
* **2022-06-27 to Present**: Transitioned to Cloudflare Anycast CDN nodes [172.67.129.236](https://www.virustotal.com/gui/ip-address/172.67.129.236) and [104.21.1.208](https://www.virustotal.com/gui/ip-address/104.21.1.208).

**Conclusion**: The domain [buila.ac.uk](https://www.virustotal.com/gui/domain/buila.ac.uk) presents no immediate cyber risk or security compromise. Routine monitoring and continuous DNS posture maintenance are recommended.

---

## Target (DOMAIN): [buila.ac.uk](https://www.virustotal.com/gui/domain/buila.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://buila.ac.uk/](https://www.virustotal.com/gui/url/849adcca5cdccd29d8ed8f1f91a8e561e975ff1f948bc71bd73b956a41d29429) *(Verdict: 0/93 malicious)*
  - [https://www.buila.ac.uk/](https://www.virustotal.com/gui/url/eee8830bab05d92b8a8b97c1bae73439bfcb0ff62d45d8abb49d16604d8cfb46) *(Verdict: 0/92 malicious)*
  - [https://buila.ac.uk/](https://www.virustotal.com/gui/url/ac91e104f7ed143c830445c1d6a7fed9ba5bed4484d7ce9c9cf26f395cd42aeb) *(Verdict: 0/93 malicious)*
  - [http://www.buila.ac.uk/](https://www.virustotal.com/gui/url/50908a13eaac84652354c5d6a2df789f86cf52b92047afbea0efab58b06cdd37) *(Verdict: 0/98 malicious)*
- **IP / Domain Resolutions**:
  - [172.67.129.236](https://www.virustotal.com/gui/ip-address/172.67.129.236) *(Date: 2022-06-27)*
  - [104.21.1.208](https://www.virustotal.com/gui/ip-address/104.21.1.208) *(Date: 2022-06-27)*
  - [134.209.28.229](https://www.virustotal.com/gui/ip-address/134.209.28.229) *(Date: 2019-12-03)*
  - [5.153.251.24](https://www.virustotal.com/gui/ip-address/5.153.251.24) *(Date: 2019-03-30)*
  - [83.170.125.23](https://www.virustotal.com/gui/ip-address/83.170.125.23) *(Date: 2015-06-11)*
- **Subdomains**:
  - [buila.ac.uk](https://www.virustotal.com/gui/domain/buila.ac.uk)
  - [www.buila.ac.uk](https://www.virustotal.com/gui/domain/www.buila.ac.uk)
---