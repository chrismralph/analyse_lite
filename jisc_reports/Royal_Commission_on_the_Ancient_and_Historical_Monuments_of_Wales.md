# GTI Analysis Report
Generated on: 2026-07-31 13:30:54


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the domain [rcahmw.ac.uk](https://www.virustotal.com/gui/domain/rcahmw.ac.uk) (Royal Commission on the Ancient and Historical Monuments of Wales). Telemetry gathered from VirusTotal and Google Threat Intelligence (GTI) indicates an overall assessment verdict of **UNDETECTED** with a **NONE** threat severity level. 

Out of **91 security vendors**, 0 flagged [rcahmw.ac.uk](https://www.virustotal.com/gui/domain/rcahmw.ac.uk) as malicious or suspicious. Network infrastructure analysis shows recent historical and active IP resolutions transitioning from traditional UK academic hosting infrastructure—[193.63.89.10](https://www.virustotal.com/gui/ip-address/193.63.89.10) (JANET network)—to modern Content Delivery Network (CDN) services hosted via Cloudflare, represented by [172.67.154.114](https://www.virustotal.com/gui/ip-address/172.67.154.114) and [104.21.32.197](https://www.virustotal.com/gui/ip-address/104.21.32.197). At present, there is no evidence of active malicious compromise, malicious file hosting, or command-and-control (C2) activity associated with this domain.

---

## II. Threat Actors and Campaigns

Based on current threat intelligence telemetry, **no specific Threat Actors or active cyber espionage/crime Campaigns** are directly linked to [rcahmw.ac.uk](https://www.virustotal.com/gui/domain/rcahmw.ac.uk). 

* **Contextual Threat Landscape**: While public sector and academic educational domains (`.ac.uk`) are frequently targeted by opportunistic threat actors for domain spoofing, credential harvesting, or spear-phishing campaigns, no active indicators of compromise (IOCs) or attributed advanced persistent threat (APT) activity have been identified in relation to [rcahmw.ac.uk](https://www.virustotal.com/gui/domain/rcahmw.ac.uk). Continued passive monitoring is recommended to ensure early detection should spoofed variants of this domain be generated in typosquatting campaigns.

---

## III. Actionable Summary

### Remediation & Mitigation Recommendations
1. **Domain & Brand Protection**: Establish continuous monitoring for new domain registrations that mimic [rcahmw.ac.uk](https://www.virustotal.com/gui/domain/rcahmw.ac.uk) (e.g., typosquatting or lookalike domains used in credential phishing).
2. **Email Security Enforcement**: Verify strict DMARC (`p=reject` or `p=quarantine`), SPF, and DKIM policies for [rcahmw.ac.uk](https://www.virustotal.com/gui/domain/rcahmw.ac.uk) to prevent email spoofing abuse.
3. **WAF & CDN Configuration**: Ensure that origin servers behind Cloudflare proxies [172.67.154.114](https://www.virustotal.com/gui/ip-address/172.67.154.114) and [104.21.32.197](https://www.virustotal.com/gui/ip-address/104.21.32.197) strictly restrict direct access to prevent origin IP exposure.

### YARA Rule (Monitoring & Phishing Detection)
Because no malicious files were associated with the target domain in the telemetry, the following detection rule is provided as a proactive measure to detect external web pages or artifacts attempting to harvest credentials or spoof [rcahmw.ac.uk](https://www.virustotal.com/gui/domain/rcahmw.ac.uk):

```yara
rule Web_Impersonation_RCAHMW {
    meta:
        description = "Detects potential credential phishing pages or unauthorized web artifacts referencing rcahmw.ac.uk"
        author = "Senior Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Low"
    strings:
        $domain = "rcahmw.ac.uk" ascii wide nocase
        $phish_term1 = "login" ascii wide nocase
        $phish_term2 = "password" ascii wide nocase
        $phish_term3 = "account" ascii wide nocase
    condition:
        $domain and 2 of ($phish_term*)
}
```

### Network Infrastructure & Blocklist Review

| Indicator | Type | Status | Action / Recommendation |
| :--- | :--- | :--- | :--- |
| [rcahmw.ac.uk](https://www.virustotal.com/gui/domain/rcahmw.ac.uk) | Domain | Clean (0/91) | **Do Not Block**. Allow legitimate academic traffic. |
| [172.67.154.114](https://www.virustotal.com/gui/ip-address/172.67.154.114) | IP Address | Active (Cloudflare) | **Do Not Block**. Shared CDN infrastructure; blocking will cause widespread false positives. |
| [104.21.32.197](https://www.virustotal.com/gui/ip-address/104.21.32.197) | IP Address | Active (Cloudflare) | **Do Not Block**. Shared CDN infrastructure. |
| [193.63.89.10](https://www.virustotal.com/gui/ip-address/193.63.89.10) | IP Address | Historical (JANET) | **Informational**. Legacy UK academic hosting address (2019). |

---

## IV. Key Threats Identified

A rigorous search of the available threat intelligence payload database yielded **zero malicious file samples** associated with this domain.

* **Critical Severity Threats**: None identified.
* **High Severity Threats**: None identified.
* **Medium / Low Severity Threats**: None identified.

---

## V. Undetected / Benign Observations

All observed technical indicators related to [rcahmw.ac.uk](https://www.virustotal.com/gui/domain/rcahmw.ac.uk) reflect standard benign internet infrastructure:

1. **Domain Infrastructure**: [rcahmw.ac.uk](https://www.virustotal.com/gui/domain/rcahmw.ac.uk) is the primary root domain associated with the Royal Commission on the Ancient and Historical Monuments of Wales. Security vendor evaluations reflect a completely benign reputation (0/91 detections).
2. **CDN Proxy Resolutions**: 
   * As of May 22, 2026, the domain resolves to Cloudflare Anycast IPs [172.67.154.114](https://www.virustotal.com/gui/ip-address/172.67.154.114) and [104.21.32.197](https://www.virustotal.com/gui/ip-address/104.21.32.197). Cloudflare provides web application firewall (WAF), SSL/TLS termination, and DDoS mitigation services.
3. **Legacy Resolutions**: 
   * Resolution telemetry from November 30, 2019, shows historical routing to [193.63.89.10](https://www.virustotal.com/gui/ip-address/193.63.89.10), an IP address belonging to the Joint Academic Network (JANET) in the United Kingdom. This transition reflects standard modern website migration to cloud-managed edge services.

---

## Target (DOMAIN): [rcahmw.ac.uk](https://www.virustotal.com/gui/domain/rcahmw.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [172.67.154.114](https://www.virustotal.com/gui/ip-address/172.67.154.114) *(Date: 2026-05-22)*
  - [104.21.32.197](https://www.virustotal.com/gui/ip-address/104.21.32.197) *(Date: 2026-05-22)*
  - [193.63.89.10](https://www.virustotal.com/gui/ip-address/193.63.89.10) *(Date: 2019-11-30)*
- **Subdomains**:
  - [rcahmw.ac.uk](https://www.virustotal.com/gui/domain/rcahmw.ac.uk)
---