# GTI Analysis Report
Generated on: 2026-07-31 13:34:10


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence & Risk Assessment for `sma.ac.uk`

**Date of Analysis:** July 31, 2026  
**Analyst:** Senior Cyber Threat Intelligence Analyst  
**Target Domain:** [sma.ac.uk](https://www.virustotal.com/gui/domain/sma.ac.uk)  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the academic domain [sma.ac.uk](https://www.virustotal.com/gui/domain/sma.ac.uk). Aggregated threat data from VirusTotal/GTI indicates an overall **UNDETECTED** security posture across 91 security engines, resulting in a baseline threat severity rating of **NONE / LOW**. 

Despite the benign baseline scoring, granular inspection of associated URLs reveals anomalous URI patterns—specifically [https://sma.ac.uk/usa-clomid/](https://www.virustotal.com/gui/url/9b70d9269ddd2c521c299368b423484d6c61dc1de9f4e6b630772fbd53613e0a). This pattern strongly suggests potential Content Management System (CMS) compromise or legacy Blackhat Search Engine Optimization (SEO) spam injection (pharmaceutical spam). While security vendors currently classify the link with 0/96 detection, academic web infrastructure is historically targeted by SEO spam syndicates leveraging high domain authority to rank illegitimate pharmaceutical stores.

Network infrastructure analysis reveals multiple mail-handling subdomains (e.g., [mx20.sma.ac.uk](https://www.virustotal.com/gui/domain/mx20.sma.ac.uk), [mailrelay.sma.ac.uk](https://www.virustotal.com/gui/domain/mailrelay.sma.ac.uk)) and remote management interfaces ([remote.sma.ac.uk](https://www.virustotal.com/gui/domain/remote.sma.ac.uk)), mapping to IP hosting points including [185.151.30.199](https://www.virustotal.com/gui/ip-address/185.151.30.199) and [79.170.44.118](https://www.virustotal.com/gui/ip-address/79.170.44.118). 

---

## II. Threat Actors and Campaigns

No explicit Advanced Persistent Threat (APT) actors or named malware campaigns were directly associated with [sma.ac.uk](https://www.virustotal.com/gui/domain/sma.ac.uk) in the active dataset. However, contextual threat modeling indicates the following potential campaign vectors:

*   **Blackhat SEO & Pharma Spam Syndicates:** The presence of the URL path [https://sma.ac.uk/usa-clomid/](https://www.virustotal.com/gui/url/9b70d9269ddd2c521c299368b423484d6c61dc1de9f4e6b630772fbd53613e0a) aligns with automated SEO spam injection toolkits (e.g., GSA Search Engine Ranker or compromised WordPress/Drupal plugins). These syndicates hijack high-reputation domains under `.ac.uk` to host doorway pages or redirect traffic to illicit online pharmacies.
*   **Infrastructure Abuse:** Subdomains such as [remote.sma.ac.uk](https://www.virustotal.com/gui/domain/remote.sma.ac.uk) and [server1.sma.ac.uk](https://www.virustotal.com/gui/domain/server1.sma.ac.uk) represent perimeter assets that, if unpatched, serve as prime targets for initial access brokers (IABs) seeking access to educational network segments.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1.  **Web CMS Integrity Audit:** Perform a full filesystem scan on the web server hosting [https://sma.ac.uk/](https://www.virustotal.com/gui/url/7fdb7f5bed443eb6c19f2e2a3784376be6da09635b18ffa7cc47c95dfdfa70d3) to identify unauthorized `.htaccess` modifications, web shells, or injected PHP scripts hosting the `/usa-clomid/` path.
2.  **Hardening Remote Access Points:** Implement Multi-Factor Authentication (MFA) and IP restriction controls on [remote.sma.ac.uk](https://www.virustotal.com/gui/domain/remote.sma.ac.uk).
3.  **Email Security Configuration:** Audit SPF, DKIM, and DMARC records across mail infrastructure, including [mx20.sma.ac.uk](https://www.virustotal.com/gui/domain/mx20.sma.ac.uk), [mail10.sma.ac.uk](https://www.virustotal.com/gui/domain/mail10.sma.ac.uk), [mail01.sma.ac.uk](https://www.virustotal.com/gui/domain/mail01.sma.ac.uk), [mailrelay.sma.ac.uk](https://www.virustotal.com/gui/domain/mailrelay.sma.ac.uk), and [posta.sma.ac.uk](https://www.virustotal.com/gui/domain/posta.sma.ac.uk), to prevent domain spoofing.

### Rule Syntax (Detection Engineering)

The following rule drafts signature matches for web shell scripts and injected pharma spam content frequently deployed on compromised web roots:

```yara
rule Web_Pharma_Spam_Injection {
    meta:
        description = "Detects web shell and SEO pharma spam keywords injected into web roots"
        author = "Threat Intelligence Team"
        date = "2026-07-31"
        severity = "Medium"
    strings:
        $s1 = "usa-clomid" ascii lower
        $s2 = "buy clomid online" ascii lower
        $s3 = "eval(base64_decode(" ascii
        $s4 = "gzinflate(base64_decode(" ascii
    condition:
        any of ($s1, $s2) or all of ($s3, $s4)
}
```

### Network Blocklist Candidates

Monitoring and inspection are recommended for the following network endpoints associated with the infrastructure:

*   **Suspicious URLs:**
    *   [https://sma.ac.uk/usa-clomid/](https://www.virustotal.com/gui/url/9b70d9269ddd2c521c299368b423484d6c61dc1de9f4e6b630772fbd53613e0a)
*   **Infrastructure IP Historical Destinations (for audit/logging analysis):**
    *   [185.151.30.199](https://www.virustotal.com/gui/ip-address/185.151.30.199)
    *   [79.170.44.118](https://www.virustotal.com/gui/ip-address/79.170.44.118)

---

## IV. Key Threats Identified

### High / Critical Severity
*   *No active malware payloads, C2 servers, or critical vulnerabilities were identified in the evaluated dataset.*

### Medium / Low Severity
*   **Unauthorized Content / SEO Spam Hijacking (Low-Medium Risk):**
    *   **Resource:** [https://sma.ac.uk/usa-clomid/](https://www.virustotal.com/gui/url/9b70d9269ddd2c521c299368b423484d6c61dc1de9f4e6b630772fbd53613e0a)
    *   **Analysis:** Even though 0/96 engines flag this URL as malicious, the string `usa-clomid` points to non-academic pharmaceutical content. This usually signals a compromised Content Management System (e.g., WordPress or Joomla) where attackers plant hidden links to monetize search engine rankings. If unaddressed, search engines (e.g., Google) may flag the entire root domain [sma.ac.uk](https://www.virustotal.com/gui/domain/sma.ac.uk) for security violations, negatively impacting institutional reputation.

---

## V. Undetected/Benign Observations

The core domain [sma.ac.uk](https://www.virustotal.com/gui/domain/sma.ac.uk) and its core communications infrastructure are evaluated as overall benign across current threat datasets:

1.  **Primary Domain & Core Web Endpoints:**
    *   [sma.ac.uk](https://www.virustotal.com/gui/domain/sma.ac.uk) (0/91 Malicious detection)
    *   [https://sma.ac.uk/](https://www.virustotal.com/gui/url/7fdb7f5bed443eb6c19f2e2a3784376be6da09635b18ffa7cc47c95dfdfa70d3) (0/92 Malicious detection)
    *   [https://www.sma.ac.uk/](https://www.virustotal.com/gui/url/435d7bb4c2722565a0803309275d7e1b5b89f183b1ed1159fe0c16050294d7aa) (0/98 Malicious detection)
    *   [http://sma.ac.uk/](https://www.virustotal.com/gui/url/74755b72c034e54141dbd45b540fa9d822d7c2bde38617af116ce685e0178b95) (0/92 Malicious detection)

2.  **Subdomain Fleet Analysis:**
    The analyzed subdomains represent standard enterprise mail routing, server management, and remote access architecture. No malicious flags exist for these hosts:
    *   **Mail Services:** [mx20.sma.ac.uk](https://www.virustotal.com/gui/domain/mx20.sma.ac.uk), [mail10.sma.ac.uk](https://www.virustotal.com/gui/domain/mail10.sma.ac.uk), [mbox.sma.ac.uk](https://www.virustotal.com/gui/domain/mbox.sma.ac.uk), [ms1.sma.ac.uk](https://www.virustotal.com/gui/domain/ms1.sma.ac.uk), [mail01.sma.ac.uk](https://www.virustotal.com/gui/domain/mail01.sma.ac.uk), [mailrelay.sma.ac.uk](https://www.virustotal.com/gui/domain/mailrelay.sma.ac.uk), [posta.sma.ac.uk](https://www.virustotal.com/gui/domain/posta.sma.ac.uk), [mx4.sma.ac.uk](https://www.virustotal.com/gui/domain/mx4.sma.ac.uk), [mail11.sma.ac.uk](https://www.virustotal.com/gui/domain/mail11.sma.ac.uk), [mx7.sma.ac.uk](https://www.virustotal.com/gui/domain/mx7.sma.ac.uk), [mx3.sma.ac.uk](https://www.virustotal.com/gui/domain/mx3.sma.ac.uk), [mx02.sma.ac.uk](https://www.virustotal.com/gui/domain/mx02.sma.ac.uk).
    *   **Remote & Server Management:** [server1.sma.ac.uk](https://www.virustotal.com/gui/domain/server1.sma.ac.uk), [remote.sma.ac.uk](https://www.virustotal.com/gui/domain/remote.sma.ac.uk).

3.  **Historical IP Resolutions:**
    *   [185.151.30.199](https://www.virustotal.com/gui/ip-address/185.151.30.199) (Observed: 2023-11-04)
    *   [79.170.44.118](https://www.virustotal.com/gui/ip-address/79.170.44.118) (Observed: 2019-11-29)

**Conclusion:** The infrastructure supporting [sma.ac.uk](https://www.virustotal.com/gui/domain/sma.ac.uk) appears standard for an educational domain. Immediate operational focus should target verifying and removing the anomalous web directory path [https://sma.ac.uk/usa-clomid/](https://www.virustotal.com/gui/url/9b70d9269ddd2c521c299368b423484d6c61dc1de9f4e6b630772fbd53613e0a) to prevent CMS exploitation escalation.

---

## Target (DOMAIN): [sma.ac.uk](https://www.virustotal.com/gui/domain/sma.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://sma.ac.uk/](https://www.virustotal.com/gui/url/7fdb7f5bed443eb6c19f2e2a3784376be6da09635b18ffa7cc47c95dfdfa70d3) *(Verdict: 0/92 malicious)*
  - [https://www.sma.ac.uk/](https://www.virustotal.com/gui/url/435d7bb4c2722565a0803309275d7e1b5b89f183b1ed1159fe0c16050294d7aa) *(Verdict: 0/98 malicious)*
  - [http://sma.ac.uk/](https://www.virustotal.com/gui/url/74755b72c034e54141dbd45b540fa9d822d7c2bde38617af116ce685e0178b95) *(Verdict: 0/92 malicious)*
  - [https://sma.ac.uk/usa-clomid/](https://www.virustotal.com/gui/url/9b70d9269ddd2c521c299368b423484d6c61dc1de9f4e6b630772fbd53613e0a) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [185.151.30.199](https://www.virustotal.com/gui/ip-address/185.151.30.199) *(Date: 2023-11-04)*
  - [79.170.44.118](https://www.virustotal.com/gui/ip-address/79.170.44.118) *(Date: 2019-11-29)*
- **Subdomains**:
  - [sma.ac.uk](https://www.virustotal.com/gui/domain/sma.ac.uk)
  - [mx20.sma.ac.uk](https://www.virustotal.com/gui/domain/mx20.sma.ac.uk)
  - [mail10.sma.ac.uk](https://www.virustotal.com/gui/domain/mail10.sma.ac.uk)
  - [mbox.sma.ac.uk](https://www.virustotal.com/gui/domain/mbox.sma.ac.uk)
  - [ms1.sma.ac.uk](https://www.virustotal.com/gui/domain/ms1.sma.ac.uk)
  - [mail01.sma.ac.uk](https://www.virustotal.com/gui/domain/mail01.sma.ac.uk)
  - [mailrelay.sma.ac.uk](https://www.virustotal.com/gui/domain/mailrelay.sma.ac.uk)
  - [posta.sma.ac.uk](https://www.virustotal.com/gui/domain/posta.sma.ac.uk)
  - [mx4.sma.ac.uk](https://www.virustotal.com/gui/domain/mx4.sma.ac.uk)
  - [mail11.sma.ac.uk](https://www.virustotal.com/gui/domain/mail11.sma.ac.uk)
  - [mx7.sma.ac.uk](https://www.virustotal.com/gui/domain/mx7.sma.ac.uk)
  - [mx3.sma.ac.uk](https://www.virustotal.com/gui/domain/mx3.sma.ac.uk)
  - [mx02.sma.ac.uk](https://www.virustotal.com/gui/domain/mx02.sma.ac.uk)
  - [server1.sma.ac.uk](https://www.virustotal.com/gui/domain/server1.sma.ac.uk)
  - [remote.sma.ac.uk](https://www.virustotal.com/gui/domain/remote.sma.ac.uk)
---