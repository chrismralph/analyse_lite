# GTI Analysis Report
Generated on: 2026-07-31 12:50:13


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation of target domain `lecb.ac.uk`

**Report Date:** July 31, 2026  
**Prepared by:** Senior Cyber Threat Intelligence Analyst  
**Target:** [lecb.ac.uk](https://www.virustotal.com/gui/domain/lecb.ac.uk)  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the domain [lecb.ac.uk](https://www.virustotal.com/gui/domain/lecb.ac.uk), associated with an academic institution operating under the UK higher education `.ac.uk` top-level domain. Based on aggregated telemetry from VirusTotal and Global Threat Intelligence (GTI), the target domain exhibits a **NONE** severity rating with an overall verdict of **UNDETECTED** (0/91 security vendors flagging the domain as malicious). 

All analyzed infrastructure components—including subdomains, historical IP resolutions, and communicating URLs—currently show clean operational scores. While no active malicious campaigns or payloads were directly identified in the current telemetry window, the domain maintains an extended external attack surface comprising eleven subdomains, including sensitive administrative portals such as student enrolments ([enrol.lecb.ac.uk](https://www.virustotal.com/gui/domain/enrol.lecb.ac.uk)), virtual learning environments ([vle.lecb.ac.uk](https://www.virustotal.com/gui/domain/vle.lecb.ac.uk)), Management Information Systems ([mis.lecb.ac.uk](https://www.virustotal.com/gui/domain/mis.lecb.ac.uk)), and mail services ([mail.lecb.ac.uk](https://www.virustotal.com/gui/domain/mail.lecb.ac.uk)).

Security teams must maintain continuous monitoring over these critical entry points to prevent potential credential harvesting, domain spoofing, and unauthorized access.

---

## II. Threat Actors and Campaigns

Based on the provided telemetry, **no specific Threat Actors or active Cyber Crime Campaigns** have been associated with [lecb.ac.uk](https://www.virustotal.com/gui/domain/lecb.ac.uk) or its sub-domains. 

### Contextual Threat Modeling & Threat Vectors
Although no active malicious actor footprints were explicitly identified in this dataset, academic domains (.ac.uk) are prime targets for specific threat actor groups (e.g., initial access brokers, phishing actors, and ransomware affiliates). Likely vectors to monitor include:

*   **Credential Harvesting Campaigns:** Adversaries frequently construct phishing templates spoofing portals like [enrol.lecb.ac.uk](https://www.virustotal.com/gui/domain/enrol.lecb.ac.uk) or [vle.lecb.ac.uk](https://www.virustotal.com/gui/domain/vle.lecb.ac.uk) to capture student and staff Single Sign-On (SSO) credentials.
*   **Mail Infrastructure Abuse:** Subdomains such as [autodiscover.lecb.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.lecb.ac.uk), [mail.lecb.ac.uk](https://www.virustotal.com/gui/domain/mail.lecb.ac.uk), and [email.lecb.ac.uk](https://www.virustotal.com/gui/domain/email.lecb.ac.uk) present potential targets for Business Email Compromise (BEC) or email relay exploitation if SPF/DKIM/DMARC protocols are insufficiently enforced.

---

## III. Actionable Summary

### Prioritized Remediation & Hardening Steps
1. **Enforce HTTPS-Only Policies:** Ensure HTTP endpoints such as [http://lecb.ac.uk/](https://www.virustotal.com/gui/url/3bf9143a38e68aa14b0f85378920f65e50f5d7113c109274c767ff0a32061df9) and [http://enrol.lecb.ac.uk/](https://www.virustotal.com/gui/url/6102e7c466ea760a4829d31536c2875dc9e641660faad1de02141199afbe0d14) automatically issue HTTP 301 redirects to their secure encrypted HTTPS counterparts ([https://www.lecb.ac.uk/](https://www.virustotal.com/gui/url/d2de055febb235ed3144ab79913c9fd7c00c59e72ed540ae2fe6a864a3e13c78) and [https://enrol.lecb.ac.uk/](https://www.virustotal.com/gui/url/d3622f8af8887ac5c74dc344b75966dcaf53ac9ffce7082dd5d90c6972959736)) with HTTP Strict Transport Security (HSTS) headers enabled.
2. **Subdomain Attack Surface Management:** Decommission or secure staging/testing subdomains such as [test.lecb.ac.uk](https://www.virustotal.com/gui/domain/test.lecb.ac.uk) and [app.lecb.ac.uk](https://www.virustotal.com/gui/domain/app.lecb.ac.uk) to avoid vulnerability exposure or dangling CNAME record exploitation (subdomain takeover).
3. **Multi-Factor Authentication (MFA):** Ensure mandatory MFA enforcement across [vle.lecb.ac.uk](https://www.virustotal.com/gui/domain/vle.lecb.ac.uk), [mis.lecb.ac.uk](https://www.virustotal.com/gui/domain/mis.lecb.ac.uk), and internal management portals accessible via [secure.lecb.ac.uk](https://www.virustotal.com/gui/domain/secure.lecb.ac.uk).

### Proactive YARA Detection Rule
The following YARA rule is designed to detect localized credential-harvesting kits or malicious landing pages attempting to mimic the target institution's login portals.

```yara
rule Hunt_LECB_Academic_Phishing_Kit {
    meta:
        description = "Detects phishing templates and suspicious web forms targeting LECB academic infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
    strings:
        $domain = "lecb.ac.uk" ascii wide nocase
        $sub_vle = "vle.lecb.ac.uk" ascii wide nocase
        $sub_enrol = "enrol.lecb.ac.uk" ascii wide nocase
        $sub_mis = "mis.lecb.ac.uk" ascii wide nocase

        $form_tag = "<form" ascii wide nocase
        $pass_field = "type=\"password\"" ascii wide nocase
        $phish_pattern = "action=\"http" ascii wide nocase
    condition:
        ($domain or any of ($sub_*)) and $form_tag and $pass_field and $phish_pattern
}
```

### Network Blocklist & Infrastructure Monitoring Candidates
Currently, **no network blocklist candidates (malicious IPs/Domains)** were identified as compromised in this specific telemetry dataset. However, security operations centers (SOC) should add the institution's primary external IP resolutions to an infrastructure monitoring watchlist to flag unauthorized routing changes:

*   [199.34.228.77](https://www.virustotal.com/gui/ip-address/199.34.228.77) *(Historical Resolution - Weebly Hosting)*
*   [5.150.66.179](https://www.virustotal.com/gui/ip-address/5.150.66.179) *(Historical Resolution)*
*   [5.150.105.16](https://www.virustotal.com/gui/ip-address/5.150.105.16) *(Historical Resolution)*

---

## IV. Key Threats Identified

### Malicious Files Analysis
* **Critical Severity:** None identified.
* **High Severity:** None identified.
* **Medium Severity:** None identified.
* **Low Severity:** None identified.

### Structural Vulnerability Analysis
While zero malicious files were detected across security vendor engines, architectural analysis reveals minor exposures:
* **Insecure HTTP Endpoints:** [http://lecb.ac.uk/](https://www.virustotal.com/gui/url/3bf9143a38e68aa14b0f85378920f65e50f5d7113c109274c767ff0a32061df9) and [http://enrol.lecb.ac.uk/](https://www.virustotal.com/gui/url/6102e7c466ea760a4829d31536c2875dc9e641660faad1de02141199afbe0d14) represent unencrypted communication channels. If users access these directly without automatic upgrade to HTTPS, credentials and session tokens could theoretically be intercepted via Man-in-the-Middle (MitM) attacks on public networks.

---

## V. Undetected/Benign Observations

All assets identified within the GTI report demonstrate clean security vendor evaluations (0 detection scores). A granular review confirms their operational context:

### Target Domain & Benign Communicating URLs
*   [lecb.ac.uk](https://www.virustotal.com/gui/domain/lecb.ac.uk) (0/91 Malicious Vendors): Primary institutional domain. Completely undetected and safe.
*   [https://www.lecb.ac.uk/](https://www.virustotal.com/gui/url/d2de055febb235ed3144ab79913c9fd7c00c59e72ed540ae2fe6a864a3e13c78) (0/97 Malicious Vendors): Main web portal operating over secure TLS.
*   [https://enrol.lecb.ac.uk/](https://www.virustotal.com/gui/url/d3622f8af8887ac5c74dc344b75966dcaf53ac9ffce7082dd5d90c6972959736) (0/98 Malicious Vendors): Student enrolment login portal operating securely over TLS.
*   [http://lecb.ac.uk/](https://www.virustotal.com/gui/url/3bf9143a38e68aa14b0f85378920f65e50f5d7113c109274c767ff0a32061df9) (0/97 Malicious Vendors): Legacy HTTP link to primary domain.
*   [http://enrol.lecb.ac.uk/](https://www.virustotal.com/gui/url/6102e7c466ea760a4829d31536c2875dc9e641660faad1de02141199afbe0d14) (0/97 Malicious Vendors): Legacy HTTP link to enrolment portal.

### Infrastructure & Subdomain Footprint
The mapped subdomains represent typical administrative and academic infrastructure:
*   **Web & User Portals:** [www.lecb.ac.uk](https://www.virustotal.com/gui/domain/www.lecb.ac.uk), [enrol.lecb.ac.uk](https://www.virustotal.com/gui/domain/enrol.lecb.ac.uk), [vle.lecb.ac.uk](https://www.virustotal.com/gui/domain/vle.lecb.ac.uk) (Virtual Learning Environment), [support.lecb.ac.uk](https://www.virustotal.com/gui/domain/support.lecb.ac.uk).
*   **Administrative & Backend Services:** [mis.lecb.ac.uk](https://www.virustotal.com/gui/domain/mis.lecb.ac.uk) (Management Information System), [app.lecb.ac.uk](https://www.virustotal.com/gui/domain/app.lecb.ac.uk), [test.lecb.ac.uk](https://www.virustotal.com/gui/domain/test.lecb.ac.uk), [secure.lecb.ac.uk](https://www.virustotal.com/gui/domain/secure.lecb.ac.uk).
*   **Mail Infrastructure:** [mail.lecb.ac.uk](https://www.virustotal.com/gui/domain/mail.lecb.ac.uk), [email.lecb.ac.uk](https://www.virustotal.com/gui/domain/email.lecb.ac.uk), [autodiscover.lecb.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.lecb.ac.uk).

### Historical IP Resolutions
*   [199.34.228.77](https://www.virustotal.com/gui/ip-address/199.34.228.77) (Resolved on 2020-08-01): Associated with web building/hosting services (Weebly).
*   [5.150.66.179](https://www.virustotal.com/gui/ip-address/5.150.66.179) (Resolved on 2019-09-21) & [5.150.105.16](https://www.virustotal.com/gui/ip-address/5.150.105.16) (Resolved on 2019-08-10): Legacy web hosting IP assignments. None of these legacy addresses currently show malicious activity or associated blocklisting.

---

## Target (DOMAIN): [lecb.ac.uk](https://www.virustotal.com/gui/domain/lecb.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://enrol.lecb.ac.uk/](https://www.virustotal.com/gui/url/d3622f8af8887ac5c74dc344b75966dcaf53ac9ffce7082dd5d90c6972959736) *(Verdict: 0/98 malicious)*
  - [http://lecb.ac.uk/](https://www.virustotal.com/gui/url/3bf9143a38e68aa14b0f85378920f65e50f5d7113c109274c767ff0a32061df9) *(Verdict: 0/97 malicious)*
  - [http://enrol.lecb.ac.uk/](https://www.virustotal.com/gui/url/6102e7c466ea760a4829d31536c2875dc9e641660faad1de02141199afbe0d14) *(Verdict: 0/97 malicious)*
  - [https://www.lecb.ac.uk/](https://www.virustotal.com/gui/url/d2de055febb235ed3144ab79913c9fd7c00c59e72ed540ae2fe6a864a3e13c78) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [199.34.228.77](https://www.virustotal.com/gui/ip-address/199.34.228.77) *(Date: 2020-08-01)*
  - [5.150.66.179](https://www.virustotal.com/gui/ip-address/5.150.66.179) *(Date: 2019-09-21)*
  - [5.150.105.16](https://www.virustotal.com/gui/ip-address/5.150.105.16) *(Date: 2019-08-10)*
- **Subdomains**:
  - [app.lecb.ac.uk](https://www.virustotal.com/gui/domain/app.lecb.ac.uk)
  - [test.lecb.ac.uk](https://www.virustotal.com/gui/domain/test.lecb.ac.uk)
  - [mis.lecb.ac.uk](https://www.virustotal.com/gui/domain/mis.lecb.ac.uk)
  - [support.lecb.ac.uk](https://www.virustotal.com/gui/domain/support.lecb.ac.uk)
  - [autodiscover.lecb.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.lecb.ac.uk)
  - [secure.lecb.ac.uk](https://www.virustotal.com/gui/domain/secure.lecb.ac.uk)
  - [mail.lecb.ac.uk](https://www.virustotal.com/gui/domain/mail.lecb.ac.uk)
  - [email.lecb.ac.uk](https://www.virustotal.com/gui/domain/email.lecb.ac.uk)
  - [www.lecb.ac.uk](https://www.virustotal.com/gui/domain/www.lecb.ac.uk)
  - [vle.lecb.ac.uk](https://www.virustotal.com/gui/domain/vle.lecb.ac.uk)
  - [enrol.lecb.ac.uk](https://www.virustotal.com/gui/domain/enrol.lecb.ac.uk)
---