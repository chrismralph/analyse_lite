# GTI Analysis Report
Generated on: 2026-07-31 12:57:59


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation

## I. Executive Summary

This Executive Risk Report provides an in-depth threat intelligence analysis of the target domain [chrysaliscourses.ac.uk](https://www.virustotal.com/gui/domain/chrysaliscourses.ac.uk) based on telemetry aggregated from VirusTotal and Google Threat Intelligence (GTI) as of **July 31, 2026**. 

The overall assessment verdict for [chrysaliscourses.ac.uk](https://www.virustotal.com/gui/domain/chrysaliscourses.ac.uk) is **UNDETECTED**, with a severity rating of **NONE**. Out of 91 security vendors evaluated, zero (0/91) flagged the primary domain as malicious or suspicious. Furthermore, none of the associated subdomains, HTTP/HTTPS endpoints, or historical IP resolutions exhibit signs of malicious activity, malware hosting, command-and-control (C2) communication, or active phishing operations. 

While no active threat vectors were detected, operational risk management dictates continuous oversight over exposed web infrastructure—specifically development, staging, and remote access subdomains—to maintain defense-in-depth security posture.

---

## II. Threat Actors and Campaigns

Based on the aggregated threat data, there are **no known Threat Actors or active Cyber Threat Campaigns** linked to [chrysaliscourses.ac.uk](https://www.virustotal.com/gui/domain/chrysaliscourses.ac.uk). 

The infrastructure appears entirely consistent with legitimate academic and operational services belonging to an educational organization in the United Kingdom (Chrysalis Courses). No overlap was detected with known Advanced Persistent Threat (APT) groups, cybercrime syndicates, or widespread automated exploit campaigns.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Secure Development and Staging Environments**: Ensure that development and testing subdomains such as [staging.chrysaliscourses.ac.uk](https://www.virustotal.com/gui/domain/staging.chrysaliscourses.ac.uk) and [staging-v2.chrysaliscourses.ac.uk](https://www.virustotal.com/gui/domain/staging-v2.chrysaliscourses.ac.uk) are adequately protected by access control lists (ACLs) or authentication barriers to prevent unauthorized indexing and potential attack surface exposure.
2. **Enforce Strict Transport Security (HSTS)**: Ensure all HTTP traffic directed to endpoints like [http://chrysaliscourses.ac.uk/](https://www.virustotal.com/gui/url/63e7cbf25c50d449bd654d9fd6f931822d5f99ed6560ad10108feadf7462956c) automatically upgrades to HTTPS to protect student and staff credentials in transit across student portals such as [https://studentarea.chrysaliscourses.ac.uk/](https://www.virustotal.com/gui/url/3c2c607f9cecf2c774354f6f11d1abea19e88a8a0458a55723ccfc240fa955c9).
3. **Email Security Alignment**: Validate SPF, DKIM, and DMARC record enforcement for mail services linked to [autodiscover.chrysaliscourses.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.chrysaliscourses.ac.uk) and [autoconfig.chrysaliscourses.ac.uk](https://www.virustotal.com/gui/domain/autoconfig.chrysaliscourses.ac.uk) to minimize the risk of domain spoofing and email-based phishing.

### Proactive Threat Hunting YARA Rule Syntax

Because no malicious binary payloads were identified in the source telemetry, the following YARA rule is provided for proactive hunting against potential web shells, malicious scripts, or credentials-harvesting artifacts referencing domain assets:

```yara
rule Hunt_ChrysalisCourses_Infrastructure_Ref {
    meta:
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        description = "Detects explicit references to Chrysalis Courses web infrastructure in suspicious scripts or binaries."
        severity = "Informational"
    strings:
        $domain = "chrysaliscourses.ac.uk" ascii wide nocase
        $moodle = "moodle.chrysaliscourses.ac.uk" ascii wide nocase
        $staging = "staging-v2.chrysaliscourses.ac.uk" ascii wide nocase
    condition:
        any of them
}
```

### Network Blocklist Candidates
*Note: Currently, **no malicious IPs or domains** are identified. The infrastructure listed below is BENIGN/CLEAN and provided strictly for network asset inventory monitoring rather than active firewall blocking.*

#### Monitored Domain Infrastructure:
- [chrysaliscourses.ac.uk](https://www.virustotal.com/gui/domain/chrysaliscourses.ac.uk)
- [autoconfig.chrysaliscourses.ac.uk](https://www.virustotal.com/gui/domain/autoconfig.chrysaliscourses.ac.uk)
- [link.chrysaliscourses.ac.uk](https://www.virustotal.com/gui/domain/link.chrysaliscourses.ac.uk)
- [askforangela.chrysaliscourses.ac.uk](https://www.virustotal.com/gui/domain/askforangela.chrysaliscourses.ac.uk)
- [signature.chrysaliscourses.ac.uk](https://www.virustotal.com/gui/domain/signature.chrysaliscourses.ac.uk)
- [workplace.chrysaliscourses.ac.uk](https://www.virustotal.com/gui/domain/workplace.chrysaliscourses.ac.uk)
- [staging.chrysaliscourses.ac.uk](https://www.virustotal.com/gui/domain/staging.chrysaliscourses.ac.uk)
- [url5916.chrysaliscourses.ac.uk](https://www.virustotal.com/gui/domain/url5916.chrysaliscourses.ac.uk)
- [staging-v2.chrysaliscourses.ac.uk](https://www.virustotal.com/gui/domain/staging-v2.chrysaliscourses.ac.uk)
- [counsellingprospectus.chrysaliscourses.ac.uk](https://www.virustotal.com/gui/domain/counsellingprospectus.chrysaliscourses.ac.uk)
- [prospectus.chrysaliscourses.ac.uk](https://www.virustotal.com/gui/domain/prospectus.chrysaliscourses.ac.uk)
- [cpcontacts.chrysaliscourses.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.chrysaliscourses.ac.uk)
- [autodiscover.chrysaliscourses.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.chrysaliscourses.ac.uk)
- [ns2.chrysaliscourses.ac.uk](https://www.virustotal.com/gui/domain/ns2.chrysaliscourses.ac.uk)
- [remote.chrysaliscourses.ac.uk](https://www.virustotal.com/gui/domain/remote.chrysaliscourses.ac.uk)

#### Monitored IP Resolutions:
- [162.13.152.23](https://www.virustotal.com/gui/ip-address/162.13.152.23) (Active: 2024-06-02)
- [80.87.10.22](https://www.virustotal.com/gui/ip-address/80.87.10.22) (Historical: 2019-12-18)
- [178.128.32.94](https://www.virustotal.com/gui/ip-address/178.128.32.94) (Historical: 2019-12-04)
- [78.31.104.161](https://www.virustotal.com/gui/ip-address/78.31.104.161) (Historical: 2018-08-01)

---

## IV. Key Threats Identified

A breakdown of threat severity across all components of the target domain demonstrates complete absence of malicious indicators:

* **Critical Severity**: 0 Threat Items
* **High Severity**: 0 Threat Items
* **Medium Severity**: 0 Threat Items
* **Low Severity**: 0 Threat Items

No malicious binaries, exploit scripts, or phishing kits were identified in connection with [chrysaliscourses.ac.uk](https://www.virustotal.com/gui/domain/chrysaliscourses.ac.uk).

---

## V. Undetected/Benign Observations

Analysis of all related endpoints, subdomains, and IP resolutions confirms legitimate functional use consistent with an educational portal:

### 1. Web Endpoints and Application Portals
All evaluated URLs returned clean verdicts across vendor scanning engines:
- Main Landing Page: [https://www.chrysaliscourses.ac.uk/](https://www.virustotal.com/gui/url/b9f8b40009360c4ad1f2574a4db758c36cd184509b8dbad06e4e4330fa745719) *(0/92 malicious)*
- Apex Domain: [https://chrysaliscourses.ac.uk/](https://www.virustotal.com/gui/url/0807f6d6645e49c4b5dcc29bd6015108c34ebdf21eb50e583ae50adca7bd08e3) *(0/92 malicious)* and [http://chrysaliscourses.ac.uk/](https://www.virustotal.com/gui/url/63e7cbf25c50d449bd654d9fd6f931822d5f99ed6560ad10108feadf7462956c) *(0/92 malicious)*
- Student Portals: [https://studentarea.chrysaliscourses.ac.uk/](https://www.virustotal.com/gui/url/3c2c607f9cecf2c774354f6f11d1abea19e88a8a0458a55723ccfc240fa955c9) *(0/92 malicious)* and [https://students.chrysaliscourses.ac.uk/](https://www.virustotal.com/gui/url/5c18a5b3a103f830ac4f7aca6f198654ad7d05253ee399e1ab32de8d0bedfddf) *(0/96 malicious)*
- Learning Management System (LMS): [https://moodle.chrysaliscourses.ac.uk/](https://www.virustotal.com/gui/url/881d899e9fd611acf456691b80172e1fa63a7834965cbe1c15cb04b67af9c054) *(0/92 malicious)*
- Course Prospectus: [https://prospectus.chrysaliscourses.ac.uk/](https://www.virustotal.com/gui/url/a57b8000dbac84a95495913462ceb763bc660b26444620b5d70b92e75a4a64d2) *(0/97 malicious)*

### 2. Infrastructure Subdomains
The subdomains reflect standard corporate and educational enterprise services:
- **Mail & Autoconfiguration**: [autodiscover.chrysaliscourses.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.chrysaliscourses.ac.uk) and [autoconfig.chrysaliscourses.ac.uk](https://www.virustotal.com/gui/domain/autoconfig.chrysaliscourses.ac.uk) handle automated mail client provisioning.
- **Remote Access & Management**: [remote.chrysaliscourses.ac.uk](https://www.virustotal.com/gui/domain/remote.chrysaliscourses.ac.uk) and [ns2.chrysaliscourses.ac.uk](https://www.virustotal.com/gui/domain/ns2.chrysaliscourses.ac.uk) support network infrastructure and remote access.
- **Staging & Development**: [staging.chrysaliscourses.ac.uk](https://www.virustotal.com/gui/domain/staging.chrysaliscourses.ac.uk) and [staging-v2.chrysaliscourses.ac.uk](https://www.virustotal.com/gui/domain/staging-v2.chrysaliscourses.ac.uk) serve software testing functions.
- **Operational & Marketing Subdomains**: [askforangela.chrysaliscourses.ac.uk](https://www.virustotal.com/gui/domain/askforangela.chrysaliscourses.ac.uk), [counsellingprospectus.chrysaliscourses.ac.uk](https://www.virustotal.com/gui/domain/counsellingprospectus.chrysaliscourses.ac.uk), [prospectus.chrysaliscourses.ac.uk](https://www.virustotal.com/gui/domain/prospectus.chrysaliscourses.ac.uk), [signature.chrysaliscourses.ac.uk](https://www.virustotal.com/gui/domain/signature.chrysaliscourses.ac.uk), [workplace.chrysaliscourses.ac.uk](https://www.virustotal.com/gui/domain/workplace.chrysaliscourses.ac.uk), [link.chrysaliscourses.ac.uk](https://www.virustotal.com/gui/domain/link.chrysaliscourses.ac.uk), [cpcontacts.chrysaliscourses.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.chrysaliscourses.ac.uk), and [url5916.chrysaliscourses.ac.uk](https://www.virustotal.com/gui/domain/url5916.chrysaliscourses.ac.uk).

### 3. Historical IP Mapping
Historical DNS resolutions indicate routine hosting migration across cloud and hosting providers, with the most recent resolution mapped to [162.13.152.23](https://www.virustotal.com/gui/ip-address/162.13.152.23) as of June 2024. Older historical resolutions ([80.87.10.22](https://www.virustotal.com/gui/ip-address/80.87.10.22), [178.128.32.94](https://www.virustotal.com/gui/ip-address/178.128.32.94), and [78.31.104.161](https://www.virustotal.com/gui/ip-address/78.31.104.161)) show no residual malicious associations.

---

## Target (DOMAIN): [chrysaliscourses.ac.uk](https://www.virustotal.com/gui/domain/chrysaliscourses.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.chrysaliscourses.ac.uk/](https://www.virustotal.com/gui/url/b9f8b40009360c4ad1f2574a4db758c36cd184509b8dbad06e4e4330fa745719) *(Verdict: 0/92 malicious)*
  - [https://studentarea.chrysaliscourses.ac.uk/](https://www.virustotal.com/gui/url/3c2c607f9cecf2c774354f6f11d1abea19e88a8a0458a55723ccfc240fa955c9) *(Verdict: 0/92 malicious)*
  - [https://chrysaliscourses.ac.uk/](https://www.virustotal.com/gui/url/0807f6d6645e49c4b5dcc29bd6015108c34ebdf21eb50e583ae50adca7bd08e3) *(Verdict: 0/92 malicious)*
  - [https://moodle.chrysaliscourses.ac.uk/](https://www.virustotal.com/gui/url/881d899e9fd611acf456691b80172e1fa63a7834965cbe1c15cb04b67af9c054) *(Verdict: 0/92 malicious)*
  - [http://chrysaliscourses.ac.uk/](https://www.virustotal.com/gui/url/63e7cbf25c50d449bd654d9fd6f931822d5f99ed6560ad10108feadf7462956c) *(Verdict: 0/92 malicious)*
  - [https://prospectus.chrysaliscourses.ac.uk/](https://www.virustotal.com/gui/url/a57b8000dbac84a95495913462ceb763bc660b26444620b5d70b92e75a4a64d2) *(Verdict: 0/97 malicious)*
  - [https://students.chrysaliscourses.ac.uk/](https://www.virustotal.com/gui/url/5c18a5b3a103f830ac4f7aca6f198654ad7d05253ee399e1ab32de8d0bedfddf) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [162.13.152.23](https://www.virustotal.com/gui/ip-address/162.13.152.23) *(Date: 2024-06-02)*
  - [80.87.10.22](https://www.virustotal.com/gui/ip-address/80.87.10.22) *(Date: 2019-12-18)*
  - [178.128.32.94](https://www.virustotal.com/gui/ip-address/178.128.32.94) *(Date: 2019-12-04)*
  - [78.31.104.161](https://www.virustotal.com/gui/ip-address/78.31.104.161) *(Date: 2018-08-01)*
- **Subdomains**:
  - [autoconfig.chrysaliscourses.ac.uk](https://www.virustotal.com/gui/domain/autoconfig.chrysaliscourses.ac.uk)
  - [link.chrysaliscourses.ac.uk](https://www.virustotal.com/gui/domain/link.chrysaliscourses.ac.uk)
  - [askforangela.chrysaliscourses.ac.uk](https://www.virustotal.com/gui/domain/askforangela.chrysaliscourses.ac.uk)
  - [chrysaliscourses.ac.uk](https://www.virustotal.com/gui/domain/chrysaliscourses.ac.uk)
  - [signature.chrysaliscourses.ac.uk](https://www.virustotal.com/gui/domain/signature.chrysaliscourses.ac.uk)
  - [workplace.chrysaliscourses.ac.uk](https://www.virustotal.com/gui/domain/workplace.chrysaliscourses.ac.uk)
  - [staging.chrysaliscourses.ac.uk](https://www.virustotal.com/gui/domain/staging.chrysaliscourses.ac.uk)
  - [url5916.chrysaliscourses.ac.uk](https://www.virustotal.com/gui/domain/url5916.chrysaliscourses.ac.uk)
  - [staging-v2.chrysaliscourses.ac.uk](https://www.virustotal.com/gui/domain/staging-v2.chrysaliscourses.ac.uk)
  - [counsellingprospectus.chrysaliscourses.ac.uk](https://www.virustotal.com/gui/domain/counsellingprospectus.chrysaliscourses.ac.uk)
  - [prospectus.chrysaliscourses.ac.uk](https://www.virustotal.com/gui/domain/prospectus.chrysaliscourses.ac.uk)
  - [cpcontacts.chrysaliscourses.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.chrysaliscourses.ac.uk)
  - [autodiscover.chrysaliscourses.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.chrysaliscourses.ac.uk)
  - [ns2.chrysaliscourses.ac.uk](https://www.virustotal.com/gui/domain/ns2.chrysaliscourses.ac.uk)
  - [remote.chrysaliscourses.ac.uk](https://www.virustotal.com/gui/domain/remote.chrysaliscourses.ac.uk)
---