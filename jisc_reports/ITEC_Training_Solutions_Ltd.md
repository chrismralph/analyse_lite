# GTI Analysis Report
Generated on: 2026-07-31 13:12:18


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

**Target Domain:** [itecskills.ac.uk](https://www.virustotal.com/gui/domain/itecskills.ac.uk)  
**Assessment Date:** July 31, 2026  
**Overall Threat Level:** **LOW / NONE** (0/91 Security Vendor Detections)  

---

## I. Executive Summary

A comprehensive threat intelligence review was conducted on the domain [itecskills.ac.uk](https://www.virustotal.com/gui/domain/itecskills.ac.uk), an educational and vocational training platform based in the United Kingdom. Based on aggregated telemetry from VirusTotal and Google Threat Intelligence (GTI), the domain is currently evaluated as **UNDETECTED** with a threat severity assessment of **NONE**. Out of 91 security vendors evaluated, zero engines flagged the domain or its associated infrastructure as malicious.

The domain primarily utilizes Cloudflare for content delivery network (CDN) capabilities and DDoS mitigation, alongside dedicated hosting infrastructure. Analysis of associated web endpoints, including marketing, apprenticeship, and course registration portals, reveals standard educational operational content without indications of compromise, malicious redirects, or drive-by download vectors. Furthermore, subdomains linked to corporate mail services show no evidence of malicious exploitation or active abuse.

While the current operational state presents no direct cyber risk, educational domains (`.ac.uk`) remain frequent targets for credential harvesting, social engineering, and Business Email Compromise (BEC). Continuous monitoring of authentication protocols and domain infrastructure is recommended to preserve baseline security integrity.

---

## II. Threat Actors and Campaigns

Based on the telemetry provided in the GTI dataset, **no specific Threat Actors or active Threat Campaigns** were identified operating against or leveraging [itecskills.ac.uk](https://www.virustotal.com/gui/domain/itecskills.ac.uk).

### Threat Landscape Context
Although no active adversary campaigns are linked to this domain, academic and vocational training institutions within the `.ac.uk` TLD historically face targeted threats from adversaries specializing in:
1. **Credential Harvesting Campaigns:** Adversaries regularly clone university or college login portals to harvest staff and student credentials for access broker sales or lateral movement.
2. **Business Email Compromise (BEC):** Subdomains such as [mail.itecskills.ac.uk](https://www.virustotal.com/gui/domain/mail.itecskills.ac.uk) and [autodiscover.itecskills.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.itecskills.ac.uk) are potential focal points for email spoofing or spear-phishing attacks if email authentication mechanisms (SPF, DKIM, DMARC) are not strictly enforced.
3. **Infrastructure Abuse:** Compromised educational CMS sites are frequently hijacked by cybercrime actors to host phishing landing pages or act as redirectors for malware distribution.

Currently, [itecskills.ac.uk](https://www.virustotal.com/gui/domain/itecskills.ac.uk) shows no indicators of tradecraft associated with known Advanced Persistent Threat (APT) groups or cybercrime threat syndicates.

---

## III. Actionable Summary

### Prioritized Remediation & Defensive Steps
1. **Enforce Strict Email Security Controls:** Configure DMARC with a policy of `p=reject` or `p=quarantine` for [itecskills.ac.uk](https://www.virustotal.com/gui/domain/itecskills.ac.uk) and subdomains like [mail.itecskills.ac.uk](https://www.virustotal.com/gui/domain/mail.itecskills.ac.uk) to prevent spoofing.
2. **Secure Mail Endpoint Infrastructure:** Implement Multi-Factor Authentication (MFA) and rate limiting on [autodiscover.itecskills.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.itecskills.ac.uk) and [mail.itecskills.ac.uk](https://www.virustotal.com/gui/domain/mail.itecskills.ac.uk) to defend against brute-force and password-spraying attacks.
3. **Continuous Asset & Content Integrity Monitoring:** Establish automated DOM/HTML monitoring to detect unauthorized web modifications or embedded malicious scripts across all web properties, such as [https://itecskills.ac.uk/](https://www.virustotal.com/gui/url/a439a926b2c1bdfd822a2d5a9533c9561d40bf0bf96089dafb1237300fb892e7).

### Draft YARA Rule Syntax
The following YARA rule is drafted to detect potential credential harvesting phishing kits or rogue clones mimicking the target domain's structures on external host environments.

```yara
rule Monitor_Educational_Phishing_Clones {
    meta:
        description = "Detects unauthorized or suspicious web portals mimicking educational login forms for itecskills"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        severity = "Informational"
    strings:
        $domain = "itecskills.ac.uk" ascii wide nocase
        $form = "<form" ascii wide nocase
        $input_pass = "type=\"password\"" ascii wide nocase
        $input_user = "type=\"email\"" ascii wide nocase
    condition:
        uint32(0) == 0x6d74683c or uint32(0) == 0x213f3c3c or $domain and ($form and ($input_pass or $input_user))
}
```

### Network Blocklist Candidates
* **Malicious IPs:** None identified in current dataset.
* **Malicious Domains:** None identified in current dataset.

*Note for Defensive Teams:* The resolved IP addresses associated with [itecskills.ac.uk](https://www.virustotal.com/gui/domain/itecskills.ac.uk) (such as Cloudflare shared edge IPs) are verified as benign operational infrastructure and **must not** be placed on network blocklists to prevent operational disruption.

---

## IV. Key Threats Identified

Threat analysis of the dataset revealed **zero malicious files, payloads, or critical infrastructure indicators**. The breakdown by severity is structured as follows:

### 1. Critical Severity Threats
* **None Identified.** No malware samples, exploit attempts, or command-and-control (C2) servers were associated with the target infrastructure.

### 2. High Severity Threats
* **None Identified.**

### 3. Medium Severity Threats
* **None Identified.**

### 4. Low / Informational Severity Considerations
* **Exposed Public Service Subdomains:**
  * Subdomains [mail.itecskills.ac.uk](https://www.virustotal.com/gui/domain/mail.itecskills.ac.uk) and [autodiscover.itecskills.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.itecskills.ac.uk) represent standard mail infrastructure services. While benign, public exposure of Exchange Autodiscover and webmail interfaces inherently increases the attack surface for external reconnaissance and automated credential attacks.
* **Infrastructure IP Migration History:**
  * Telemetry indicates a historical footprint spanning multiple hosting providers and Cloudflare edge networks (e.g., [217.154.36.29](https://www.virustotal.com/gui/ip-address/217.154.36.29), [161.35.139.29](https://www.virustotal.com/gui/ip-address/161.35.139.29), and [217.160.0.94](https://www.virustotal.com/gui/ip-address/217.160.0.94)). Security teams should ensure legacy hosting accounts and DNS pointer records on decommissioned IPs are formally terminated to prevent domain shadowing or IP takeover vulnerabilities.

---

## V. Undetected / Benign Observations

A total of 15 web URLs, 11 IP address resolutions, and 4 subdomains were thoroughly analyzed. All entries returned clean vendor verdicts with zero security alerts.

### Benign Subdomains
The following subdomains fulfill legitimate institutional and operational roles:
* [itecskills.ac.uk](https://www.virustotal.com/gui/domain/itecskills.ac.uk): Apex domain for the organization.
* [www.itecskills.ac.uk](https://www.virustotal.com/gui/domain/www.itecskills.ac.uk): Main web portal interface.
* [mail.itecskills.ac.uk](https://www.virustotal.com/gui/domain/mail.itecskills.ac.uk): Enterprise mail delivery gateway.
* [autodiscover.itecskills.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.itecskills.ac.uk): Automated email client configuration endpoint.

### Benign Web Endpoints (URLs)
All evaluated URLs were classified as clean across 92 to 98 security vendors:
* **Root Portal:** [https://itecskills.ac.uk/](https://www.virustotal.com/gui/url/a439a926b2c1bdfd822a2d5a9533c9561d40bf0bf96089dafb1237300fb892e7) (0/92), [http://itecskills.ac.uk/](https://www.virustotal.com/gui/url/a65b2f8a1fc572a164240f93a5423cc886d89282120546158346e61565130ff1) (0/98), and [http://www.itecskills.ac.uk/](https://www.virustotal.com/gui/url/65faa7feec4d850c68a0ddf80d9bf66a379b9b639e205e6d0f145e918bfbe1d6) (0/98).
* **Course & Apprenticeship Portals:** [https://itecskills.ac.uk/courses/commercial-courses/](https://www.virustotal.com/gui/url/25a7f4781c81abd112994b03f28d0468fc4d2308aae163e103a8177008ab08d3) (0/95), [https://itecskills.ac.uk/apprenticeships/](https://www.virustotal.com/gui/url/18ec6e49d2be4eacadd40d821fa09941881bdcbe85366c8b8f525d449bf14173) (0/97), [http://itecskills.ac.uk/commercial-courses](https://www.virustotal.com/gui/url/400ec693764d6faf4cef21131e68279d3e21de0e16da2ddfa5fb1eecf37b9ce4) (0/97), [http://itecskills.ac.uk/commercial-courses/neurodiversity-and-your-team](https://www.virustotal.com/gui/url/5b00111175f73bcd296545de415643847fdbb6ded911b3360c7c1752a118e7c4) (0/97), and [http://itecskills.ac.uk/commercial-courses/neurodiversity-and-your-team/commercial-courses/neurodiversity-and-your-team-booking](https://www.virustotal.com/gui/url/2ecd29334ef3be162134f80286f205a81830a311e34343b908b826beb8030f2a) (0/97).
* **Case Studies & Informational Pages:** [https://itecskills.ac.uk/case-studies](https://www.virustotal.com/gui/url/be4f261f3dd8b66a42d702175fe42891778b13e33059451e1370c96e87dbaef3) (0/95), [https://itecskills.ac.uk/about-us/our-vacancies/](https://www.virustotal.com/gui/url/421a57233262f88c3023e98d68dae825126bf586498c854e2ff12b2b1e7d7363) (0/98), [https://itecskills.ac.uk/case-studies/](https://www.virustotal.com/gui/url/9681a71fdc2dd26c85e230335057b9a504094000a69c7b09526f556e81a91a88) (0/97), [http://itecskills.ac.uk/deep-dive-webinar-employment-law/?utm_source=](https://www.virustotal.com/gui/url/142c36b2d4164544c292d1f3b5c69784e5a762e4ac0853b7600891623c09ed95) (0/97), and [http://itecskills.ac.uk/blogs/how-has-covid-19-affected-management-and-leadership](https://www.virustotal.com/gui/url/4c0390de8ed73911f2de9ab99ac0020db46e686fe4ab6d145362ae9e8c473efb) (0/97).
* **Marketing Trackers:** [https://itecskills.ac.uk/?utm_source=salesforce&utm_medium=email&utm_campaign=one%20day%20courses&utm_content=header](https://www.virustotal.com/gui/url/52a26c7e5eb2e3a340240020b72fef914839f3866d58d4317659c48e3d0011fa) (0/94) and [https://itecskills.ac.uk/commercial-courses/customer-care-and-telephone-skills/?utm_source=salesforce&utm_medium=email&utm_campaign=upcoming%20courses%2025/08/2025&utm_content=customer%20care](https://www.virustotal.com/gui/url/8998ceb8539f0a7240f6f6d5bb8211ce1955bba76043db72cad2c08b779f5cbf) (0/97).

### Benign IP Infrastructure
The domain resolves to several dynamic and static IP nodes representing CDN edge nodes and dedicated server hosts:
* **Cloudflare Infrastructure Nodes:** [104.26.14.170](https://www.virustotal.com/gui/ip-address/104.26.14.170), [104.26.15.170](https://www.virustotal.com/gui/ip-address/104.26.15.170), [172.67.69.148](https://www.virustotal.com/gui/ip-address/172.67.69.148), [104.21.48.1](https://www.virustotal.com/gui/ip-address/104.21.48.1), [172.67.135.231](https://www.virustotal.com/gui/ip-address/172.67.135.231), and [104.21.7.84](https://www.virustotal.com/gui/ip-address/104.21.7.84).
* **Direct Server & Hosting Allocations:** [217.154.36.29](https://www.virustotal.com/gui/ip-address/217.154.36.29), [217.160.0.94](https://www.virustotal.com/gui/ip-address/217.160.0.94), [161.35.139.29](https://www.virustotal.com/gui/ip-address/161.35.139.29), [31.193.136.166](https://www.virustotal.com/gui/ip-address/31.193.136.166), and [194.72.152.66](https://www.virustotal.com/gui/ip-address/194.72.152.66).

---

## Target (DOMAIN): [itecskills.ac.uk](https://www.virustotal.com/gui/domain/itecskills.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://itecskills.ac.uk/](https://www.virustotal.com/gui/url/a439a926b2c1bdfd822a2d5a9533c9561d40bf0bf96089dafb1237300fb892e7) *(Verdict: 0/92 malicious)*
  - [https://itecskills.ac.uk/courses/commercial-courses/](https://www.virustotal.com/gui/url/25a7f4781c81abd112994b03f28d0468fc4d2308aae163e103a8177008ab08d3) *(Verdict: 0/95 malicious)*
  - [https://itecskills.ac.uk/case-studies](https://www.virustotal.com/gui/url/be4f261f3dd8b66a42d702175fe42891778b13e33059451e1370c96e87dbaef3) *(Verdict: 0/95 malicious)*
  - [https://itecskills.ac.uk/?utm_source=salesforce&utm_medium=email&utm_campaign=one%20day%20courses&utm_content=header](https://www.virustotal.com/gui/url/52a26c7e5eb2e3a340240020b72fef914839f3866d58d4317659c48e3d0011fa) *(Verdict: 0/94 malicious)*
  - [https://itecskills.ac.uk/apprenticeships/](https://www.virustotal.com/gui/url/18ec6e49d2be4eacadd40d821fa09941881bdcbe85366c8b8f525d449bf14173) *(Verdict: 0/97 malicious)*
  - [http://itecskills.ac.uk/](https://www.virustotal.com/gui/url/a65b2f8a1fc572a164240f93a5423cc886d89282120546158346e61565130ff1) *(Verdict: 0/98 malicious)*
  - [https://itecskills.ac.uk/about-us/our-vacancies/](https://www.virustotal.com/gui/url/421a57233262f88c3023e98d68dae825126bf586498c854e2ff12b2b1e7d7363) *(Verdict: 0/98 malicious)*
  - [http://www.itecskills.ac.uk/](https://www.virustotal.com/gui/url/65faa7feec4d850c68a0ddf80d9bf66a379b9b639e205e6d0f145e918bfbe1d6) *(Verdict: 0/98 malicious)*
  - [https://itecskills.ac.uk/commercial-courses/customer-care-and-telephone-skills/?utm_source=salesforce&utm_medium=email&utm_campaign=upcoming%20courses%2025/08/2025&utm_content=customer%20care](https://www.virustotal.com/gui/url/8998ceb8539f0a7240f6f6d5bb8211ce1955bba76043db72cad2c08b779f5cbf) *(Verdict: 0/97 malicious)*
  - [https://itecskills.ac.uk/case-studies/](https://www.virustotal.com/gui/url/9681a71fdc2dd26c85e230335057b9a504094000a69c7b09526f556e81a91a88) *(Verdict: 0/97 malicious)*
  - [http://itecskills.ac.uk/commercial-courses](https://www.virustotal.com/gui/url/400ec693764d6faf4cef21131e68279d3e21de0e16da2ddfa5fb1eecf37b9ce4) *(Verdict: 0/97 malicious)*
  - [http://itecskills.ac.uk/commercial-courses/neurodiversity-and-your-team](https://www.virustotal.com/gui/url/5b00111175f73bcd296545de415643847fdbb6ded911b3360c7c1752a118e7c4) *(Verdict: 0/97 malicious)*
  - [http://itecskills.ac.uk/deep-dive-webinar-employment-law/?utm_source=](https://www.virustotal.com/gui/url/142c36b2d4164544c292d1f3b5c69784e5a762e4ac0853b7600891623c09ed95) *(Verdict: 0/97 malicious)*
  - [http://itecskills.ac.uk/blogs/how-has-covid-19-affected-management-and-leadership](https://www.virustotal.com/gui/url/4c0390de8ed73911f2de9ab99ac0020db46e686fe4ab6d145362ae9e8c473efb) *(Verdict: 0/97 malicious)*
  - [http://itecskills.ac.uk/commercial-courses/neurodiversity-and-your-team/commercial-courses/neurodiversity-and-your-team-booking](https://www.virustotal.com/gui/url/2ecd29334ef3be162134f80286f205a81830a311e34343b908b826beb8030f2a) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [217.154.36.29](https://www.virustotal.com/gui/ip-address/217.154.36.29) *(Date: 2025-08-13)*
  - [104.26.14.170](https://www.virustotal.com/gui/ip-address/104.26.14.170) *(Date: 2025-07-23)*
  - [104.26.15.170](https://www.virustotal.com/gui/ip-address/104.26.15.170) *(Date: 2025-07-23)*
  - [172.67.69.148](https://www.virustotal.com/gui/ip-address/172.67.69.148) *(Date: 2025-07-23)*
  - [104.21.48.1](https://www.virustotal.com/gui/ip-address/104.21.48.1) *(Date: 2025-07-16)*
  - [217.160.0.94](https://www.virustotal.com/gui/ip-address/217.160.0.94) *(Date: 2025-05-19)*
  - [161.35.139.29](https://www.virustotal.com/gui/ip-address/161.35.139.29) *(Date: 2024-09-07)*
  - [31.193.136.166](https://www.virustotal.com/gui/ip-address/31.193.136.166) *(Date: 2021-07-01)*
  - [194.72.152.66](https://www.virustotal.com/gui/ip-address/194.72.152.66) *(Date: 2021-06-11)*
  - [172.67.135.231](https://www.virustotal.com/gui/ip-address/172.67.135.231) *(Date: 2021-06-11)*
  - [104.21.7.84](https://www.virustotal.com/gui/ip-address/104.21.7.84) *(Date: 2021-06-11)*
- **Subdomains**:
  - [itecskills.ac.uk](https://www.virustotal.com/gui/domain/itecskills.ac.uk)
  - [autodiscover.itecskills.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.itecskills.ac.uk)
  - [mail.itecskills.ac.uk](https://www.virustotal.com/gui/domain/mail.itecskills.ac.uk)
  - [www.itecskills.ac.uk](https://www.virustotal.com/gui/domain/www.itecskills.ac.uk)
---