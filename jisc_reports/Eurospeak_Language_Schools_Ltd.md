# GTI Analysis Report
Generated on: 2026-07-31 13:04:55


## Executive AI Risk Report (Gemini)
# Executive Risk Report

## I. Executive Summary

This report evaluates the risk profile and security posture of the target academic domain [eurospeak.ac.uk](https://www.virustotal.com/gui/domain/eurospeak.ac.uk). Based on aggregated threat intelligence telemetry from VirusTotal and Google Threat Intelligence (GTI) as of July 31, 2026, the overall assessment for the primary domain is **UNDETECTED** with a threat severity level of **NONE**. Zero out of 91 security engines flagged the target domain as malicious.

The domain serves an educational institution focusing on language learning, ESOL, and UK citizenship test preparation. An analysis of the infrastructure reveals standard cloud hosting transitions over time. The domain currently resolves to Cloudflare proxy nodes—[172.67.197.115](https://www.virustotal.com/gui/ip-address/172.67.197.115) and [104.21.82.67](https://www.virustotal.com/gui/ip-address/104.21.82.67)—and historically resolved to web hosting servers including [132.148.221.182](https://www.virustotal.com/gui/ip-address/132.148.221.182), [208.109.56.251](https://www.virustotal.com/gui/ip-address/208.109.56.251), [192.124.249.112](https://www.virustotal.com/gui/ip-address/192.124.249.112), and [107.180.44.139](https://www.virustotal.com/gui/ip-address/107.180.44.139). None of the associated subdomains or evaluated URLs present active threat indicators.

## II. Threat Actors and Campaigns

Based on current threat telemetry, no known **Threat Actors** or advanced persistent threat (APT) groups are associated with [eurospeak.ac.uk](https://www.virustotal.com/gui/domain/eurospeak.ac.uk). Furthermore, there are no documented malicious **Campaigns** leveraging this domain as Command-and-Control (C2) infrastructure, phishing hosting, or malware distribution nodes.

The target infrastructure appears entirely operational for benign educational and administrative purposes. Continuous monitoring remains recommended to ensure that legitimate subdomains (e.g., administrative portals) do not become compromised in future opportunistic campaigns.

## III. Actionable Summary

### Prioritized Remediation & Hygiene Steps
1. **Attack Surface Management**: Review exposed service entry points such as administrative portals ([cpanel.eurospeak.ac.uk](https://www.virustotal.com/gui/domain/cpanel.eurospeak.ac.uk), [webdisk.eurospeak.ac.uk](https://www.virustotal.com/gui/domain/webdisk.eurospeak.ac.uk)) and testing subdomains ([test.eurospeak.ac.uk](https://www.virustotal.com/gui/domain/test.eurospeak.ac.uk), [test2.eurospeak.ac.uk](https://www.virustotal.com/gui/domain/test2.eurospeak.ac.uk)). Enforce strict Multi-Factor Authentication (MFA) and IP whitelisting for web administration portals.
2. **DNS & Web Security**: Ensure Cloudflare security features (WAF, Rate Limiting, DNSSEC) remain active across [172.67.197.115](https://www.virustotal.com/gui/ip-address/172.67.197.115) and [104.21.82.67](https://www.virustotal.com/gui/ip-address/104.21.82.67) to prevent unauthorized origin IP discovery.
3. **Decommission Staging Sites**: Verify if staging domains such as [test.eurospeak.ac.uk](https://www.virustotal.com/gui/domain/test.eurospeak.ac.uk) are still required. If unneeded, remove public DNS records to minimize unnecessary exposure.

### YARA Detection Rule
To proactively monitor web server directories (e.g., cPanel hosting environments) for potential PHP web shells or unauthorized code execution attempts, the following proactive YARA detection rule is provided:

```yara
rule Web_Proactive_PHP_Webshell_Detection {
    meta:
        description = "Detects generic PHP web shells and unauthorized command execution payloads"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "HIGH"
    strings:
        $php = "<?php" ascii lower
        $eval = "eval(base64_decode(" ascii
        $system = "system($_" ascii
        $passthru = "passthru(" ascii
        $exec = "shell_exec(" ascii
    condition:
        $php at 0 and 2 of ($eval, $system, $passthru, $exec)
}
```

### Network Blocklist Candidates
* **Malicious IPs**: *None.* (All historically associated IPs are clean multi-tenant hosting or Cloudflare nodes).
* **Malicious Domains**: *None.* (The target domain [eurospeak.ac.uk](https://www.virustotal.com/gui/domain/eurospeak.ac.uk) and all subdomains are clean).

## IV. Key Threats Identified

The dataset was analyzed across severity categories:

### Critical Severity
* *No critical threats found.*

### High Severity
* *No high severity threats found.*

### Medium Severity
* *No medium severity threats found.*

### Low / Operational Risk Observations
* **Exposed Administrative and Test Subdomains**: Subdomains such as [cpanel.eurospeak.ac.uk](https://www.virustotal.com/gui/domain/cpanel.eurospeak.ac.uk), [webdisk.eurospeak.ac.uk](https://www.virustotal.com/gui/domain/webdisk.eurospeak.ac.uk), [test.eurospeak.ac.uk](https://www.virustotal.com/gui/domain/test.eurospeak.ac.uk), and [test2.eurospeak.ac.uk](https://www.virustotal.com/gui/domain/test2.eurospeak.ac.uk) represent expanded attack surface vectors. While currently non-malicious, administrative endpoints can become targets for credential stuffing or brute-force attacks if left unsecured.

## V. Undetected/Benign Observations

All inspected assets in the provided telemetry returned clean verdicts across vendor engines. Below is the detailed breakdown of benign elements:

### Fully Verified Subdomains
* [eurospeak.ac.uk](https://www.virustotal.com/gui/domain/eurospeak.ac.uk) - Primary domain.
* [www.eurospeak.ac.uk](https://www.virustotal.com/gui/domain/www.eurospeak.ac.uk) - Primary web portal.
* [mail.eurospeak.ac.uk](https://www.virustotal.com/gui/domain/mail.eurospeak.ac.uk) - Mail server host endpoint.
* [insights.eurospeak.ac.uk](https://www.virustotal.com/gui/domain/insights.eurospeak.ac.uk) - Content/analytics subdomain.
* [cpanel.eurospeak.ac.uk](https://www.virustotal.com/gui/domain/cpanel.eurospeak.ac.uk) - Web hosting control panel interface.
* [webdisk.eurospeak.ac.uk](https://www.virustotal.com/gui/domain/webdisk.eurospeak.ac.uk) - WebDisk service access point.
* [test.eurospeak.ac.uk](https://www.virustotal.com/gui/domain/test.eurospeak.ac.uk) - Staging/testing domain.
* [test2.eurospeak.ac.uk](https://www.virustotal.com/gui/domain/test2.eurospeak.ac.uk) - Secondary staging domain.

### Assessed URLs (All 0-Detection Benign Content)
* [https://eurospeak.ac.uk/](https://www.virustotal.com/gui/url/109b4f3ae5646d70ba1f0c5f7b221cebe30a0cb154c3395c6eae02d8f61830a9) *(0/91 malicious)*
* [http://eurospeak.ac.uk/](https://www.virustotal.com/gui/url/58b3a6c9a36401cf615ae991b11ab26c77b16a5820b99fce2e464b83ff653ab5) *(0/96 malicious)*
* [https://eurospeak.ac.uk/about-eurospeak/](https://www.virustotal.com/gui/url/cd1cd5f44f03f4c741633f9747a05d859d710dc81d6c84e0beda689e8f321f77) *(0/94 malicious)*
* [https://eurospeak.ac.uk/about-eurospeak/careers-work-with-us/](https://www.virustotal.com/gui/url/5a27355050791eb7379ad9a217f6f906288fbf7441847db52225a5aa95b7fd4e) *(0/97 malicious)*
* [https://eurospeak.ac.uk/courses/](https://www.virustotal.com/gui/url/5bb783de34c676bf5a2f2481a6103ab7d69784b5f5709a544fc214d2542d08d2) *(0/92 malicious)*
* [https://eurospeak.ac.uk/?page_id=255](https://www.virustotal.com/gui/url/20266b40a17608a9ada84ffa51e44e0fffc4e35380d5a6cb413b948d76ea1e38) *(0/96 malicious)*
* Educational blog posts and resources:
  * [https://eurospeak.ac.uk/navigating-success-common-mistakes-to-avoid-in-the-b1-esol-exam/](https://www.virustotal.com/gui/url/f77223ef26faed047620d407965745c89421b9ca2ca711db8e869bef44db47f2) *(0/97 malicious)*
  * [https://eurospeak.ac.uk/cracking-the-b1-citizenship-test-uk-a-comprehensive-study-plan/](https://www.virustotal.com/gui/url/5136f484adad7051f0da57838f0851b0bb704e1e2eceac837a7886eec3539671) *(0/97 malicious)*
  * [https://eurospeak.ac.uk/blog/demystifying-the-b1-citizenship-and-ilr-exam-format-sections-and-assessment-criteria/](https://www.virustotal.com/gui/url/39d98d23bf3887cd1bd360e2eb76c99853171ad5fc8c31ceec32c08247bb2c6f) *(0/92 malicious)*
  * [https://eurospeak.ac.uk/blog/cambridge-vs-ielts-one-choose/](https://www.virustotal.com/gui/url/3db42d746a5e24a2c811bd2f1d8cda79801804e89e91b856ea3cc5c513f9426f) *(0/91 malicious)*
  * [https://eurospeak.ac.uk/eurospeakblog/2020/02/25/easily-confused-words/](https://www.virustotal.com/gui/url/4cfc069d800baf9eed3eaefa676c2ec203d3b0ba6e2ce080e35b9a512587588e) *(0/84 malicious)*
  * [https://eurospeak.ac.uk/eurospeakblog/2014/05/22/knowledge-english-test-citizenship-settling](https://www.virustotal.com/gui/url/5fbf5d5a024a968c794a587af7ec579a1811510adbae2ca757bc9ce7870db2de) *(0/80 malicious)*
  * [https://eurospeak.ac.uk/eurospeakblog/category/uncategorized/](https://www.virustotal.com/gui/url/68c783d3deefeffc4948b401cc06b7615c6118e81c214bd4c729ac1e56b7607e) *(0/79 malicious)*
  * [https://eurospeak.ac.uk/eurospeakblog/category/southampton/](https://www.virustotal.com/gui/url/643311a07f24ed3e493f1679b1bf52e259e03ed716b0814bece8607eee1d9b6d) *(0/79 malicious)*

### Historical and Active IP Infrastructure
* Active Cloudflare Reverse Proxy CDN: [172.67.197.115](https://www.virustotal.com/gui/ip-address/172.67.197.115), [104.21.82.67](https://www.virustotal.com/gui/ip-address/104.21.82.67) *(Resolved 2025-06-15)*
* Historical Hosting Providers: [132.148.221.182](https://www.virustotal.com/gui/ip-address/132.148.221.182) *(2025-03-30)*, [208.109.56.251](https://www.virustotal.com/gui/ip-address/208.109.56.251) *(2022-05-14)*, [192.124.249.112](https://www.virustotal.com/gui/ip-address/192.124.249.112) *(2021-01-12)*, [107.180.44.139](https://www.virustotal.com/gui/ip-address/107.180.44.139) *(2020-07-12)*.

---

## Target (DOMAIN): [eurospeak.ac.uk](https://www.virustotal.com/gui/domain/eurospeak.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://eurospeak.ac.uk/about-eurospeak/careers-work-with-us/](https://www.virustotal.com/gui/url/5a27355050791eb7379ad9a217f6f906288fbf7441847db52225a5aa95b7fd4e) *(Verdict: 0/97 malicious)*
  - [https://eurospeak.ac.uk/navigating-success-common-mistakes-to-avoid-in-the-b1-esol-exam/](https://www.virustotal.com/gui/url/f77223ef26faed047620d407965745c89421b9ca2ca711db8e869bef44db47f2) *(Verdict: 0/97 malicious)*
  - [https://eurospeak.ac.uk/cracking-the-b1-citizenship-test-uk-a-comprehensive-study-plan/](https://www.virustotal.com/gui/url/5136f484adad7051f0da57838f0851b0bb704e1e2eceac837a7886eec3539671) *(Verdict: 0/97 malicious)*
  - [http://eurospeak.ac.uk/](https://www.virustotal.com/gui/url/58b3a6c9a36401cf615ae991b11ab26c77b16a5820b99fce2e464b83ff653ab5) *(Verdict: 0/96 malicious)*
  - [https://eurospeak.ac.uk/?page_id=255](https://www.virustotal.com/gui/url/20266b40a17608a9ada84ffa51e44e0fffc4e35380d5a6cb413b948d76ea1e38) *(Verdict: 0/96 malicious)*
  - [https://eurospeak.ac.uk/about-eurospeak/](https://www.virustotal.com/gui/url/cd1cd5f44f03f4c741633f9747a05d859d710dc81d6c84e0beda689e8f321f77) *(Verdict: 0/94 malicious)*
  - [https://eurospeak.ac.uk/blog/demystifying-the-b1-citizenship-and-ilr-exam-format-sections-and-assessment-criteria/](https://www.virustotal.com/gui/url/39d98d23bf3887cd1bd360e2eb76c99853171ad5fc8c31ceec32c08247bb2c6f) *(Verdict: 0/92 malicious)*
  - [https://eurospeak.ac.uk/blog/cambridge-vs-ielts-one-choose/](https://www.virustotal.com/gui/url/3db42d746a5e24a2c811bd2f1d8cda79801804e89e91b856ea3cc5c513f9426f) *(Verdict: 0/91 malicious)*
  - [https://eurospeak.ac.uk/](https://www.virustotal.com/gui/url/109b4f3ae5646d70ba1f0c5f7b221cebe30a0cb154c3395c6eae02d8f61830a9) *(Verdict: 0/91 malicious)*
  - [https://eurospeak.ac.uk/courses/](https://www.virustotal.com/gui/url/5bb783de34c676bf5a2f2481a6103ab7d69784b5f5709a544fc214d2542d08d2) *(Verdict: 0/92 malicious)*
  - [https://eurospeak.ac.uk/eurospeakblog/2020/02/25/easily-confused-words/](https://www.virustotal.com/gui/url/4cfc069d800baf9eed3eaefa676c2ec203d3b0ba6e2ce080e35b9a512587588e) *(Verdict: 0/84 malicious)*
  - [https://eurospeak.ac.uk/eurospeakblog/2014/05/22/knowledge-english-test-citizenship-settling](https://www.virustotal.com/gui/url/5fbf5d5a024a968c794a587af7ec579a1811510adbae2ca757bc9ce7870db2de) *(Verdict: 0/80 malicious)*
  - [https://eurospeak.ac.uk/eurospeakblog/category/uncategorized/](https://www.virustotal.com/gui/url/68c783d3deefeffc4948b401cc06b7615c6118e81c214bd4c729ac1e56b7607e) *(Verdict: 0/79 malicious)*
  - [https://eurospeak.ac.uk/eurospeakblog/category/southampton/](https://www.virustotal.com/gui/url/643311a07f24ed3e493f1679b1bf52e259e03ed716b0814bece8607eee1d9b6d) *(Verdict: 0/79 malicious)*
- **IP / Domain Resolutions**:
  - [172.67.197.115](https://www.virustotal.com/gui/ip-address/172.67.197.115) *(Date: 2025-06-15)*
  - [104.21.82.67](https://www.virustotal.com/gui/ip-address/104.21.82.67) *(Date: 2025-06-15)*
  - [132.148.221.182](https://www.virustotal.com/gui/ip-address/132.148.221.182) *(Date: 2025-03-30)*
  - [208.109.56.251](https://www.virustotal.com/gui/ip-address/208.109.56.251) *(Date: 2022-05-14)*
  - [192.124.249.112](https://www.virustotal.com/gui/ip-address/192.124.249.112) *(Date: 2021-01-12)*
  - [107.180.44.139](https://www.virustotal.com/gui/ip-address/107.180.44.139) *(Date: 2020-07-12)*
- **Subdomains**:
  - [insights.eurospeak.ac.uk](https://www.virustotal.com/gui/domain/insights.eurospeak.ac.uk)
  - [eurospeak.ac.uk](https://www.virustotal.com/gui/domain/eurospeak.ac.uk)
  - [mail.eurospeak.ac.uk](https://www.virustotal.com/gui/domain/mail.eurospeak.ac.uk)
  - [cpanel.eurospeak.ac.uk](https://www.virustotal.com/gui/domain/cpanel.eurospeak.ac.uk)
  - [webdisk.eurospeak.ac.uk](https://www.virustotal.com/gui/domain/webdisk.eurospeak.ac.uk)
  - [test2.eurospeak.ac.uk](https://www.virustotal.com/gui/domain/test2.eurospeak.ac.uk)
  - [test.eurospeak.ac.uk](https://www.virustotal.com/gui/domain/test.eurospeak.ac.uk)
  - [www.eurospeak.ac.uk](https://www.virustotal.com/gui/domain/www.eurospeak.ac.uk)
---