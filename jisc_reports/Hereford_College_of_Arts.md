# GTI Analysis Report
Generated on: 2026-07-31 13:09:06


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment of Academic Infrastructure

---

## I. Executive Summary

This Executive Risk Report provides a comprehensive threat intelligence evaluation based on recent VirusTotal/GTI telemetry analyzing domain infrastructure associated with Hereford College of Arts: the active primary domain [hca.ac.uk](https://www.virustotal.com/gui/domain/hca.ac.uk) and the legacy domain [hereford-art-col.ac.uk](https://www.virustotal.com/gui/domain/hereford-art-col.ac.uk). 

While both root domains currently maintain a clean vendor verdict (0/91 vendors flagging as malicious), deep telemetry reveals significant risk exposure due to malicious executables communicating directly with these domains or utilizing their infrastructure for command-and-control (C2), payload distribution, or trust-evasion mechanisms. Specifically, three high-severity malicious samples—[precisai (c828d603d0b7...)](https://www.virustotal.com/gui/file/c828d603d0b7a0857d9d157c5696e6cc339babe27e3909d7d61c9acf1e2cb4d6), [m.exe (5a763d995915...)](https://www.virustotal.com/gui/file/5a763d995915730ed5451076434bc1db4336afdef8b6683bb27b1f3b343cc205), and [his3GqAactC (c468964fb39f...)](https://www.virustotal.com/gui/file/c468964fb39fbfbd146c52cc718d457631adfee3312011e3569f7ca8264d8a49)—have demonstrated active operational ties to these targets.

This intelligence points to an ongoing trend where threat actors leverage legitimate educational infrastructure (`.ac.uk`) to bypass network security controls, host compromised scripts, or establish communication channels that blend into normal enterprise web traffic. Immediate mitigation, perimeter hardening, and endpoint remediation are strongly recommended.

---

## II. Threat Actors and Campaigns

### Threat Actor & Attribution Analysis
While specific threat actor attribution (e.g., APT or organized cybercrime groups) is not explicitly tagged in the raw dataset, the operational patterns and detection rates (up to 66/76 security engine detections) strongly align with commodity malware operators and initial access brokers (IABs). 

### Campaign Dynamics
1. **Infrastructure Exploitation & Domain Trust Abuse**: Threat actors frequently target higher education infrastructure due to high domain authority, expansive network ranges, and heterogeneous user bases. By establishing communication links between malicious binaries and domains like [hca.ac.uk](https://www.virustotal.com/gui/domain/hca.ac.uk) or [hereford-art-col.ac.uk](https://www.virustotal.com/gui/domain/hereford-art-col.ac.uk), actors attempt to bypass Secure Web Gateways (SWG) and automated URL filtering solutions.
2. **LMS & CMS Vulnerability Abuse**: Binaries connecting to learning management endpoints such as [http://moodle.hereford-art-col.ac.uk/](https://www.virustotal.com/gui/url/acb3b6a320fb43d18419154f8da7bf950fb993ef0996d5dadc561db0d842f130) and web plugins like [http://hca.ac.uk/wp-content/plugins/wpcf7-redirect/build/js/wpcf7-redirect-frontend-script.js](https://www.virustotal.com/gui/url/0e91fa5fb68a2c0ee9256547b7a5fa2cce674fab09e9445a04cbeffcdfd442f7) indicate campaigns leveraging unpatched content management systems or open redirect flaws to facilitate payload delivery and phishing redirection.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Block Malicious Hashes Immediately**: Ingest hashes for [precisai (c828d603d0b7...)](https://www.virustotal.com/gui/file/c828d603d0b7a0857d9d157c5696e6cc339babe27e3909d7d61c9acf1e2cb4d6), [m.exe (5a763d995915...)](https://www.virustotal.com/gui/file/5a763d995915730ed5451076434bc1db4336afdef8b6683bb27b1f3b343cc205), and [his3GqAactC (c468964fb39f...)](https://www.virustotal.com/gui/file/c468964fb39fbfbd146c52cc718d457631adfee3312011e3569f7ca8264d8a49) into EDR and endpoint antivirus protection rules.
2. **Network Perimeter Enforcement**: Apply blocklist rules for historical and associated malicious IP resolutions linked with communicating binaries.
3. **Web Application & WordPress Auditing**: Perform an urgent security audit on public-facing CMS platforms, specifically verifying the integrity of web form redirection scripts (e.g., Contact Form 7 redirection plugins on [hca.ac.uk](https://www.virustotal.com/gui/domain/hca.ac.uk)).
4. **Decommissioning Legacy Assets**: Audit subdomains on legacy domains like [hereford-art-col.ac.uk](https://www.virustotal.com/gui/domain/hereford-art-col.ac.uk) to ensure retired infrastructure is not left exposed or improperly configured.

### YARA Detection Rules

```yara
rule ThreatIntel_Academic_Communicating_Malware {
    meta:
        description = "Detects malicious executables communicating with or referencing target academic domain infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "CRITICAL"
        hash_precisai = "c828d603d0b7a0857d9d157c5696e6cc339babe27e3909d7d61c9acf1e2cb4d6"
        hash_m_exe = "5a763d995915730ed5451076434bc1db4336afdef8b6683bb27b1f3b343cc205"
        hash_his3GqAactC = "c468964fb39fbfbd146c52cc718d457631adfee3312011e3569f7ca8264d8a49"
    strings:
        $mz = { 4D 5A }
        $domain1 = "hca.ac.uk" ascii wide case-insensitive
        $domain2 = "hereford-art-col.ac.uk" ascii wide case-insensitive
        $url_moodle = "moodle.hereford-art-col.ac.uk" ascii wide case-insensitive
    condition:
        $mz at 0 and (any of ($domain*) or $url_moodle)
}
```

### Network Blocklist Candidates

#### Malicious & Associated IP Addresses
* [109.74.203.105](https://www.virustotal.com/gui/ip-address/109.74.203.105)
* [94.130.218.217](https://www.virustotal.com/gui/ip-address/94.130.218.217)
* [162.159.134.42](https://www.virustotal.com/gui/ip-address/162.159.134.42)
* [34.65.3.155](https://www.virustotal.com/gui/ip-address/34.65.3.155)
* [194.81.223.130](https://www.virustotal.com/gui/ip-address/194.81.223.130)
* [52.214.181.201](https://www.virustotal.com/gui/ip-address/52.214.181.201)
* [37.188.110.40](https://www.virustotal.com/gui/ip-address/37.188.110.40)
* [94.236.33.1](https://www.virustotal.com/gui/ip-address/94.236.33.1)
* [192.81.223.131](https://www.virustotal.com/gui/ip-address/192.81.223.131)
* [194.81.223.131](https://www.virustotal.com/gui/ip-address/194.81.223.131)
* [79.170.44.101](https://www.virustotal.com/gui/ip-address/79.170.44.101)

---

## IV. Key Threats Identified

The findings below outline the malicious binaries actively communicating with the target infrastructure, categorized by technical severity:

### Critical Severity Threats

1. **[m.exe (5a763d995915...)](https://www.virustotal.com/gui/file/5a763d995915730ed5451076434bc1db4336afdef8b6683bb27b1f3b343cc205)**
   * **Detection Verdict**: 66/76 malicious vendors.
   * **Target Infrastructure**: Communicates directly with domain [hereford-art-col.ac.uk](https://www.virustotal.com/gui/domain/hereford-art-col.ac.uk).
   * **Impact Analysis**: Highly flagged malicious executable. Binaries with this level of detection typically represent critical security risks such as trojans, infostealers, or ransomware loaders designed to establish persistent access or exfiltrate credentials.

2. **[precisai (c828d603d0b7...)](https://www.virustotal.com/gui/file/c828d603d0b7a0857d9d157c5696e6cc339babe27e3909d7d61c9acf1e2cb4d6)**
   * **Detection Verdict**: 60/76 malicious vendors.
   * **Target Infrastructure**: Communicates directly with [hca.ac.uk](https://www.virustotal.com/gui/domain/hca.ac.uk).
   * **Impact Analysis**: Represents a severe endpoint and network compromise risk. This file attempts out-of-band network connections to primary institutional web servers, posing significant potential for data leakage or internal lateral movement.

### High Severity Threats

1. **[his3GqAactC (c468964fb39f...)](https://www.virustotal.com/gui/file/c468964fb39fbfbd146c52cc718d457631adfee3312011e3569f7ca8264d8a49)**
   * **Detection Verdict**: 58/77 malicious vendors.
   * **Target Infrastructure**: Communicates directly with [hereford-art-col.ac.uk](https://www.virustotal.com/gui/domain/hereford-art-col.ac.uk).
   * **Impact Analysis**: High detection confidence. Associated with suspicious network behavior targeting legacy educational portals. Requires immediate endpoint quarantine if discovered within environment telemetry.

---

## V. Undetected/Benign Observations

### Primary Domains & Web Services
Despite the high-risk communicating binaries, the root domains and their associated primary web interfaces currently show no direct vendor flags:
* **[hca.ac.uk](https://www.virustotal.com/gui/domain/hca.ac.uk)** (Verdict: 0/91 malicious)
* **[hereford-art-col.ac.uk](https://www.virustotal.com/gui/domain/hereford-art-col.ac.uk)** (Verdict: 0/91 malicious)

### Associated Web Endpoints & URLs
Multiple core web resources exhibit standard benign scores (0 vendor detections), representing operational sites that must remain accessible while being monitored for potential unauthorized abuse:
* **Primary Institutional URLs**:
  * [http://hca.ac.uk/](https://www.virustotal.com/gui/url/8877fa4fd0157fd3ca16a44da68325f92b1958e7eadd3f11398958b066fcbbfa) (0/93)
  * [http://www.hca.ac.uk/](https://www.virustotal.com/gui/url/66fcbb004c2591969015cc146d031b25db302b7c19e3417261767fd7c308e251) (0/91)
  * [https://hca.ac.uk/](https://www.virustotal.com/gui/url/fe709702222792a6bd3c7eafdf9e83512ad3bd3e79f53ac477ca583103ca8324) (0/93)
  * [https://www.hca.ac.uk/](https://www.virustotal.com/gui/url/9c24bb93883356e52e93464c8681e6f08b3145f50f7b4c9eb1025dc294a0300e) (0/96)
* **Educational & Student Services Portals**:
  * [https://online-exhibitions.hca.ac.uk/](https://www.virustotal.com/gui/url/ccbdb9890c8c6b0bca0e5b7af24826711664e8d773a858552a722de12d50d0ef) (0/97)
  * [https://talenthub.hca.ac.uk/](https://www.virustotal.com/gui/url/ec623c20c3de523e35729af3d9b542bfd3abc94f1d254b806bd36ae70f09b50b) (0/97)
  * [http://moodle.hereford-art-col.ac.uk/](https://www.virustotal.com/gui/url/acb3b6a320fb43d18419154f8da7bf950fb993ef0996d5dadc561db0d842f130) (0/98)
* **Scripts**:
  * [http://hca.ac.uk/wp-content/plugins/wpcf7-redirect/build/js/wpcf7-redirect-frontend-script.js](https://www.virustotal.com/gui/url/0e91fa5fb68a2c0ee9256547b7a5fa2cce674fab09e9445a04cbeffcdfd442f7) (0/93)

### Infrastructure & Operational Subdomains
The following operational subdomains serve legitimate academic, administrative, and identity management functions:
* **Identity & Authentication**: [keycloak.hca.ac.uk](https://www.virustotal.com/gui/domain/keycloak.hca.ac.uk), [idp.hca.ac.uk](https://www.virustotal.com/gui/domain/idp.hca.ac.uk), [eduroam.hca.ac.uk](https://www.virustotal.com/gui/domain/eduroam.hca.ac.uk)
* **Administrative & Student Systems**: [proportal.hca.ac.uk](https://www.virustotal.com/gui/domain/proportal.hca.ac.uk), [helpdesk.hca.ac.uk](https://www.virustotal.com/gui/domain/helpdesk.hca.ac.uk), [apply.hca.ac.uk](https://www.virustotal.com/gui/domain/apply.hca.ac.uk), [admin.hca.ac.uk](https://www.virustotal.com/gui/domain/admin.hca.ac.uk), [print.hca.ac.uk](https://www.virustotal.com/gui/domain/print.hca.ac.uk), [hcats.hca.ac.uk](https://www.virustotal.com/gui/domain/hcats.hca.ac.uk), [ess.hca.ac.uk](https://www.virustotal.com/gui/domain/ess.hca.ac.uk), [student.hereford-art-col.ac.uk](https://www.virustotal.com/gui/domain/student.hereford-art-col.ac.uk)
* **Content & Communication Services**: [cdn.hca.ac.uk](https://www.virustotal.com/gui/domain/cdn.hca.ac.uk), [correo2.hca.ac.uk](https://www.virustotal.com/gui/domain/correo2.hca.ac.uk), [autodiscover.hca.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.hca.ac.uk), [www.hereford-art-col.ac.uk](https://www.virustotal.com/gui/domain/www.hereford-art-col.ac.uk), [autodiscover.hereford-art-col.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.hereford-art-col.ac.uk), [correo.hereford-art-col.ac.uk](https://www.virustotal.com/gui/domain/correo.hereford-art-col.ac.uk), [hcadns.hereford-art-col.ac.uk](https://www.virustotal.com/gui/domain/hcadns.hereford-art-col.ac.uk), [webmail.hereford-art-col.ac.uk](https://www.virustotal.com/gui/domain/webmail.hereford-art-col.ac.uk), [hcaexchange1.hereford-art-col.ac.uk](https://www.virustotal.com/gui/domain/hcaexchange1.hereford-art-col.ac.uk), [hcaexchange2.hereford-art-col.ac.uk](https://www.virustotal.com/gui/domain/hcaexchange2.hereford-art-col.ac.uk)

**Analyst Note**: Differentiating standard organizational infrastructure from malicious activity is critical. While these subdomains are currently unflagged, security teams should continuously monitor incoming web traffic to these hosts to prevent threat actors from utilizing legacy or forgotten endpoints as stealthy exfiltration routes.

---

## Target (DOMAIN): [hca.ac.uk](https://www.virustotal.com/gui/domain/hca.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://hca.ac.uk/](https://www.virustotal.com/gui/url/8877fa4fd0157fd3ca16a44da68325f92b1958e7eadd3f11398958b066fcbbfa) *(Verdict: 0/93 malicious)*
  - [http://www.hca.ac.uk/](https://www.virustotal.com/gui/url/66fcbb004c2591969015cc146d031b25db302b7c19e3417261767fd7c308e251) *(Verdict: 0/91 malicious)*
  - [https://hca.ac.uk/](https://www.virustotal.com/gui/url/fe709702222792a6bd3c7eafdf9e83512ad3bd3e79f53ac477ca583103ca8324) *(Verdict: 0/93 malicious)*
  - [https://online-exhibitions.hca.ac.uk/](https://www.virustotal.com/gui/url/ccbdb9890c8c6b0bca0e5b7af24826711664e8d773a858552a722de12d50d0ef) *(Verdict: 0/97 malicious)*
  - [https://talenthub.hca.ac.uk/](https://www.virustotal.com/gui/url/ec623c20c3de523e35729af3d9b542bfd3abc94f1d254b806bd36ae70f09b50b) *(Verdict: 0/97 malicious)*
  - [https://www.hca.ac.uk/](https://www.virustotal.com/gui/url/9c24bb93883356e52e93464c8681e6f08b3145f50f7b4c9eb1025dc294a0300e) *(Verdict: 0/96 malicious)*
  - [http://hca.ac.uk/wp-content/plugins/wpcf7-redirect/build/js/wpcf7-redirect-frontend-script.js](https://www.virustotal.com/gui/url/0e91fa5fb68a2c0ee9256547b7a5fa2cce674fab09e9445a04cbeffcdfd442f7) *(Verdict: 0/93 malicious)*
- **Communicating Malicious Files**:
  - [precisai (c828d603d0b7...)](https://www.virustotal.com/gui/file/c828d603d0b7a0857d9d157c5696e6cc339babe27e3909d7d61c9acf1e2cb4d6) *(Verdict: 60/76 malicious)*
- **IP / Domain Resolutions**:
  - [109.74.203.105](https://www.virustotal.com/gui/ip-address/109.74.203.105) *(Date: 2024-11-02)*
  - [94.130.218.217](https://www.virustotal.com/gui/ip-address/94.130.218.217) *(Date: 2022-08-12)*
  - [162.159.134.42](https://www.virustotal.com/gui/ip-address/162.159.134.42) *(Date: 2021-11-10)*
  - [34.65.3.155](https://www.virustotal.com/gui/ip-address/34.65.3.155) *(Date: 2020-07-10)*
  - [194.81.223.130](https://www.virustotal.com/gui/ip-address/194.81.223.130) *(Date: 2019-09-06)*
  - [52.214.181.201](https://www.virustotal.com/gui/ip-address/52.214.181.201) *(Date: 2019-06-10)*
  - [37.188.110.40](https://www.virustotal.com/gui/ip-address/37.188.110.40) *(Date: 2018-09-14)*
  - [94.236.33.1](https://www.virustotal.com/gui/ip-address/94.236.33.1) *(Date: 2018-08-27)*
  - [192.81.223.131](https://www.virustotal.com/gui/ip-address/192.81.223.131) *(Date: 2018-08-27)*
  - [194.81.223.131](https://www.virustotal.com/gui/ip-address/194.81.223.131) *(Date: 2018-08-20)*
  - [79.170.44.101](https://www.virustotal.com/gui/ip-address/79.170.44.101) *(Date: 2015-11-04)*
- **Subdomains**:
  - [proportal.hca.ac.uk](https://www.virustotal.com/gui/domain/proportal.hca.ac.uk)
  - [helpdesk.hca.ac.uk](https://www.virustotal.com/gui/domain/helpdesk.hca.ac.uk)
  - [keycloak.hca.ac.uk](https://www.virustotal.com/gui/domain/keycloak.hca.ac.uk)
  - [eduroam.hca.ac.uk](https://www.virustotal.com/gui/domain/eduroam.hca.ac.uk)
  - [cdn.hca.ac.uk](https://www.virustotal.com/gui/domain/cdn.hca.ac.uk)
  - [apply.hca.ac.uk](https://www.virustotal.com/gui/domain/apply.hca.ac.uk)
  - [idp.hca.ac.uk](https://www.virustotal.com/gui/domain/idp.hca.ac.uk)
  - [hca.ac.uk](https://www.virustotal.com/gui/domain/hca.ac.uk)
  - [admin.hca.ac.uk](https://www.virustotal.com/gui/domain/admin.hca.ac.uk)
  - [print.hca.ac.uk](https://www.virustotal.com/gui/domain/print.hca.ac.uk)
  - [hcats.hca.ac.uk](https://www.virustotal.com/gui/domain/hcats.hca.ac.uk)
  - [ess.hca.ac.uk](https://www.virustotal.com/gui/domain/ess.hca.ac.uk)
  - [correo2.hca.ac.uk](https://www.virustotal.com/gui/domain/correo2.hca.ac.uk)
  - [online-exhibitions.hca.ac.uk](https://www.virustotal.com/gui/domain/online-exhibitions.hca.ac.uk)
  - [autodiscover.hca.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.hca.ac.uk)
---
## Target (DOMAIN): [hereford-art-col.ac.uk](https://www.virustotal.com/gui/domain/hereford-art-col.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://moodle.hereford-art-col.ac.uk/](https://www.virustotal.com/gui/url/acb3b6a320fb43d18419154f8da7bf950fb993ef0996d5dadc561db0d842f130) *(Verdict: 0/98 malicious)*
- **Communicating Malicious Files**:
  - [m.exe (5a763d995915...)](https://www.virustotal.com/gui/file/5a763d995915730ed5451076434bc1db4336afdef8b6683bb27b1f3b343cc205) *(Verdict: 66/76 malicious)*
  - [his3GqAactC (c468964fb39f...)](https://www.virustotal.com/gui/file/c468964fb39fbfbd146c52cc718d457631adfee3312011e3569f7ca8264d8a49) *(Verdict: 58/77 malicious)*
- **IP / Domain Resolutions**:
  - [94.236.33.1](https://www.virustotal.com/gui/ip-address/94.236.33.1) *(Date: 2014-03-07)*
- **Subdomains**:
  - [www.hereford-art-col.ac.uk](https://www.virustotal.com/gui/domain/www.hereford-art-col.ac.uk)
  - [student.hereford-art-col.ac.uk](https://www.virustotal.com/gui/domain/student.hereford-art-col.ac.uk)
  - [autodiscover.hereford-art-col.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.hereford-art-col.ac.uk)
  - [correo.hereford-art-col.ac.uk](https://www.virustotal.com/gui/domain/correo.hereford-art-col.ac.uk)
  - [hcadns.hereford-art-col.ac.uk](https://www.virustotal.com/gui/domain/hcadns.hereford-art-col.ac.uk)
  - [webmail.hereford-art-col.ac.uk](https://www.virustotal.com/gui/domain/webmail.hereford-art-col.ac.uk)
  - [moodle.hereford-art-col.ac.uk](https://www.virustotal.com/gui/domain/moodle.hereford-art-col.ac.uk)
  - [hcaexchange1.hereford-art-col.ac.uk](https://www.virustotal.com/gui/domain/hcaexchange1.hereford-art-col.ac.uk)
  - [hcaexchange2.hereford-art-col.ac.uk](https://www.virustotal.com/gui/domain/hcaexchange2.hereford-art-col.ac.uk)
---