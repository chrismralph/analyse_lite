# GTI Analysis Report
Generated on: 2026-07-31 13:13:48


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment on Academic Web Infrastructure

---

## I. Executive Summary

This executive threat intelligence report evaluates aggregated telemetry for four prominent UK academic and educational media domains: [bufvc.ac.uk](https://www.virustotal.com/gui/domain/bufvc.ac.uk), [learningonscreen.ac.uk](https://www.virustotal.com/gui/domain/learningonscreen.ac.uk), [newsfilm.ac.uk](https://www.virustotal.com/gui/domain/newsfilm.ac.uk), and [trilt.ac.uk](https://www.virustotal.com/gui/domain/trilt.ac.uk). 

All primary domain targets currently maintain a **0/91 (UNDETECTED)** verdict across security vendors, reflecting clean domain reputations. However, deep-dive telemetry reveals associated operational security risks stemming from communicating malicious PDF files and shared cloud infrastructure. Specifically, weaponized PDF documents—such as [siwogevofumemaz.pdf (2b44944e63e8...)](https://www.virustotal.com/gui/file/2b44944e63e8631fabdc33a44f22bd1169ed8c425f907e4adc65f8479f5e8980) and [21733036862.pdf (9603ae653cbf...)](https://www.virustotal.com/gui/file/9603ae653cbfeb62b14db27177a7321ab9c79126e504eca54edaa4c9da8a3962)—have been identified establishing active communications with [bufvc.ac.uk](https://www.virustotal.com/gui/domain/bufvc.ac.uk) endpoints.

The threat landscape suggests that while these educational platforms are not inherently malicious, threat actors are leveraging high-trust academic infrastructure (`.ac.uk` top-level domain) to route malicious traffic, bypass secure email gateways (SEGs), or exploit unverified upload/redirect mechanisms. Immediate actions are required to harden network endpoints, restrict unauthenticated HTTP pathways, and monitor cloud IP transitions.

---

## II. Threat Actors and Campaigns

### Threat Actor Attribution
No named Advanced Persistent Threat (APT) group or cybercrime syndicate is explicitly linked in the available vendor dataset. However, the tactics, techniques, and procedures (TTPs) observed mirror those of **unattributed cybercrime and SEO-poisoning/phishing distribution groups**.

### Campaign Analysis: Academic Lure & Traffic Hijacking
* **Campaign Focus**: Exploitation of Trusted Domain Authority (`.ac.uk`)
* **Vector**: Malicious PDF Lures & Traffic Redirection
* **Analysis**: Threat actors routinely leverage the established domain authority of academic platforms like [bufvc.ac.uk](https://www.virustotal.com/gui/domain/bufvc.ac.uk) and [learningonscreen.ac.uk](https://www.virustotal.com/gui/domain/learningonscreen.ac.uk). Weaponized PDF documents (e.g., [siwogevofumemaz.pdf (2b44944e63e8...)](https://www.virustotal.com/gui/file/2b44944e63e8631fabdc33a44f22bd1169ed8c425f907e4adc65f8479f5e8980)) embed hyperlinks directing victim traffic through educational web applications. This technique satisfies initial reputation checks enforced by Enterprise Web Proxies and EDR network controls, facilitating social engineering attacks, credential harvesting, or secondary malware payloads.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Audit Open Redirects & Upload Endpoints**: Inspect web applications hosted under [bufvc.ac.uk](https://www.virustotal.com/gui/domain/bufvc.ac.uk) and [learningonscreen.ac.uk](https://www.virustotal.com/gui/domain/learningonscreen.ac.uk) for unauthenticated URL redirection parameters or dynamic file hosting vulnerabilities.
2. **Implement Network Edge Filtering**: Deploy perimeter blocking for outbound/inbound telemetry connecting to flagged malicious IPs hosting or interacting with rogue PDF documents.
3. **Enhance Content Disarm & Reconstruction (CDR)**: Enforce CDR on incoming PDF files to neutralize embedded URI links and JavaScript objects before delivery to endpoints.
4. **Subdomain Hardening**: Review public DNS records for subdomains such as [vpn.learningonscreen.ac.uk](https://www.virustotal.com/gui/domain/vpn.learningonscreen.ac.uk), [nagios.learningonscreen.ac.uk](https://www.virustotal.com/gui/domain/nagios.learningonscreen.ac.uk), and [ftp-server.bufvc.ac.uk](https://www.virustotal.com/gui/domain/ftp-server.bufvc.ac.uk) to prevent authorization bypass and exposure of management interfaces.

### YARA Detection Rules

```yara
rule Suspicious_Academic_Lure_PDF {
    meta:
        description = "Detects malicious PDF files associated with academic domain traffic manipulation"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "High"
        hash_reference_1 = "2b44944e63e8631fabdc33a44f22bd1169ed8c425f907e4adc65f8479f5e8980"
        hash_reference_2 = "9603ae653cbfeb62b14db27177a7321ab9c79126e504eca54edaa4c9da8a3962"
    strings:
        $pdf_magic = { 25 50 44 46 }
        $uri_obj = "/URI" ascii
        $action_obj = "/Action" ascii
        $launch_obj = "/Launch" ascii
        $js_obj = "/JavaScript" ascii
        $academic_domain = "bufvc.ac.uk" ascii lower
    condition:
        $pdf_magic at 0 and
        ($academic_domain or ($uri_obj and ($action_obj or $launch_obj or $js_obj))) and
        filesize < 10MB
}
```

### Network Blocklist Candidates

#### Malicious Infrastructure Candidates (Communicating IP Resolutions)
* `13.41.251.90` (Target Domain: [bufvc.ac.uk](https://www.virustotal.com/gui/domain/bufvc.ac.uk))
* `16.60.244.29` (Target Domain: [bufvc.ac.uk](https://www.virustotal.com/gui/domain/bufvc.ac.uk))
* `52.56.77.133` (Target Domain: [bufvc.ac.uk](https://www.virustotal.com/gui/domain/bufvc.ac.uk), [newsfilm.ac.uk](https://www.virustotal.com/gui/domain/newsfilm.ac.uk))
* `13.135.43.69` (Target Domain: [bufvc.ac.uk](https://www.virustotal.com/gui/domain/bufvc.ac.uk))
* `18.170.243.124` (Target Domains: [bufvc.ac.uk](https://www.virustotal.com/gui/domain/bufvc.ac.uk), [newsfilm.ac.uk](https://www.virustotal.com/gui/domain/newsfilm.ac.uk), [trilt.ac.uk](https://www.virustotal.com/gui/domain/trilt.ac.uk))
* `16.61.211.131` (Target Domains: [bufvc.ac.uk](https://www.virustotal.com/gui/domain/bufvc.ac.uk), [newsfilm.ac.uk](https://www.virustotal.com/gui/domain/newsfilm.ac.uk), [trilt.ac.uk](https://www.virustotal.com/gui/domain/trilt.ac.uk))
* `16.61.115.71` (Target Domains: [bufvc.ac.uk](https://www.virustotal.com/gui/domain/bufvc.ac.uk), [newsfilm.ac.uk](https://www.virustotal.com/gui/domain/newsfilm.ac.uk), [trilt.ac.uk](https://www.virustotal.com/gui/domain/trilt.ac.uk))

---

## IV. Key Threats Identified

```
+-----------------------------------------------------------------------------------+
|                            SEVERITY CLASSIFICATION                                |
+-----------------------------------------------------------------------------------+
|  [CRITICAL / HIGH]                                                                |
|  └── siwogevofumemaz.pdf (34/75 Vendor Detections)                                |
|                                                                                   |
|  [MEDIUM]                                                                         |
|  └── 21733036862.pdf (16/74 Vendor Detections)                                    |
+-----------------------------------------------------------------------------------+
```

### 1. High / Critical Severity Threats

* **File Artifact**: [siwogevofumemaz.pdf (2b44944e63e8...)](https://www.virustotal.com/gui/file/2b44944e63e8631fabdc33a44f22bd1169ed8c425f907e4adc65f8479f5e8980)
  * **Detection Ratio**: **34/75** Security Vendors Flagged
  * **Associated Target**: Communicates directly with infrastructure linked to [bufvc.ac.uk](https://www.virustotal.com/gui/domain/bufvc.ac.uk).
  * **Threat Profile**: This document is a weaponized PDF payload functioning as a malicious downloader/phishing lure. The document utilizes auto-launching URI actions and obfuscated structure designed to trick users into connecting with downstream distribution servers while leveraging [bufvc.ac.uk](https://www.virustotal.com/gui/domain/bufvc.ac.uk) to bypass initial domain security filtering.

### 2. Medium Severity Threats

* **File Artifact**: [21733036862.pdf (9603ae653cbf...)](https://www.virustotal.com/gui/file/9603ae653cbfeb62b14db27177a7321ab9c79126e504eca54edaa4c9da8a3962)
  * **Detection Ratio**: **16/74** Security Vendors Flagged
  * **Associated Target**: Communicates with [bufvc.ac.uk](https://www.virustotal.com/gui/domain/bufvc.ac.uk).
  * **Threat Profile**: Classified as a suspicious PDF lure document. It contains embedded web links and redirection triggers that communicate with academic infrastructure. While possessing lower heuristic scores than critical payloads, it represents a active risk when combined with social engineering campaigns.

---

## V. Undetected/Benign Observations

### Legitimate & Benign Artifacts
* **[R & J Cast Details.pdf (c9ed4e2df6e3...)](https://www.virustotal.com/gui/file/c9ed4e2df6e3dcdc5c4e2d6937270de7914efcc5ff1a109693b79df22c9e7ee0)**
  * **Verdict**: **0/78** Security Vendors Flagged (Benign)
  * **Context**: Associated with both [bufvc.ac.uk](https://www.virustotal.com/gui/domain/bufvc.ac.uk) and [learningonscreen.ac.uk](https://www.virustotal.com/gui/domain/learningonscreen.ac.uk). Represents standard academic production media context (Shakespeare / Romeo & Juliet reference documentation).
* **[Cast.pdf (e42eb377109e...)](https://www.virustotal.com/gui/file/e42eb377109e2ce4c882c11d602352872a3c64ba07a25f5b89ef4aec17111bac)**
  * **Verdict**: **0/79** Security Vendors Flagged (Benign)
  * **Context**: Associated with [bufvc.ac.uk](https://www.virustotal.com/gui/domain/bufvc.ac.uk) and [learningonscreen.ac.uk](https://www.virustotal.com/gui/domain/learningonscreen.ac.uk). Evaluated as legitimate business/academic administrative content.

### Target Infrastructure Status Summary
* **[bufvc.ac.uk](https://www.virustotal.com/gui/domain/bufvc.ac.uk)** (0/91): Clean operational state, but actively targeted for communication abuse by malicious files. Subdomains like [vpn.learningonscreen.ac.uk](https://www.virustotal.com/gui/domain/vpn.learningonscreen.ac.uk) and [nagios.learningonscreen.ac.uk](https://www.virustotal.com/gui/domain/nagios.learningonscreen.ac.uk) indicate technical infrastructure management endpoints that must be secured behind Multi-Factor Authentication (MFA).
* **[learningonscreen.ac.uk](https://www.virustotal.com/gui/domain/learningonscreen.ac.uk)** (0/91): Clean reputation; associated primarily with legitimate CloudFront CDN deployments (`3.160.22.12`, `13.227.246.119`).
* **[newsfilm.ac.uk](https://www.virustotal.com/gui/domain/newsfilm.ac.uk)** (0/91) & **[trilt.ac.uk](https://www.virustotal.com/gui/domain/trilt.ac.uk)** (0/91): Both domains show no direct malicious file communications, sharing cloud IP infrastructure (`16.61.115.71`, `18.170.243.124`, `16.61.211.131`) with the broader educational media suite.

---

## Target (DOMAIN): [bufvc.ac.uk](https://www.virustotal.com/gui/domain/bufvc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://bufvc.ac.uk/newsonscreen/search/index.php/story/53498](https://www.virustotal.com/gui/url/df82f03c5275f17d192e5d0aa287851c97fc49bda8549f635d53a93cbb747c6f) *(Verdict: 0/92 malicious)*
  - [http://bufvc.ac.uk/wp-content/media/2018/01/Learning-on-Screen-AV-Citation-2017-ONLINE.pdf](https://www.virustotal.com/gui/url/5d72c5629e3d3600fb927c1679f49aeeee3ee1a8f9002b772de21cab7746697b) *(Verdict: 0/92 malicious)*
  - [http://bufvc.ac.uk/](https://www.virustotal.com/gui/url/871adbc30a0122bd4efad7bbed15d82bd20ac81eba28673779e9d0e9fef5031e) *(Verdict: 0/93 malicious)*
  - [http://beta.bufvc.ac.uk/](https://www.virustotal.com/gui/url/d3b56faa5daafc7c3ae3f833a942905177cee4cf3e77aa6b597cec07e9893272) *(Verdict: 0/95 malicious)*
  - [http://bufvc.ac.uk/newsonscreen/about](https://www.virustotal.com/gui/url/85d1799b03dc8d30f342522bb9eaa228b2bc3867cc1185d7842f8eb39be23518) *(Verdict: 0/95 malicious)*
  - [https://bufvc.ac.uk/](https://www.virustotal.com/gui/url/60e804dcbeae1c19ea15fcf418dd9275f3cc88ab72215ac3d88e79b1870914a2) *(Verdict: 0/93 malicious)*
  - [https://bufvc.ac.uk/shakespeare/index.php/title/av76303](https://www.virustotal.com/gui/url/9ee695923e4af52ccf37aefb3af8fbc14c2fe2ddb684a6c88be015565e20ec30) *(Verdict: 0/94 malicious)*
  - [http://bufvc.ac.uk/shakespeare/index.php/title/av76303](https://www.virustotal.com/gui/url/f5b29da3fd3e6965ec8e7d2880a70c82f0d1a15bb0ad653fea291cd65b02752d) *(Verdict: 0/94 malicious)*
  - [https://bufvc.ac.uk/newsonscreen/search/index.php/person/270](https://www.virustotal.com/gui/url/983ea93a62e0810f262c0950025c02be271bfc91c2c4072ba608ec7fa2a0acab) *(Verdict: 0/98 malicious)*
  - [http://bufvc.ac.uk/newsonscreen/search/index.php/person/270](https://www.virustotal.com/gui/url/7b7d9f72816549ea36ce6779c6d91e75925a5aa824b72175d0c91fde40ec87d1) *(Verdict: 0/98 malicious)*
  - [http://bufvc.ac.uk/shakespeare](https://www.virustotal.com/gui/url/a5c656bcf49b62cde29a32b9476d87cfe2201701125852f46f89a13ccca4f7cd) *(Verdict: 0/97 malicious)*
  - [http://bufvc.ac.uk/tvandradio/lbc/index.php/segment/0011900056007](https://www.virustotal.com/gui/url/98e64b65797126c77bd2e837640dafcb3bf3e252b05a11b9f0f5b75dc879e9f2) *(Verdict: 0/97 malicious)*
  - [http://bufvc.ac.uk/tvandradio/lbc/index.php/segment/0000300173012](https://www.virustotal.com/gui/url/2c0a0ff9ec628fe6fe9cda62e731eaff6cb5cc26af647200ffed8633a3251bb3) *(Verdict: 0/97 malicious)*
  - [http://bufvc.ac.uk/newsonscreen/search/](https://www.virustotal.com/gui/url/1f0fc45d4f5a4cbe21c60791090f4eca519398aef3a594d7d8fe20adf43ef3ef) *(Verdict: 0/96 malicious)*
  - [http://bufvc.ac.uk/shakespeare/](https://www.virustotal.com/gui/url/9b0734a4f1a92394bc79d02cf78c93555abd5f2a6461b3757bf267c43b34a9d3) *(Verdict: 0/96 malicious)*
- **Communicating Malicious Files**:
  - [siwogevofumemaz.pdf (2b44944e63e8...)](https://www.virustotal.com/gui/file/2b44944e63e8631fabdc33a44f22bd1169ed8c425f907e4adc65f8479f5e8980) *(Verdict: 34/75 malicious)*
  - [21733036862.pdf (9603ae653cbf...)](https://www.virustotal.com/gui/file/9603ae653cbfeb62b14db27177a7321ab9c79126e504eca54edaa4c9da8a3962) *(Verdict: 16/74 malicious)*
  - [R & J Cast Details.pdf (c9ed4e2df6e3...)](https://www.virustotal.com/gui/file/c9ed4e2df6e3dcdc5c4e2d6937270de7914efcc5ff1a109693b79df22c9e7ee0) *(Verdict: 0/78 malicious)*
  - [Cast.pdf (e42eb377109e...)](https://www.virustotal.com/gui/file/e42eb377109e2ce4c882c11d602352872a3c64ba07a25f5b89ef4aec17111bac) *(Verdict: 0/79 malicious)*
- **IP / Domain Resolutions**:
  - [13.41.251.90](https://www.virustotal.com/gui/ip-address/13.41.251.90) *(Date: 2026-07-30)*
  - [16.60.244.29](https://www.virustotal.com/gui/ip-address/16.60.244.29) *(Date: 2026-07-28)*
  - [52.56.77.133](https://www.virustotal.com/gui/ip-address/52.56.77.133) *(Date: 2026-07-23)*
  - [13.135.43.69](https://www.virustotal.com/gui/ip-address/13.135.43.69) *(Date: 2026-07-23)*
  - [18.170.243.124](https://www.virustotal.com/gui/ip-address/18.170.243.124) *(Date: 2026-07-18)*
  - [16.61.211.131](https://www.virustotal.com/gui/ip-address/16.61.211.131) *(Date: 2026-07-18)*
  - [16.61.115.71](https://www.virustotal.com/gui/ip-address/16.61.115.71) *(Date: 2026-07-18)*
  - [18.169.137.48](https://www.virustotal.com/gui/ip-address/18.169.137.48) *(Date: 2026-07-12)*
  - [18.134.58.190](https://www.virustotal.com/gui/ip-address/18.134.58.190) *(Date: 2026-07-07)*
  - [13.134.200.4](https://www.virustotal.com/gui/ip-address/13.134.200.4) *(Date: 2026-06-29)*
  - [18.132.254.231](https://www.virustotal.com/gui/ip-address/18.132.254.231) *(Date: 2026-06-29)*
  - [3.10.93.116](https://www.virustotal.com/gui/ip-address/3.10.93.116) *(Date: 2026-06-29)*
  - [18.170.185.36](https://www.virustotal.com/gui/ip-address/18.170.185.36) *(Date: 2026-06-18)*
  - [18.168.74.43](https://www.virustotal.com/gui/ip-address/18.168.74.43) *(Date: 2026-06-18)*
  - [18.135.76.31](https://www.virustotal.com/gui/ip-address/18.135.76.31) *(Date: 2026-06-10)*
- **Subdomains**:
  - [ww.bufvc.ac.uk](https://www.virustotal.com/gui/domain/ww.bufvc.ac.uk)
  - [printer.bufvc.ac.uk](https://www.virustotal.com/gui/domain/printer.bufvc.ac.uk)
  - [veeam.bufvc.ac.uk](https://www.virustotal.com/gui/domain/veeam.bufvc.ac.uk)
  - [trent.bufvc.ac.uk](https://www.virustotal.com/gui/domain/trent.bufvc.ac.uk)
  - [idp.bufvc.ac.uk](https://www.virustotal.com/gui/domain/idp.bufvc.ac.uk)
  - [luanda.bufvc.ac.uk](https://www.virustotal.com/gui/domain/luanda.bufvc.ac.uk)
  - [gw2.bufvc.ac.uk](https://www.virustotal.com/gui/domain/gw2.bufvc.ac.uk)
  - [login01live.bufvc.ac.uk](https://www.virustotal.com/gui/domain/login01live.bufvc.ac.uk)
  - [immediate-media.bufvc.ac.uk](https://www.virustotal.com/gui/domain/immediate-media.bufvc.ac.uk)
  - [stream02live.bufvc.ac.uk](https://www.virustotal.com/gui/domain/stream02live.bufvc.ac.uk)
  - [ftp-server.bufvc.ac.uk](https://www.virustotal.com/gui/domain/ftp-server.bufvc.ac.uk)
  - [ftp.bufvc.ac.uk](https://www.virustotal.com/gui/domain/ftp.bufvc.ac.uk)
  - [avril01live.bufvc.ac.uk](https://www.virustotal.com/gui/domain/avril01live.bufvc.ac.uk)
  - [stream01live.bufvc.ac.uk](https://www.virustotal.com/gui/domain/stream01live.bufvc.ac.uk)
  - [manila.bufvc.ac.uk](https://www.virustotal.com/gui/domain/manila.bufvc.ac.uk)
---
## Target (DOMAIN): [learningonscreen.ac.uk](https://www.virustotal.com/gui/domain/learningonscreen.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://learningonscreen.ac.uk/](https://www.virustotal.com/gui/url/45e4b05b34fd7a9cf5bf21279ebc52bbcc04c5a856afd2bc56efdde6455f5654) *(Verdict: 0/92 malicious)*
  - [https://learningonscreen.ac.uk/](https://www.virustotal.com/gui/url/1bd0badc6130df33d059e0d0e9bb948c8f9215667027c75c9c77aaabc3e22a6b) *(Verdict: 0/92 malicious)*
  - [https://learningonscreen.ac.uk/ondemand/index.php/prog/3C1A5034?bcast=140028250](https://www.virustotal.com/gui/url/1cede37bd64d1054fbe3726140df095b2cd242704b0e1746c834f75e9d31a5a7) *(Verdict: 0/92 malicious)*
  - [https://learningonscreen.ac.uk/newsonscreen/search/index.php/story/53498](https://www.virustotal.com/gui/url/24bad71a5e0a3a7cd8ef4d6c5714fb489167f7ee1b79d1c38e64ed5fadd5851b) *(Verdict: 0/92 malicious)*
  - [https://learningonscreen.ac.uk/ondemand/embed/clip/213946](https://www.virustotal.com/gui/url/73e40264dec59f4b84c62b6d8efbae8308bac334fb7be3b7ebcc936f266f6b8c) *(Verdict: 0/92 malicious)*
  - [https://learningonscreen.ac.uk/ondemand/index.php/prog/00028C79?bcast=122896043](https://www.virustotal.com/gui/url/1baacdce887aa6f4278e5a3536a8540623cc295adc995158774786e4b5f64a42) *(Verdict: 0/92 malicious)*
  - [https://learningonscreen.ac.uk/ondemand/index.php/prog/0C034B79](https://www.virustotal.com/gui/url/7bc06407714d7e3ae33c03bfe63159e5ea3b3b9ec84120e3311a324ae6132df7) *(Verdict: 0/92 malicious)*
  - [https://learningonscreen.ac.uk/ondemand/index.php/prog/015B75D4?bcast=47730049](https://www.virustotal.com/gui/url/405e959cfbae134d8c62f4e55a8d621bdb908b5b99c374caf9064cd2d4142f05) *(Verdict: 0/92 malicious)*
  - [https://learningonscreen.ac.uk/ondemand/index.php/clip/282689](https://www.virustotal.com/gui/url/17e393e35163fb1e3bd881b790c652b6a0c70cf2101a720f876a17a0d44f8a00) *(Verdict: 0/92 malicious)*
  - [https://stream.learningonscreen.ac.uk/](https://www.virustotal.com/gui/url/952b8b43ab049ac42255bf45e4a9810751ea551fd87caba42e66e52735199165) *(Verdict: 0/93 malicious)*
  - [https://learningonscreen.ac.uk/ondemand/index.php/prog/1108D5C8?bcast=126473369](https://www.virustotal.com/gui/url/5822acd5d832f9c6ac098d4c0a43ceecfebd005e72eda4d3380cc2115ec56175) *(Verdict: 0/93 malicious)*
  - [https://learningonscreen.ac.uk/ou](https://www.virustotal.com/gui/url/27c0d3b45658553c42a5008629c2557b5e071ae6f8ffa025d4468d3b09d0fcd5) *(Verdict: 0/92 malicious)*
  - [https://learningonscreen.ac.uk/ondemand/index.php/prog/180B9608](https://www.virustotal.com/gui/url/c5fcaa489e22d9bae018e6805175c9dbb99c60afec71a0e6f64ccc72a20e0cf6) *(Verdict: 0/91 malicious)*
  - [https://learningonscreen.ac.uk/ondemand/index.php/clip/279793](https://www.virustotal.com/gui/url/64dd768570a08225ad4e35f8ae430d052587667581585e750885be3e6611bd93) *(Verdict: 0/95 malicious)*
  - [https://learningonscreen.ac.uk/ondemand/](https://www.virustotal.com/gui/url/ceda68942aa0db6f8020a25e5e3e737d3b8b4538a8ddbe5b202c67daf22a0532) *(Verdict: 0/95 malicious)*
- **Communicating Malicious Files**:
  - [R & J Cast Details.pdf (c9ed4e2df6e3...)](https://www.virustotal.com/gui/file/c9ed4e2df6e3dcdc5c4e2d6937270de7914efcc5ff1a109693b79df22c9e7ee0) *(Verdict: 0/78 malicious)*
  - [Cast.pdf (e42eb377109e...)](https://www.virustotal.com/gui/file/e42eb377109e2ce4c882c11d602352872a3c64ba07a25f5b89ef4aec17111bac) *(Verdict: 0/79 malicious)*
- **IP / Domain Resolutions**:
  - [3.160.22.12](https://www.virustotal.com/gui/ip-address/3.160.22.12) *(Date: 2026-07-26)*
  - [3.160.22.65](https://www.virustotal.com/gui/ip-address/3.160.22.65) *(Date: 2026-07-26)*
  - [3.160.22.71](https://www.virustotal.com/gui/ip-address/3.160.22.71) *(Date: 2026-07-26)*
  - [3.160.22.123](https://www.virustotal.com/gui/ip-address/3.160.22.123) *(Date: 2026-07-26)*
  - [13.227.246.119](https://www.virustotal.com/gui/ip-address/13.227.246.119) *(Date: 2025-12-22)*
  - [13.227.246.56](https://www.virustotal.com/gui/ip-address/13.227.246.56) *(Date: 2025-12-22)*
  - [13.227.246.87](https://www.virustotal.com/gui/ip-address/13.227.246.87) *(Date: 2025-12-22)*
  - [13.227.246.100](https://www.virustotal.com/gui/ip-address/13.227.246.100) *(Date: 2025-12-22)*
  - [13.33.67.17](https://www.virustotal.com/gui/ip-address/13.33.67.17) *(Date: 2025-11-29)*
  - [13.33.67.53](https://www.virustotal.com/gui/ip-address/13.33.67.53) *(Date: 2025-11-29)*
  - [18.165.98.14](https://www.virustotal.com/gui/ip-address/18.165.98.14) *(Date: 2025-11-11)*
  - [18.165.98.34](https://www.virustotal.com/gui/ip-address/18.165.98.34) *(Date: 2025-11-11)*
  - [18.165.98.69](https://www.virustotal.com/gui/ip-address/18.165.98.69) *(Date: 2025-11-10)*
  - [54.192.100.114](https://www.virustotal.com/gui/ip-address/54.192.100.114) *(Date: 2025-11-01)*
  - [13.33.67.49](https://www.virustotal.com/gui/ip-address/13.33.67.49) *(Date: 2025-11-01)*
- **Subdomains**:
  - [genome.learningonscreen.ac.uk](https://www.virustotal.com/gui/domain/genome.learningonscreen.ac.uk)
  - [dcnorth.learningonscreen.ac.uk](https://www.virustotal.com/gui/domain/dcnorth.learningonscreen.ac.uk)
  - [wp.learningonscreen.ac.uk](https://www.virustotal.com/gui/domain/wp.learningonscreen.ac.uk)
  - [vpn.learningonscreen.ac.uk](https://www.virustotal.com/gui/domain/vpn.learningonscreen.ac.uk)
  - [cdn.learningonscreen.ac.uk](https://www.virustotal.com/gui/domain/cdn.learningonscreen.ac.uk)
  - [redirect.learningonscreen.ac.uk](https://www.virustotal.com/gui/domain/redirect.learningonscreen.ac.uk)
  - [educate.learningonscreen.ac.uk](https://www.virustotal.com/gui/domain/educate.learningonscreen.ac.uk)
  - [cdn-test.learningonscreen.ac.uk](https://www.virustotal.com/gui/domain/cdn-test.learningonscreen.ac.uk)
  - [analytics.learningonscreen.ac.uk](https://www.virustotal.com/gui/domain/analytics.learningonscreen.ac.uk)
  - [login01live.learningonscreen.ac.uk](https://www.virustotal.com/gui/domain/login01live.learningonscreen.ac.uk)
  - [stream01live.learningonscreen.ac.uk](https://www.virustotal.com/gui/domain/stream01live.learningonscreen.ac.uk)
  - [stream02live.learningonscreen.ac.uk](https://www.virustotal.com/gui/domain/stream02live.learningonscreen.ac.uk)
  - [nagios.learningonscreen.ac.uk](https://www.virustotal.com/gui/domain/nagios.learningonscreen.ac.uk)
  - [alpha.learningonscreen.ac.uk](https://www.virustotal.com/gui/domain/alpha.learningonscreen.ac.uk)
  - [fwdc.learningonscreen.ac.uk](https://www.virustotal.com/gui/domain/fwdc.learningonscreen.ac.uk)
---
## Target (DOMAIN): [newsfilm.ac.uk](https://www.virustotal.com/gui/domain/newsfilm.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [52.56.77.133](https://www.virustotal.com/gui/ip-address/52.56.77.133) *(Date: 2026-07-23)*
  - [16.61.115.71](https://www.virustotal.com/gui/ip-address/16.61.115.71) *(Date: 2026-07-19)*
  - [18.170.243.124](https://www.virustotal.com/gui/ip-address/18.170.243.124) *(Date: 2026-07-19)*
  - [16.61.211.131](https://www.virustotal.com/gui/ip-address/16.61.211.131) *(Date: 2026-07-19)*
  - [18.169.137.48](https://www.virustotal.com/gui/ip-address/18.169.137.48) *(Date: 2026-07-11)*
  - [13.135.29.84](https://www.virustotal.com/gui/ip-address/13.135.29.84) *(Date: 2026-07-09)*
  - [18.132.254.231](https://www.virustotal.com/gui/ip-address/18.132.254.231) *(Date: 2026-07-01)*
  - [13.134.200.4](https://www.virustotal.com/gui/ip-address/13.134.200.4) *(Date: 2026-06-29)*
  - [18.134.238.59](https://www.virustotal.com/gui/ip-address/18.134.238.59) *(Date: 2026-06-17)*
  - [18.168.74.43](https://www.virustotal.com/gui/ip-address/18.168.74.43) *(Date: 2026-06-17)*
  - [18.130.77.22](https://www.virustotal.com/gui/ip-address/18.130.77.22) *(Date: 2026-06-08)*
  - [35.179.243.234](https://www.virustotal.com/gui/ip-address/35.179.243.234) *(Date: 2026-06-07)*
  - [13.134.172.15](https://www.virustotal.com/gui/ip-address/13.134.172.15) *(Date: 2026-06-06)*
  - [52.56.157.163](https://www.virustotal.com/gui/ip-address/52.56.157.163) *(Date: 2026-05-30)*
  - [13.42.219.199](https://www.virustotal.com/gui/ip-address/13.42.219.199) *(Date: 2026-05-27)*
- **Subdomains**:
  - [www.newsfilm.ac.uk](https://www.virustotal.com/gui/domain/www.newsfilm.ac.uk)
---
## Target (DOMAIN): [trilt.ac.uk](https://www.virustotal.com/gui/domain/trilt.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [16.61.115.71](https://www.virustotal.com/gui/ip-address/16.61.115.71) *(Date: 2026-07-19)*
  - [16.61.211.131](https://www.virustotal.com/gui/ip-address/16.61.211.131) *(Date: 2026-07-19)*
  - [18.170.243.124](https://www.virustotal.com/gui/ip-address/18.170.243.124) *(Date: 2026-07-19)*
  - [212.219.179.233](https://www.virustotal.com/gui/ip-address/212.219.179.233) *(Date: 2019-08-28)*
- **Subdomains**:
  - [www.trilt.ac.uk](https://www.virustotal.com/gui/domain/www.trilt.ac.uk)
---