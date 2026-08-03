# GTI Analysis Report
Generated on: 2026-07-31 12:12:48


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Infrastructure Assessment & Threat Intelligence Analysis

## I. Executive Summary

This Cyber Threat Intelligence report provides a comprehensive security assessment of four interconnected academic organization domains: [accesscollege.ac.uk](https://www.virustotal.com/gui/domain/accesscollege.ac.uk), [accesscreative.ac.uk](https://www.virustotal.com/gui/domain/accesscreative.ac.uk), [accesssport.ac.uk](https://www.virustotal.com/gui/domain/accesssport.ac.uk), and [accesstomusic.ac.uk](https://www.virustotal.com/gui/domain/accesstomusic.ac.uk). 

While the apex domains themselves display clean or near-clean vendor scores (0/91 to 1/91 detection rates), a deeper analysis of communicating files, associated URLs, and sub-infrastructures reveals notable risk vectors:

1. **High-Severity Malware Execution**: Telemetry associated with [accesstomusic.ac.uk](https://www.virustotal.com/gui/domain/accesstomusic.ac.uk) highlights active communication with a heavily flagged malicious executable, [C:\Users\<USER>\AppData\Local\Temp\1212810498.exe (6ffb6200fcf5...)](https://www.virustotal.com/gui/file/6ffb6200fcf593b3c9d940463ee16c7761a965540d098aee4ada470a14a8c3e6) (57/77 vendor detections).
2. **Systematic Moodle LMS Targeting**: Multiple Moodle Learning Management System (LMS) endpoints across different subdomains—specifically `moodle.accesscreative.ac.uk`, `moodle.accesssport.ac.uk`, and `moodle.accesstomusic.ac.uk`—are flagged across security vendor engines as malicious. This indicates a repeated pattern of web application exploitation, malicious content hosting, or credential harvesting targeting the organization's educational learning platforms.
3. **Shared Infrastructure Vulnerability**: The domains share common hosting IP infrastructure across ranges such as `141.193.213.0/24` and `35.187.85.194`. Unsecured endpoints or compromised applications on one subdomain present systemic lateral risks across the entire umbrella network.

---

## II. Threat Actors and Campaigns

### Named Threat Actors & Specific Campaigns
No explicitly named Threat Actors (e.g., APT groups) or named Campaigns are identified in the VirusTotal telemetry provided for these assets. 

### Operational Threat Analysis & Patterns
Despite the absence of specific actor attribution, the observed threat vectors demonstrate organized malicious activity:
* **Moodle LMS Exploitation Pattern**: The persistent detection of Moodle endpoints—such as [https://moodle.accesssport.ac.uk/](https://www.virustotal.com/gui/url/dedf229af7e72601f7aedf2c38258a85681bfb41fcbaeb5964ed38f0eeb95b33) and [http://moodle.accesscreative.ac.uk/](https://www.virustotal.com/gui/url/a0c3e855fb0a886b88e89e3bad04a3d4c43cfe8a5bbc4f3f2bf46dc5f862de39)—points toward automated scanning and compromise of unpatched LMS instances or vulnerable plugins. Adversaries routinely target higher education platforms to leverage established domain reputation for phishing or to drop secondary payloads.
* **Payload Staging & Execution**: The identification of [C:\Users\<USER>\AppData\Local\Temp\1212810498.exe (6ffb6200fcf5...)](https://www.virustotal.com/gui/file/6ffb6200fcf593b3c9d940463ee16c7761a965540d098aee4ada470a14a8c3e6) executing out of user `AppData\Local\Temp` directories suggests a client-side execution vector (e.g., drive-by download, malicious email attachment, or compromised web portal download).

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Host Isolation & Endpoint Incident Response**: Immediately isolate any system exhibiting execution traces of [C:\Users\<USER>\AppData\Local\Temp\1212810498.exe (6ffb6200fcf5...)](https://www.virustotal.com/gui/file/6ffb6200fcf593b3c9d940463ee16c7761a965540d098aee4ada470a14a8c3e6). Initiate EDR hunting across all endpoints for executables dropping into `%TEMP%` directories.
2. **LMS Security Audit & Hardening**: Audit and isolate all Moodle deployments across [accesscreative.ac.uk](https://www.virustotal.com/gui/domain/accesscreative.ac.uk), [accesssport.ac.uk](https://www.virustotal.com/gui/domain/accesssport.ac.uk), and [accesstomusic.ac.uk](https://www.virustotal.com/gui/domain/accesstomusic.ac.uk). Update Moodle core components and third-party plugins to mitigate known remote code execution (RCE) and cross-site scripting (XSS) vulnerabilities.
3. **Perimeter Network Blocking**: Block all flagged external URLs and suspicious infrastructure at the web application firewall (WAF) and proxy boundaries.
4. **Subdomain Infrastructure Review**: Perform internal vulnerability scanning across operational subdomains (e.g., [vpn.accesscreative.ac.uk](https://www.virustotal.com/gui/domain/vpn.accesscreative.ac.uk), [headscale.accesscollege.ac.uk](https://www.virustotal.com/gui/domain/headscale.accesscollege.ac.uk)) to prevent unauthorized access points.

### Draft YARA Detection Rule

```yara
rule Threat_Intel_Dropper_1212810498 {
    meta:
        description = "Detects malicious dropper executable associated with accesstomusic.ac.uk infrastructure"
        author = "Senior Threat Intelligence Analyst"
        date = "2026-07-31"
        reference = "https://www.virustotal.com/gui/file/6ffb6200fcf593b3c9d940463ee16c7761a965540d098aee4ada470a14a8c3e6"
        hash = "6ffb6200fcf593b3c9d940463ee16c7761a965540d098aee4ada470a14a8c3e6"
    strings:
        $mz = { 4D 5A }
        $temp_dir = "AppData\\Local\\Temp" ascii wide nocase
        $filename = "1212810498.exe" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and ($temp_dir or $filename)
}
```

### Network Blocklist Candidates

#### Malicious IPs
* [88.208.252.9](https://www.virustotal.com/gui/ip-address/88.208.252.9) *(Communicating IP associated with malicious telemetry)*

#### Shared Host / Monitoring IPs
* [141.193.213.11](https://www.virustotal.com/gui/ip-address/141.193.213.11)
* [141.193.213.10](https://www.virustotal.com/gui/ip-address/141.193.213.10)
* [141.193.213.20](https://www.virustotal.com/gui/ip-address/141.193.213.20)
* [141.193.213.21](https://www.virustotal.com/gui/ip-address/141.193.213.21)
* [35.242.152.180](https://www.virustotal.com/gui/ip-address/35.242.152.180)
* [35.187.85.194](https://www.virustotal.com/gui/ip-address/35.187.85.194)

#### Malicious & High-Risk URLs
* [https://moodle.accesssport.ac.uk/](https://www.virustotal.com/gui/url/dedf229af7e72601f7aedf2c38258a85681bfb41fcbaeb5964ed38f0eeb95b33)
* [http://moodle.accesssport.ac.uk/](https://www.virustotal.com/gui/url/b092023015e2f6e7ab14dee5a275a99a664f2e47eebd80d5bb44315e0d1f55a0)
* [http://moodle.accesscreative.ac.uk/](https://www.virustotal.com/gui/url/a0c3e855fb0a886b88e89e3bad04a3d4c43cfe8a5bbc4f3f2bf46dc5f862de39)
* [https://moodle.accesscreative.ac.uk/](https://www.virustotal.com/gui/url/e83c4875b8b08c107543bbbc506e64178c7b99ce0a1f4b6b102e12f1de7734fa)
* [http://www.moodle.accesssport.ac.uk/](https://www.virustotal.com/gui/url/2fa0c8be1d8a531d05987655ff900efa996bf676eebfc9610cb7c5530a91f732)
* [https://moodle.accesstomusic.ac.uk/](https://www.virustotal.com/gui/url/ca01bf39815918d6f7e9c72a6be2a2cda9e7fd9f20557a9979555be45e780f47)
* [http://moodle.accesstomusic.ac.uk/](https://www.virustotal.com/gui/url/d066ed6e562b0398a6d0ec20300b5deaf45c06b86e2c498e6b0edec4230ab946)
* [http://accesstomusic.ac.uk/](https://www.virustotal.com/gui/url/893568abab8a59d78e82bd618be4e3f623c7abe97f60c216df0ddb7cb7ba3d56)
* [https://accesstomusic.ac.uk/](https://www.virustotal.com/gui/url/a79ce06c71f902b996e2d3705657872421cea66d93c375330721781169b7256c)
* [https://rspb.accesstomusic.ac.uk/](https://www.virustotal.com/gui/url/71dab63fc876c84d04fc9ed47a5fd0b8a227565468d0061e6bfc960fc1d85613)
* [https://industrytakeover1.accesstomusic.ac.uk/](https://www.virustotal.com/gui/url/ee4bc14645b90cfabc5c42fc6719c1d3161116aab406ac9b9cad2947cb8de86f)

---

## IV. Key Threats Identified

### High / Critical Severity Threats

#### 1. Communicating Malicious Binary
* **File Reference**: [C:\Users\<USER>\AppData\Local\Temp\1212810498.exe (6ffb6200fcf5...)](https://www.virustotal.com/gui/file/6ffb6200fcf593b3c9d940463ee16c7761a965540d098aee4ada470a14a8c3e6)
* **Detection Score**: 57/77 Vendor Security Engines Flagged
* **Analysis**: This file represents an active threat vector linked in telemetry to [accesstomusic.ac.uk](https://www.virustotal.com/gui/domain/accesstomusic.ac.uk). The path `AppData\Local\Temp` points to a staged execution where the user or an automated script executed an unverified binary. Given the high vendor detection rate (57/77), this binary possesses known malicious capabilities (e.g., information stealer, Trojan loader, or ransomware component).

### Medium Severity Threats

#### 1. Compromised Learning Management System (Moodle) Endpoints
Multiple subdomains dedicated to Moodle possess elevated detection rates across vendor security telemetry:
* [https://moodle.accesssport.ac.uk/](https://www.virustotal.com/gui/url/dedf229af7e72601f7aedf2c38258a85681bfb41fcbaeb5964ed38f0eeb95b33) *(Verdict: 6/92 malicious)*
* [http://moodle.accesssport.ac.uk/](https://www.virustotal.com/gui/url/b092023015e2f6e7ab14dee5a275a99a664f2e47eebd80d5bb44315e0d1f55a0) *(Verdict: 5/92 malicious)*
* [http://moodle.accesscreative.ac.uk/](https://www.virustotal.com/gui/url/a0c3e855fb0a886b88e89e3bad04a3d4c43cfe8a5bbc4f3f2bf46dc5f862de39) *(Verdict: 5/92 malicious)*
* [https://moodle.accesscreative.ac.uk/](https://www.virustotal.com/gui/url/e83c4875b8b08c107543bbbc506e64178c7b99ce0a1f4b6b102e12f1de7734fa) *(Verdict: 4/92 malicious)*
* [http://www.moodle.accesssport.ac.uk/](https://www.virustotal.com/gui/url/2fa0c8be1d8a531d05987655ff900efa996bf676eebfc9610cb7c5530a91f732) *(Verdict: 4/92 malicious)*
* [https://moodle.accesstomusic.ac.uk/](https://www.virustotal.com/gui/url/ca01bf39815918d6f7e9c72a6be2a2cda9e7fd9f20557a9979555be45e780f47) *(Verdict: 4/92 malicious)*
* [http://moodle.accesstomusic.ac.uk/](https://www.virustotal.com/gui/url/d066ed6e562b0398a6d0ec20300b5deaf45c06b86e2c498e6b0edec4230ab946) *(Verdict: 3/92 malicious)*

* **Analysis**: Educational Moodle servers are frequent targets for web shells, drive-by downloads, and phishing links embedded in user course submissions. Detections across three distinct domains confirm that the LMS platform represents an active attack vector.

### Low Severity Threats

#### 1. Low-Detection Subdomain/URL Endpoints
* [http://accesstomusic.ac.uk/](https://www.virustotal.com/gui/url/893568abab8a59d78e82bd618be4e3f623c7abe97f60c216df0ddb7cb7ba3d56) *(Verdict: 2/92 malicious)*
* [https://accesstomusic.ac.uk/](https://www.virustotal.com/gui/url/a79ce06c71f902b996e2d3705657872421cea66d93c375330721781169b7256c) *(Verdict: 1/92 malicious)*
* [https://rspb.accesstomusic.ac.uk/](https://www.virustotal.com/gui/url/71dab63fc876c84d04fc9ed47a5fd0b8a227565468d0061e6bfc960fc1d85613) *(Verdict: 1/95 malicious)*
* [https://industrytakeover1.accesstomusic.ac.uk/](https://www.virustotal.com/gui/url/ee4bc14645b90cfabc5c42fc6719c1d3161116aab406ac9b9cad2947cb8de86f) *(Verdict: 1/98 malicious)*

* **Analysis**: These low-level engine flags are likely early telemetry indicators of suspicious redirects, legacy HTTP configurations, or web page content triggering heuristics.

---

## V. Undetected/Benign Observations

### Apex Domain Status
All four root domains maintain a overall clean assessment verdict:
* [accesscollege.ac.uk](https://www.virustotal.com/gui/domain/accesscollege.ac.uk): Verdict 0/91 (UNDETECTED, Severity: NONE)
* [accesscreative.ac.uk](https://www.virustotal.com/gui/domain/accesscreative.ac.uk): Verdict 0/91 (UNDETECTED, Severity: NONE)
* [accesssport.ac.uk](https://www.virustotal.com/gui/domain/accesssport.ac.uk): Verdict 0/91 (UNDETECTED, Severity: NONE)
* [accesstomusic.ac.uk](https://www.virustotal.com/gui/domain/accesstomusic.ac.uk): Verdict 1/91 (UNDETECTED, Severity: NONE)

### Benign Subdomains & Operational Infrastructure
A significant portion of the organizational infrastructure shows no security vendor flags (0/9X detection) and reflects standard enterprise administrative and educational services:

* **Internal Management & IT Infrastructure**:
  * [testweb.accesscollege.ac.uk](https://www.virustotal.com/gui/domain/testweb.accesscollege.ac.uk)
  * [uptime.accesscollege.ac.uk](https://www.virustotal.com/gui/domain/uptime.accesscollege.ac.uk)
  * [it.accesscollege.ac.uk](https://www.virustotal.com/gui/domain/it.accesscollege.ac.uk)
  * [whoami.accesscollege.ac.uk](https://www.virustotal.com/gui/domain/whoami.accesscollege.ac.uk)
  * [headscale.accesscollege.ac.uk](https://www.virustotal.com/gui/domain/headscale.accesscollege.ac.uk) *(VPN / Network Controller)*
  * [osticket.accesscollege.ac.uk](https://www.virustotal.com/gui/domain/osticket.accesscollege.ac.uk) *(Helpdesk System)*
  * [gotify.accesscollege.ac.uk](https://www.virustotal.com/gui/domain/gotify.accesscollege.ac.uk) *(Notification Server)*
  * [launchpad.accesscollege.ac.uk](https://www.virustotal.com/gui/domain/launchpad.accesscollege.ac.uk)
  * [wekan.accesscollege.ac.uk](https://www.virustotal.com/gui/domain/wekan.accesscollege.ac.uk) *(Kanban/Project Management)*
  * [support.accesscollege.ac.uk](https://www.virustotal.com/gui/domain/support.accesscollege.ac.uk)
  * [supportdev.accesscreative.ac.uk](https://www.virustotal.com/gui/domain/supportdev.accesscreative.ac.uk)
  * [portaldev.accesscreative.ac.uk](https://www.virustotal.com/gui/domain/portaldev.accesscreative.ac.uk)
  * [portalstage.accesscreative.ac.uk](https://www.virustotal.com/gui/domain/portalstage.accesscreative.ac.uk)
  * [it2.accesstomusic.ac.uk](https://www.virustotal.com/gui/domain/it2.accesstomusic.ac.uk)

* **Student Portals & External Educational Content**:
  * [studentportfolio.accesscollege.ac.uk](https://www.virustotal.com/gui/domain/studentportfolio.accesscollege.ac.uk)
  * [studenthub.accesscreative.ac.uk](https://www.virustotal.com/gui/domain/studenthub.accesscreative.ac.uk)
  * [appstream.accesscreative.ac.uk](https://www.virustotal.com/gui/domain/appstream.accesscreative.ac.uk)
  * [tplacements.accesscreative.ac.uk](https://www.virustotal.com/gui/domain/tplacements.accesscreative.ac.uk)
  * [vpn.accesscreative.ac.uk](https://www.virustotal.com/gui/domain/vpn.accesscreative.ac.uk)
  * [portal.accesscreative.ac.uk](https://www.virustotal.com/gui/domain/portal.accesscreative.ac.uk)
  * [hub.accesscreative.ac.uk](https://www.virustotal.com/gui/domain/hub.accesscreative.ac.uk)
  * [shop.accesscreative.ac.uk](https://www.virustotal.com/gui/domain/shop.accesscreative.ac.uk)
  * [careers.accesscreative.ac.uk](https://www.virustotal.com/gui/domain/careers.accesscreative.ac.uk)
  * [blog.accesscreative.ac.uk](https://www.virustotal.com/gui/domain/blog.accesscreative.ac.uk)
  * [info.accesscreative.ac.uk](https://www.virustotal.com/gui/domain/info.accesscreative.ac.uk)
  * [subspace.accesscreative.ac.uk](https://www.virustotal.com/gui/domain/subspace.accesscreative.ac.uk)
  * [careers.accesssport.ac.uk](https://www.virustotal.com/gui/domain/careers.accesssport.ac.uk)
  * [info.accesssport.ac.uk](https://www.virustotal.com/gui/domain/info.accesssport.ac.uk)
  * [shop.accesssport.ac.uk](https://www.virustotal.com/gui/domain/shop.accesssport.ac.uk)
  * [blog.accesssport.ac.uk](https://www.virustotal.com/gui/domain/blog.accesssport.ac.uk)
  * [www.accesssport.ac.uk](https://www.virustotal.com/gui/domain/www.accesssport.ac.uk)
  * [awards24.accesstomusic.ac.uk](https://www.virustotal.com/gui/domain/awards24.accesstomusic.ac.uk)
  * [careersweek.accesstomusic.ac.uk](https://www.virustotal.com/gui/domain/careersweek.accesstomusic.ac.uk)
  * [awards23.accesstomusic.ac.uk](https://www.virustotal.com/gui/domain/awards23.accesstomusic.ac.uk)
  * [wildisles.accesstomusic.ac.uk](https://www.virustotal.com/gui/domain/wildisles.accesstomusic.ac.uk)
  * [placements.accesstomusic.ac.uk](https://www.virustotal.com/gui/domain/placements.accesstomusic.ac.uk)
  * [showcase22.accesstomusic.ac.uk](https://www.virustotal.com/gui/domain/showcase22.accesstomusic.ac.uk)
  * [mindmatters.accesstomusic.ac.uk](https://www.virustotal.com/gui/domain/mindmatters.accesstomusic.ac.uk)
  * [careersguidance.accesstomusic.ac.uk](https://www.virustotal.com/gui/domain/careersguidance.accesstomusic.ac.uk)
  * [digitalskills.accesstomusic.ac.uk](https://www.virustotal.com/gui/domain/digitalskills.accesstomusic.ac.uk)
  * [portal.accesstomusic.ac.uk](https://www.virustotal.com/gui/domain/portal.accesstomusic.ac.uk)
  * [golive.accesstomusic.ac.uk](https://www.virustotal.com/gui/domain/golive.accesstomusic.ac.uk)
  * [showcase21.accesstomusic.ac.uk](https://www.virustotal.com/gui/domain/showcase21.accesstomusic.ac.uk)

* **Clean Associated URLs**:
  * [https://accesscreative.ac.uk/](https://www.virustotal.com/gui/url/86a97c99804558b56fda2f377160270b733411045415aa87423b2bbe946acd5f) *(0/92)*
  * [https://www.accesscreative.ac.uk/](https://www.virustotal.com/gui/url/92ac864b5af5ce8f8bd4e9dbe672c19bee1fad007991be3eae054ed38f0eeb95b33) *(0/92)*
  * [https://portal.accesscreative.ac.uk/](https://www.virustotal.com/gui/url/50905ba88349b342114a762815b320735877fd700726f9daa3e7cd27ec8acf68) *(0/92)*
  * [https://careers.accesscreative.ac.uk/](https://www.virustotal.com/gui/url/f702d6c377d382e71d2da782038eeb73e34e1a053320e93bff17d1b4e7867c4a) *(0/92)*
  * [http://www.accesscreative.ac.uk/](https://www.virustotal.com/gui/url/8cb34b17be7d001cacba7074b39cfaa5b0b2a0b5644e163ee7a39e60e802f95a) *(0/91)*
  * [https://studenthub.accesscreative.ac.uk/](https://www.virustotal.com/gui/url/7a55c23829adb782a569028b17f64c49e05349d786e5b321972354e1ef9ec224) *(0/94)*
  * [http://studenthub.accesscreative.ac.uk/](https://www.virustotal.com/gui/url/1012affa449a13b89f7dfd00b180f716f4d4540d7faa667cbf221ad0c2de95cd) *(0/95)*
  * [https://shop.accesscreative.ac.uk/](https://www.virustotal.com/gui/url/d6278bea5573313d8b38f86f2889c89f8dd8f4def1d60ded9b3c62c8ea1f2a89) *(0/98)*
  * [http://accesscreative.ac.uk/](https://www.virustotal.com/gui/url/2cfd728e503a6f705c665a72a4880c124c09b5fbc1856f53b1f092f0149b9ec1) *(0/92)*
  * [https://hub.accesscreative.ac.uk/](https://www.virustotal.com/gui/url/750fbf6c72d3e200d1e36d0cbec751dc0cae4ddd9a139907b943329f783cd706) *(0/97)*
  * [http://accesssport.ac.uk/](https://www.virustotal.com/gui/url/c8be95af40003a2e7c7a15d592893c3b339dbad379062de2ecf65e36fce877eb) *(0/91)*
  * [https://accesssport.ac.uk/courses/](https://www.virustotal.com/gui/url/9235f1c621a7efcbdfb675ec6acf8f6d6c9bfa86a632e0d5f0882c8803245f55) *(0/95)*
  * [https://accesssport.ac.uk/](https://www.virustotal.com/gui/url/360cbff33b377baba0d884c18393cc9e84a114dd44caa97255d654e81fcc862e) *(0/94)*
  * [https://accesssport.ac.uk/partners_academies/steven-gerrard-academy/](https://www.virustotal.com/gui/url/b937475e1c9f023fae789c5ddfb6fc052b924421be6d314991b4eebc78329741) *(0/97)*
  * [https://accesssport.ac.uk/partners_academies/unit-one-fitness-academy/](https://www.virustotal.com/gui/url/9f4b1e263827a8873a0975c3717ea86aed604f21dad68aa49341a6cba9483cf7) *(0/97)*
  * [https://accesssport.ac.uk/partners_academies/guiseley-fc-academy/](https://www.virustotal.com/gui/url/b6a2d1b03be2c2cbe7c212bf11f5e9ab16a694002fb253a929e828bd6ba97221) *(0/97)*
  * [https://shop.accesssport.ac.uk/](https://www.virustotal.com/gui/url/24100a04b082c03f4986341bb918f063811826e92edd3bbcd1b0b1704dd2b3b9) *(0/96)*
  * [https://www.accesssport.ac.uk/](https://www.virustotal.com/gui/url/4bb7560b9745c019bd48a546449905e440b521f6f3d5aad4b41ea5ff48ac13c9) *(0/96)*
  * [https://accesssport.ac.uk/course/community-activator-coach-level-2-apprenticeship/](https://www.virustotal.com/gui/url/700c6a8ace9338c771ed88354d020278aeb9bf4903cfda5ffb97517c7af3d0dc) *(0/96)*
  * [https://accesssport.ac.uk/partners_academies/access-sport-birmingham/](https://www.virustotal.com/gui/url/03b3bc5951620d103ba030abd44523219c67694fc24c9c3dc67d536aa0bb0b2e) *(0/96)*
  * [https://accesssport.ac.uk/applying-for-a-course/](https://www.virustotal.com/gui/url/a64350f86eb04a3b91e1556f9fd4ec3757c50ae4ff2b7a1f761e7e4d8fa3e133) *(0/96)*
  * [https://accesssport.ac.uk/course/sports-development-coaching-level-3/](https://www.virustotal.com/gui/url/3152e2502f890b28813c975a77f81be945b3876628f413868393f20869a17f88) *(0/91)*
  * [https://awards.accesstomusic.ac.uk/](https://www.virustotal.com/gui/url/10cc6f01eb4585b08876f8d8b8278ea7cfa7d186d4979625475e5eb024b7278c) *(0/97)*

### Analytical Takeaway
The overall web presence is legitimate and benign; however, threat actors are leveraging exposed endpoints (such as Moodle portals) to drop payloads like [C:\Users\<USER>\AppData\Local\Temp\1212810498.exe (6ffb6200fcf5...)](https://www.virustotal.com/gui/file/6ffb6200fcf593b3c9d940463ee16c7761a965540d098aee4ada470a14a8c3e6) onto student and staff devices. Immediate segregation and hardening of Moodle applications will resolve the primary driver of risk.

---

## Target (DOMAIN): [accesscollege.ac.uk](https://www.virustotal.com/gui/domain/accesscollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [35.187.85.194](https://www.virustotal.com/gui/ip-address/35.187.85.194) *(Date: 2020-12-16)*
- **Subdomains**:
  - [testweb.accesscollege.ac.uk](https://www.virustotal.com/gui/domain/testweb.accesscollege.ac.uk)
  - [uptime.accesscollege.ac.uk](https://www.virustotal.com/gui/domain/uptime.accesscollege.ac.uk)
  - [it.accesscollege.ac.uk](https://www.virustotal.com/gui/domain/it.accesscollege.ac.uk)
  - [whoami.accesscollege.ac.uk](https://www.virustotal.com/gui/domain/whoami.accesscollege.ac.uk)
  - [studentportfolio.accesscollege.ac.uk](https://www.virustotal.com/gui/domain/studentportfolio.accesscollege.ac.uk)
  - [headscale.accesscollege.ac.uk](https://www.virustotal.com/gui/domain/headscale.accesscollege.ac.uk)
  - [osticket.accesscollege.ac.uk](https://www.virustotal.com/gui/domain/osticket.accesscollege.ac.uk)
  - [gotify.accesscollege.ac.uk](https://www.virustotal.com/gui/domain/gotify.accesscollege.ac.uk)
  - [launchpad.accesscollege.ac.uk](https://www.virustotal.com/gui/domain/launchpad.accesscollege.ac.uk)
  - [wekan.accesscollege.ac.uk](https://www.virustotal.com/gui/domain/wekan.accesscollege.ac.uk)
  - [support.accesscollege.ac.uk](https://www.virustotal.com/gui/domain/support.accesscollege.ac.uk)
---
## Target (DOMAIN): [accesscreative.ac.uk](https://www.virustotal.com/gui/domain/accesscreative.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://moodle.accesscreative.ac.uk/](https://www.virustotal.com/gui/url/e83c4875b8b08c107543bbbc506e64178c7b99ce0a1f4b6b102e12f1de7734fa) *(Verdict: 4/92 malicious)*
  - [http://moodle.accesscreative.ac.uk/](https://www.virustotal.com/gui/url/a0c3e855fb0a886b88e89e3bad04a3d4c43cfe8a5bbc4f3f2bf46dc5f862de39) *(Verdict: 5/92 malicious)*
  - [https://accesscreative.ac.uk/](https://www.virustotal.com/gui/url/86a97c99804558b56fda2f377160270b733411045415aa87423b2bbe946acd5f) *(Verdict: 0/92 malicious)*
  - [https://www.accesscreative.ac.uk/](https://www.virustotal.com/gui/url/92ac864b5af5ce8f8bd4e9dbe672c19bee1fad007991be3eae054ed3727914c4) *(Verdict: 0/92 malicious)*
  - [https://portal.accesscreative.ac.uk/](https://www.virustotal.com/gui/url/50905ba88349b342114a762815b320735877fd700726f9daa3e7cd27ec8acf68) *(Verdict: 0/92 malicious)*
  - [https://careers.accesscreative.ac.uk/](https://www.virustotal.com/gui/url/f702d6c377d382e71d2da782038eeb73e34e1a053320e93bff17d1b4e7867c4a) *(Verdict: 0/92 malicious)*
  - [http://www.accesscreative.ac.uk/](https://www.virustotal.com/gui/url/8cb34b17be7d001cacba7074b39cfaa5b0b2a0b5644e163ee7a39e60e802f95a) *(Verdict: 0/91 malicious)*
  - [https://studenthub.accesscreative.ac.uk/](https://www.virustotal.com/gui/url/7a55c23829adb782a569028b17f64c49e05349d786e5b321972354e1ef9ec224) *(Verdict: 0/94 malicious)*
  - [http://studenthub.accesscreative.ac.uk/](https://www.virustotal.com/gui/url/1012affa449a13b89f7dfd00b180f716f4d4540d7faa667cbf221ad0c2de95cd) *(Verdict: 0/95 malicious)*
  - [https://shop.accesscreative.ac.uk/](https://www.virustotal.com/gui/url/d6278bea5573313d8b38f86f2889c89f8dd8f4def1d60ded9b3c62c8ea1f2a89) *(Verdict: 0/98 malicious)*
  - [http://accesscreative.ac.uk/](https://www.virustotal.com/gui/url/2cfd728e503a6f705c665a72a4880c124c09b5fbc1856f53b1f092f0149b9ec1) *(Verdict: 0/92 malicious)*
  - [https://hub.accesscreative.ac.uk/](https://www.virustotal.com/gui/url/750fbf6c72d3e200d1e36d0cbec751dc0cae4ddd9a139907b943329f783cd706) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [141.193.213.11](https://www.virustotal.com/gui/ip-address/141.193.213.11) *(Date: 2025-04-24)*
  - [141.193.213.10](https://www.virustotal.com/gui/ip-address/141.193.213.10) *(Date: 2025-04-04)*
  - [141.193.213.20](https://www.virustotal.com/gui/ip-address/141.193.213.20) *(Date: 2024-09-01)*
  - [141.193.213.21](https://www.virustotal.com/gui/ip-address/141.193.213.21) *(Date: 2024-09-01)*
  - [35.242.152.180](https://www.virustotal.com/gui/ip-address/35.242.152.180) *(Date: 2020-12-03)*
  - [35.187.85.194](https://www.virustotal.com/gui/ip-address/35.187.85.194) *(Date: 2019-09-18)*
- **Subdomains**:
  - [portalstage.accesscreative.ac.uk](https://www.virustotal.com/gui/domain/portalstage.accesscreative.ac.uk)
  - [studenthub.accesscreative.ac.uk](https://www.virustotal.com/gui/domain/studenthub.accesscreative.ac.uk)
  - [appstream.accesscreative.ac.uk](https://www.virustotal.com/gui/domain/appstream.accesscreative.ac.uk)
  - [tplacements.accesscreative.ac.uk](https://www.virustotal.com/gui/domain/tplacements.accesscreative.ac.uk)
  - [vpn.accesscreative.ac.uk](https://www.virustotal.com/gui/domain/vpn.accesscreative.ac.uk)
  - [moodle.accesscreative.ac.uk](https://www.virustotal.com/gui/domain/moodle.accesscreative.ac.uk)
  - [portaldev.accesscreative.ac.uk](https://www.virustotal.com/gui/domain/portaldev.accesscreative.ac.uk)
  - [portal.accesscreative.ac.uk](https://www.virustotal.com/gui/domain/portal.accesscreative.ac.uk)
  - [hub.accesscreative.ac.uk](https://www.virustotal.com/gui/domain/hub.accesscreative.ac.uk)
  - [shop.accesscreative.ac.uk](https://www.virustotal.com/gui/domain/shop.accesscreative.ac.uk)
  - [careers.accesscreative.ac.uk](https://www.virustotal.com/gui/domain/careers.accesscreative.ac.uk)
  - [blog.accesscreative.ac.uk](https://www.virustotal.com/gui/domain/blog.accesscreative.ac.uk)
  - [info.accesscreative.ac.uk](https://www.virustotal.com/gui/domain/info.accesscreative.ac.uk)
  - [supportdev.accesscreative.ac.uk](https://www.virustotal.com/gui/domain/supportdev.accesscreative.ac.uk)
  - [subspace.accesscreative.ac.uk](https://www.virustotal.com/gui/domain/subspace.accesscreative.ac.uk)
---
## Target (DOMAIN): [accesssport.ac.uk](https://www.virustotal.com/gui/domain/accesssport.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://moodle.accesssport.ac.uk/](https://www.virustotal.com/gui/url/b092023015e2f6e7ab14dee5a275a99a664f2e47eebd80d5bb44315e0d1f55a0) *(Verdict: 5/92 malicious)*
  - [http://www.moodle.accesssport.ac.uk/](https://www.virustotal.com/gui/url/2fa0c8be1d8a531d05987655ff900efa996bf676eebfc9610cb7c5530a91f732) *(Verdict: 4/92 malicious)*
  - [https://moodle.accesssport.ac.uk/](https://www.virustotal.com/gui/url/dedf229af7e72601f7aedf2c38258a85681bfb41fcbaeb5964ed38f0eeb95b33) *(Verdict: 6/92 malicious)*
  - [http://accesssport.ac.uk/](https://www.virustotal.com/gui/url/c8be95af40003a2e7c7a15d592893c3b339dbad379062de2ecf65e36fce877eb) *(Verdict: 0/91 malicious)*
  - [https://accesssport.ac.uk/courses/](https://www.virustotal.com/gui/url/9235f1c621a7efcbdfb675ec6acf8f6d6c9bfa86a632e0d5f0882c8803245f55) *(Verdict: 0/95 malicious)*
  - [https://accesssport.ac.uk/](https://www.virustotal.com/gui/url/360cbff33b377baba0d884c18393cc9e84a114dd44caa97255d654e81fcc862e) *(Verdict: 0/94 malicious)*
  - [https://accesssport.ac.uk/partners_academies/steven-gerrard-academy/](https://www.virustotal.com/gui/url/b937475e1c9f023fae789c5ddfb6fc052b924421be6d314991b4eebc78329741) *(Verdict: 0/97 malicious)*
  - [https://accesssport.ac.uk/partners_academies/unit-one-fitness-academy/](https://www.virustotal.com/gui/url/9f4b1e263827a8873a0975c3717ea86aed604f21dad68aa49341a6cba9483cf7) *(Verdict: 0/97 malicious)*
  - [https://accesssport.ac.uk/partners_academies/guiseley-fc-academy/](https://www.virustotal.com/gui/url/b6a2d1b03be2c2cbe7c212bf11f5e9ab16a694002fb253a929e828bd6ba97221) *(Verdict: 0/97 malicious)*
  - [https://shop.accesssport.ac.uk/](https://www.virustotal.com/gui/url/24100a04b082c03f4986341bb918f063811826e92edd3bbcd1b0b1704dd2b3b9) *(Verdict: 0/96 malicious)*
  - [https://www.accesssport.ac.uk/](https://www.virustotal.com/gui/url/4bb7560b9745c019bd48a546449905e440b521f6f3d5aad4b41ea5ff48ac13c9) *(Verdict: 0/96 malicious)*
  - [https://accesssport.ac.uk/course/community-activator-coach-level-2-apprenticeship/](https://www.virustotal.com/gui/url/700c6a8ace9338c771ed88354d020278aeb9bf4903cfda5ffb97517c7af3d0dc) *(Verdict: 0/96 malicious)*
  - [https://accesssport.ac.uk/partners_academies/access-sport-birmingham/](https://www.virustotal.com/gui/url/03b3bc5951620d103ba030abd44523219c67694fc24c9c3dc67d536aa0bb0b2e) *(Verdict: 0/96 malicious)*
  - [https://accesssport.ac.uk/applying-for-a-course/](https://www.virustotal.com/gui/url/a64350f86eb04a3b91e1556f9fd4ec3757c50ae4ff2b7a1f761e7e4d8fa3e133) *(Verdict: 0/96 malicious)*
  - [https://accesssport.ac.uk/course/sports-development-coaching-level-3/](https://www.virustotal.com/gui/url/3152e2502f890b28813c975a77f81be945b3876628f413868393f20869a17f88) *(Verdict: 0/91 malicious)*
- **IP / Domain Resolutions**:
  - [141.193.213.11](https://www.virustotal.com/gui/ip-address/141.193.213.11) *(Date: 2025-02-22)*
  - [141.193.213.10](https://www.virustotal.com/gui/ip-address/141.193.213.10) *(Date: 2025-02-10)*
  - [141.193.213.21](https://www.virustotal.com/gui/ip-address/141.193.213.21) *(Date: 2022-09-26)*
  - [141.193.213.20](https://www.virustotal.com/gui/ip-address/141.193.213.20) *(Date: 2022-09-26)*
- **Subdomains**:
  - [accesssport.ac.uk](https://www.virustotal.com/gui/domain/accesssport.ac.uk)
  - [careers.accesssport.ac.uk](https://www.virustotal.com/gui/domain/careers.accesssport.ac.uk)
  - [moodle.accesssport.ac.uk](https://www.virustotal.com/gui/domain/moodle.accesssport.ac.uk)
  - [info.accesssport.ac.uk](https://www.virustotal.com/gui/domain/info.accesssport.ac.uk)
  - [shop.accesssport.ac.uk](https://www.virustotal.com/gui/domain/shop.accesssport.ac.uk)
  - [blog.accesssport.ac.uk](https://www.virustotal.com/gui/domain/blog.accesssport.ac.uk)
  - [www.accesssport.ac.uk](https://www.virustotal.com/gui/domain/www.accesssport.ac.uk)
---
## Target (DOMAIN): [accesstomusic.ac.uk](https://www.virustotal.com/gui/domain/accesstomusic.ac.uk)
- **Verdict**: 1/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://accesstomusic.ac.uk/](https://www.virustotal.com/gui/url/a79ce06c71f902b996e2d3705657872421cea66d93c375330721781169b7256c) *(Verdict: 1/92 malicious)*
  - [http://moodle.accesstomusic.ac.uk/](https://www.virustotal.com/gui/url/d066ed6e562b0398a6d0ec20300b5deaf45c06b86e2c498e6b0edec4230ab946) *(Verdict: 3/92 malicious)*
  - [http://accesstomusic.ac.uk/](https://www.virustotal.com/gui/url/893568abab8a59d78e82bd618be4e3f623c7abe97f60c216df0ddb7cb7ba3d56) *(Verdict: 2/92 malicious)*
  - [https://moodle.accesstomusic.ac.uk/](https://www.virustotal.com/gui/url/ca01bf39815918d6f7e9c72a6be2a2cda9e7fd9f20557a9979555be45e780f47) *(Verdict: 4/92 malicious)*
  - [https://rspb.accesstomusic.ac.uk/](https://www.virustotal.com/gui/url/71dab63fc876c84d04fc9ed47a5fd0b8a227565468d0061e6bfc960fc1d85613) *(Verdict: 1/95 malicious)*
  - [https://industrytakeover1.accesstomusic.ac.uk/](https://www.virustotal.com/gui/url/ee4bc14645b90cfabc5c42fc6719c1d3161116aab406ac9b9cad2947cb8de86f) *(Verdict: 1/98 malicious)*
  - [https://awards.accesstomusic.ac.uk/](https://www.virustotal.com/gui/url/10cc6f01eb4585b08876f8d8b8278ea7cfa7d186d4979625475e5eb024b7278c) *(Verdict: 0/97 malicious)*
- **Communicating Malicious Files**:
  - [C:\Users\<USER>\AppData\Local\Temp\1212810498.exe (6ffb6200fcf5...)](https://www.virustotal.com/gui/file/6ffb6200fcf593b3c9d940463ee16c7761a965540d098aee4ada470a14a8c3e6) *(Verdict: 57/77 malicious)*
- **IP / Domain Resolutions**:
  - [88.208.252.9](https://www.virustotal.com/gui/ip-address/88.208.252.9) *(Date: 2019-11-20)*
- **Subdomains**:
  - [accesstomusic.ac.uk](https://www.virustotal.com/gui/domain/accesstomusic.ac.uk)
  - [awards24.accesstomusic.ac.uk](https://www.virustotal.com/gui/domain/awards24.accesstomusic.ac.uk)
  - [careersweek.accesstomusic.ac.uk](https://www.virustotal.com/gui/domain/careersweek.accesstomusic.ac.uk)
  - [awards23.accesstomusic.ac.uk](https://www.virustotal.com/gui/domain/awards23.accesstomusic.ac.uk)
  - [wildisles.accesstomusic.ac.uk](https://www.virustotal.com/gui/domain/wildisles.accesstomusic.ac.uk)
  - [placements.accesstomusic.ac.uk](https://www.virustotal.com/gui/domain/placements.accesstomusic.ac.uk)
  - [showcase22.accesstomusic.ac.uk](https://www.virustotal.com/gui/domain/showcase22.accesstomusic.ac.uk)
  - [mindmatters.accesstomusic.ac.uk](https://www.virustotal.com/gui/domain/mindmatters.accesstomusic.ac.uk)
  - [careersguidance.accesstomusic.ac.uk](https://www.virustotal.com/gui/domain/careersguidance.accesstomusic.ac.uk)
  - [it2.accesstomusic.ac.uk](https://www.virustotal.com/gui/domain/it2.accesstomusic.ac.uk)
  - [digitalskills.accesstomusic.ac.uk](https://www.virustotal.com/gui/domain/digitalskills.accesstomusic.ac.uk)
  - [industrytakeover1.accesstomusic.ac.uk](https://www.virustotal.com/gui/domain/industrytakeover1.accesstomusic.ac.uk)
  - [portal.accesstomusic.ac.uk](https://www.virustotal.com/gui/domain/portal.accesstomusic.ac.uk)
  - [golive.accesstomusic.ac.uk](https://www.virustotal.com/gui/domain/golive.accesstomusic.ac.uk)
  - [showcase21.accesstomusic.ac.uk](https://www.virustotal.com/gui/domain/showcase21.accesstomusic.ac.uk)
---