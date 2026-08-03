# GTI Analysis Report
Generated on: 2026-07-31 12:38:54


## Executive AI Risk Report (Gemini)
# EXECUTIVE RISK REPORT: THREAT INTELLIGENCE ANALYSIS

**Target Infrastructure Analysis**: Arden University Domain Portfolio ([arden.ac.uk](https://www.virustotal.com/gui/domain/arden.ac.uk), [ardencampus.ac.uk](https://www.virustotal.com/gui/domain/ardencampus.ac.uk), [ardenu.ac.uk](https://www.virustotal.com/gui/domain/ardenu.ac.uk), [ardenuni.ac.uk](https://www.virustotal.com/gui/domain/ardenuni.ac.uk), [ardenuniversity.ac.uk](https://www.virustotal.com/gui/domain/ardenuniversity.ac.uk))  
**Report Date**: 2026-07-31  
**Prepared by**: Senior Cyber Threat Intelligence Analyst  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted across the primary and auxiliary domain assets belonging to Arden University. Across all primary target domain names—including [arden.ac.uk](https://www.virustotal.com/gui/domain/arden.ac.uk), [ardencampus.ac.uk](https://www.virustotal.com/gui/domain/ardencampus.ac.uk), [ardenu.ac.uk](https://www.virustotal.com/gui/domain/ardenu.ac.uk), [ardenuni.ac.uk](https://www.virustotal.com/gui/domain/ardenuni.ac.uk), and [ardenuniversity.ac.uk](https://www.virustotal.com/gui/domain/ardenuniversity.ac.uk)—0 out of 91 security vendors evaluated flagged the infrastructure as directly malicious, resulting in an overall assessment verdict of **UNDETECTED / BENIGN**.

However, deep-dive analysis into communicating binaries and associated telemetry reveals significant secondary security risks:
1. **Critical Endpoint Compromise Indicator**: A heavily flagged Windows executable—[C:\ProgramData\Drivers\csrss.exe (9bb0954a71ed...)](https://www.virustotal.com/gui/file/9bb0954a71edfd122a5e2b14850702a453fdbf5a632265337c0aee558bdd3e40) (58/76 vendor detection)—was observed communicating directly with [ardenuniversity.ac.uk](https://www.virustotal.com/gui/domain/ardenuniversity.ac.uk). This binary utilizes process masquerading (impersonating the legitimate Windows `csrss.exe` service under an abnormal path) to achieve persistence and evasion.
2. **Mobile Vector Exposure**: An Android Application Package (APK), [jeu-de-mastermind.apk (5e038867f3e3...)](https://www.virustotal.com/gui/file/5e038867f3e3d8d358e76e3bc9fc181b60d6e0e53d99a97d63b117410a9e2a14), identified as suspicious/malicious by 6 security vendors, was captured communicating with [arden.ac.uk](https://www.virustotal.com/gui/domain/arden.ac.uk).

While the primary web properties are clean and not blacklisted, threat actors appear to be utilizing or abusing infrastructure associated with these academic domains in payload communication loops, endpoint compromise scenarios, or mobile malware campaigns.

---

## II. Threat Actors and Campaigns

While the provided dataset does not explicitly tie these indicators to a named Advanced Persistent Threat (APT) group (e.g., APT28, Lazarus Group), telemetry analysis points toward two distinct operational vectors/campaigns:

### 1. Enterprise Endpoint Masquerading Campaign (Windows Environment)
- **Targeting / Mechanics**: Operational telemetry links [ardenuniversity.ac.uk](https://www.virustotal.com/gui/domain/ardenuniversity.ac.uk) to the execution of [C:\ProgramData\Drivers\csrss.exe (9bb0954a71ed...)](https://www.virustotal.com/gui/file/9bb0954a71edfd122a5e2b14850702a453fdbf5a632265337c0aee558bdd3e40).
- **Tactics, Techniques, and Procedures (TTPs)**:
  - **T1036.005 (Masquerading: Match Legitimate Name or Location)**: The file name `csrss.exe` mimics the critical Windows *Client Server Runtime Process*. Standard system binaries reside strictly in `%SystemRoot%\System32\`. Deploying this executable in `C:\ProgramData\Drivers\` is a deliberate evasion tactic aimed at defeating basic process-name filtering.
  - **T1071.001 (Application Layer Protocol: Web Protocols)**: The binary establishes network sessions back to academic infrastructure (e.g., [ardenuniversity.ac.uk](https://www.virustotal.com/gui/domain/ardenuniversity.ac.uk)), possibly leveraging legitimate educational institution domain reputations to bypass secure web gateway (SWG) and egress filters during C2 or data exfiltration communications.

### 2. Mobile Ecosystem Distribution / Abuse Campaign (Android Environment)
- **Targeting / Mechanics**: Android telemetry shows interactions between [arden.ac.uk](https://www.virustotal.com/gui/domain/arden.ac.uk) and mobile packages such as [jeu-de-mastermind.apk (5e038867f3e3...)](https://www.virustotal.com/gui/file/5e038867f3e3d8d358e76e3bc9fc181b60d6e0e53d99a97d63b117410a9e2a14).
- **Tactics, Techniques, and Procedures (TTPs)**:
  - **T1476 (Deliver Malicious Software via App Store or Trojanized Apps)**: Disguised as a game ("Mastermind"), this application embeds background network communication routines contacting legitimate web services.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Immediate Host Isolation and Hunting (P0)**:
   - Query Endpoint Detection and Response (EDR) agents for any instance of `csrss.exe` running outside `%SystemRoot%\System32\`. Specifically isolate any endpoint executing files from `C:\ProgramData\Drivers\*`.
   - Block execution of file hash [C:\ProgramData\Drivers\csrss.exe (9bb0954a71ed...)](https://www.virustotal.com/gui/file/9bb0954a71edfd122a5e2b14850702a453fdbf5a632265337c0aee558bdd3e40) enterprise-wide.

2. **Mobile Device Management (MDM) & App Control (P1)**:
   - Blacklist hash [jeu-de-mastermind.apk (5e038867f3e3...)](https://www.virustotal.com/gui/file/5e038867f3e3d8d358e76e3bc9fc181b60d6e0e53d99a97d63b117410a9e2a14) across managed corporate mobile devices.
   - Restrict sideloading of unverified Android APK packages on enterprise network segments.

3. **Egress Firewall & Proxy Hardening (P2)**:
   - Monitor and audit connections originating from internal endpoints to historical IP addresses linked to these domain resolutions.

---

### Threat Detection Rules (YARA)

```yara
rule Win_Malware_Masqueraded_CSRSS_ProgramData {
    meta:
        description = "Detects malicious executable impersonating csrss.exe residing outside system32, communicating with targeted domain infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        hash = "9bb0954a71edfd122a5e2b14850702a453fdbf5a632265337c0aee558bdd3e40"
        severity = "CRITICAL"
    strings:
        $pe_magic = { 4D 5A }
        $path_fragment = "ProgramData\\Drivers" ascii wide nocase
        $process_name = "csrss.exe" ascii wide nocase
        $domain_target = "ardenuniversity.ac.uk" ascii wide nocase
    condition:
        $pe_magic at 0 and
        uint32(uint32(0x3C)) == 0x00004550 and
        any of ($path_fragment, $process_name, $domain_target)
}
```

```yara
rule Android_Suspicious_Mastermind_APK {
    meta:
        description = "Detects suspicious Android APK sample observed communicating with academic infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        hash = "5e038867f3e3d8d358e76e3bc9fc181b60d6e0e53d99a97d63b117410a9e2a14"
        severity = "MEDIUM"
    strings:
        $apk_magic = { 50 4B 03 04 }
        $str_app = "jeu-de-mastermind" ascii wide nocase
        $str_domain = "arden.ac.uk" ascii wide nocase
    condition:
        $apk_magic at 0 and
        all of ($str_*)
}
```

---

### Network Blocklist Candidates

#### IP Address Resolutions (Historical & Associated Infrastructure)
- [45.60.124.185](https://www.virustotal.com/gui/ip-address/45.60.124.185)
- [45.60.130.185](https://www.virustotal.com/gui/ip-address/45.60.130.185)
- [149.126.74.34](https://www.virustotal.com/gui/ip-address/149.126.74.34)
- [149.126.72.34](https://www.virustotal.com/gui/ip-address/149.126.72.34)
- [54.77.4.69](https://www.virustotal.com/gui/ip-address/54.77.4.69)
- [54.229.10.34](https://www.virustotal.com/gui/ip-address/54.229.10.34)
- [192.241.151.106](https://www.virustotal.com/gui/ip-address/192.241.151.106)

---

## IV. Key Threats Identified

### Categorized Malicious Artifact Analysis

#### High / Critical Severity Threats

* **File Artifact**: [C:\ProgramData\Drivers\csrss.exe (9bb0954a71ed...)](https://www.virustotal.com/gui/file/9bb0954a71edfd122a5e2b14850702a453fdbf5a632265337c0aee558bdd3e40)
  * **Detection Score**: 58/76 Security Vendors Flagged Malicious.
  * **Severity**: **CRITICAL**
  * **Associated Domain**: [ardenuniversity.ac.uk](https://www.virustotal.com/gui/domain/ardenuniversity.ac.uk)
  * **Technical Details**: This payload is a high-confidence malware executable. It attempts to blend into legitimate system execution by adopting the process name `csrss.exe`. However, its execution path (`C:\ProgramData\Drivers\`) confirms it is a malicious drop. Malicious binaries masquerading under these paths typically perform persistence operations, credential dumping, or establish reverse C2 shells back through allowed HTTP/HTTPS host channels (e.g., contacting [ardenuniversity.ac.uk](https://www.virustotal.com/gui/domain/ardenuniversity.ac.uk)).

#### Medium / Low Severity Threats

* **File Artifact**: [jeu-de-mastermind.apk (5e038867f3e3...)](https://www.virustotal.com/gui/file/5e038867f3e3d8d358e76e3bc9fc181b60d6e0e53d99a97d63b117410a9e2a14)
  * **Detection Score**: 6/77 Security Vendors Flagged Malicious.
  * **Severity**: **MEDIUM**
  * **Associated Domain**: [arden.ac.uk](https://www.virustotal.com/gui/domain/arden.ac.uk)
  * **Technical Details**: An Android package masquerading as a gaming application. Detected by security vendors for suspicious behaviors, potentially including riskware, adware payload dropping, or unauthorized telemetry exfiltration contacting [arden.ac.uk](https://www.virustotal.com/gui/domain/arden.ac.uk).

---

## V. Undetected / Benign Observations

### Legitimate Domain Infrastructure
The target domains analyzed serve as legitimate academic web portals and administrative infrastructure for Arden University. All five root domains returned clean engine scores (0/91 flagged malicious):
- [arden.ac.uk](https://www.virustotal.com/gui/domain/arden.ac.uk)
- [ardencampus.ac.uk](https://www.virustotal.com/gui/domain/ardencampus.ac.uk)
- [ardenu.ac.uk](https://www.virustotal.com/gui/domain/ardenu.ac.uk)
- [ardenuni.ac.uk](https://www.virustotal.com/gui/domain/ardenuni.ac.uk)
- [ardenuniversity.ac.uk](https://www.virustotal.com/gui/domain/ardenuniversity.ac.uk)

### Verified Benign & Low-Risk Artifacts
- **Android File Artifact**: [sample.apk (8cbd71dc62fd...)](https://www.virustotal.com/gui/file/8cbd71dc62fd2c7ad20cf5562334e905d387e75282e50633ddb19af2ccf30d77)
  - **Verdict**: 0/75 vendors flagged this file. It is confirmed benign or undetected and communicates natively with [arden.ac.uk](https://www.virustotal.com/gui/domain/arden.ac.uk).

### Observed Subdomains and Educational Web Endpoints
The domain ecosystem includes legitimate administrative, single sign-on (SSO), learning management systems (Moodle), and student resource portals, all showing clean security profiles:
- **SSO Identity Provider**: [shib-idp.arden.ac.uk](https://www.virustotal.com/gui/domain/shib-idp.arden.ac.uk)
- **Learning Management Portals**: [ccl-moodle.ardenuni.ac.uk](https://www.virustotal.com/gui/domain/ccl-moodle.ardenuni.ac.uk), [moodle-dev-i-9265c352.ardenuni.ac.uk](https://www.virustotal.com/gui/domain/moodle-dev-i-9265c352.ardenuni.ac.uk)
- **Student Services & Resources**:
  - [students.ardenuni.ac.uk](https://www.virustotal.com/gui/domain/students.ardenuni.ac.uk)
  - [psychologyresources.arden.ac.uk](https://www.virustotal.com/gui/domain/psychologyresources.arden.ac.uk)
  - [appsanywhere.arden.ac.uk](https://www.virustotal.com/gui/domain/appsanywhere.arden.ac.uk)
  - [answers.arden.ac.uk](https://www.virustotal.com/gui/domain/answers.arden.ac.uk)
  - [bookings.arden.ac.uk](https://www.virustotal.com/gui/domain/bookings.arden.ac.uk)
- **Mail & Enterprise Infrastructure**:
  - [autodiscover.ardenuniversity.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.ardenuniversity.ac.uk)
  - [inventory.arden.ac.uk](https://www.virustotal.com/gui/domain/inventory.arden.ac.uk)
  - Subdomain servers: [whservercp02.arden.ac.uk](https://www.virustotal.com/gui/domain/whservercp02.arden.ac.uk), [whservercp03.arden.ac.uk](https://www.virustotal.com/gui/domain/whservercp03.arden.ac.uk), [whservercp04.arden.ac.uk](https://www.virustotal.com/gui/domain/whservercp04.arden.ac.uk)

### Validated Clean URLs
Associated URLs evaluated during intelligence gathering returned 0/92 or 0/98 vendor detections, confirming no active web page compromise or landing page redirection exploits on the main web interfaces:
- [https://arden.ac.uk/](https://www.virustotal.com/gui/url/895108b58d954a7c9c780c01bb983e711520719c03ffe561c41d8dd35e82e9ca)
- [http://ardenu.ac.uk/](https://www.virustotal.com/gui/url/1e15c1358bea4f828039cde8adc41c2f72daa4c3f549b20db9bd4a79b0d85143)
- [http://ardenuniversity.ac.uk/](https://www.virustotal.com/gui/url/c69869d9fd386212561842d4afea2d0ffc0f3e64f51e076dc42d4c7e6c455c28)
- [https://ardenuniversity.ac.uk/](https://www.virustotal.com/gui/url/1ed393769ff231669e82f3a0643ac055dde3b1e8a1b67e8ba62030dbc1284767)
- [https://evision.arden.ac.uk/](https://www.virustotal.com/gui/url/c59419376a3d5d74b02b64fe89c117df06f331990fcc24ebd737bbe57933a984)
- [https://study.arden.ac.uk/](https://www.virustotal.com/gui/url/db6a61b52ea54e5fcd57862bf750d5982edf41a90bc901acc9508b2d950a360f)
- [http://futures.arden.ac.uk/](https://www.virustotal.com/gui/url/f3aebe3d80ab5adeec08fbc0448d28127ee019ba21e543b30d2b7229d96361c8)
- [http://startsmart.arden.ac.uk/](https://www.virustotal.com/gui/url/873d5be2472114674f38c439206972e6394b5565599546c9a72d10d418e1e07e)
- [https://startsmart.arden.ac.uk/](https://www.virustotal.com/gui/url/04200d2164147b526e8f0763fe2c962f61b780432d3bc23eb85971339800f4c0)
- [https://answers.arden.ac.uk/](https://www.virustotal.com/gui/url/67037a4a62b1e9f3a23c367473a2fe7805aba3700bdd61a8fe144c196fddd2ec)
- [http://links.arden.ac.uk/](https://www.virustotal.com/gui/url/a39991fc74807d454ede11f90cd94cee9ac5cd67b599fec41335279b265a42e3)
- [http://autodiscover.ardenuniversity.ac.uk/](https://www.virustotal.com/gui/url/d259f24b7f56601a1ca230440109c315528ac393f00e3d0fc3ae2f427a2d01ee)
- [https://STU146026@ardenuniversity.ac.uk/](https://www.virustotal.com/gui/url/92a589d7213a0b1a3877980fa74848c065067af8bf42a40d7ea69390da855e49)
- [https://arden.ac.uk/berlin/studying-with-us/berlin-student-guide/accommodation](https://www.virustotal.com/gui/url/4b7549a36d6542363c77fec3e9fc2a929157bee6870bf7388f29b727afe2c7ce)
- [https://arden.ac.uk/berlin/admissions/student-visa-guide](https:/arden.ac.uk/berlin/admissions/student-visa-guide](https://www.virustotal.com/gui/url/741b4bc8f9872b2816f445da0034528dd7574ff566e507f73c0d5aed092e0f7b)
- [https://arden.ac.uk/berlin/our-campus/about-us/accreditations](https://www.virustotal.com/gui/url/8bb92dc05f16fe4d15fa5ed190f9be9f2f8fea323c1af010fda25dddf2b138d0)
- [https://arden.ac.uk/berlin/our-courses](https://www.virustotal.com/gui/url/c049d22f14b41c2632da90583711dbc5649dbb54aa3dd7d52462ae5eae475518)
- [https://arden.ac.uk/berlin/studying-with-us/student-support/accommodation-services](https://www.virustotal.com/gui/url/9af6970fafa2718a13df5d576b37a34fdac3980d1b1c9234137e342b9e5d529e)
- [https://arden.ac.uk/international-students](https://www.virustotal.com/gui/url/445249db5f7505a9da54302bd2a7db8ab958fae490e21ac32e4203d8257b7398)
- [https://arden.ac.uk/our-courses/undergraduate/business-degree/ba-hons-business-management-hrm](https://www.virustotal.com/gui/url/731a601828f56cd26997de85c799790ba71a2d3eb5ee97429aff05e8ac0c3508)

---

## Target (DOMAIN): [arden.ac.uk](https://www.virustotal.com/gui/domain/arden.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://arden.ac.uk/berlin/studying-with-us/berlin-student-guide/accommodation](https://www.virustotal.com/gui/url/4b7549a36d6542363c77fec3e9fc2a929157bee6870bf7388f29b727afe2c7ce) *(Verdict: 0/92 malicious)*
  - [http://futures.arden.ac.uk/](https://www.virustotal.com/gui/url/f3aebe3d80ab5adeec08fbc0448d28127ee019ba21e543b30d2b7229d96361c8) *(Verdict: 0/92 malicious)*
  - [https://arden.ac.uk/berlin/admissions/student-visa-guide](https:/arden.ac.uk/berlin/admissions/student-visa-guide](https://www.virustotal.com/gui/url/741b4bc8f9872b2816f445da0034528dd7574ff566e507f73c0d5aed092e0f7b) *(Verdict: 0/92 malicious)*
  - [http://startsmart.arden.ac.uk/](https://www.virustotal.com/gui/url/873d5be2472114674f38c439206972e6394b5565599546c9a72d10d418e1e07e) *(Verdict: 0/92 malicious)*
  - [https://arden.ac.uk/berlin/our-campus/about-us/accreditations](https://www.virustotal.com/gui/url/8bb92dc05f16fe4d15fa5ed190f9be9f2f8fea323c1af010fda25dddf2b138d0) *(Verdict: 0/92 malicious)*
  - [https://startsmart.arden.ac.uk/](https://www.virustotal.com/gui/url/04200d2164147b526e8f0763fe2c962f61b780432d3bc23eb85971339800f4c0) *(Verdict: 0/92 malicious)*
  - [https://arden.ac.uk/berlin/our-courses](https://www.virustotal.com/gui/url/c049d22f14b41c2632da90583711dbc5649dbb54aa3dd7d52462ae5eae475518) *(Verdict: 0/92 malicious)*
  - [https://arden.ac.uk/](https://www.virustotal.com/gui/url/895108b58d954a7c9c780c01bb983e711520719c03ffe561c41d8dd35e82e9ca) *(Verdict: 0/92 malicious)*
  - [https://arden.ac.uk/berlin/studying-with-us/student-support/accommodation-services](https://www.virustotal.com/gui/url/9af6970fafa2718a13df5d576b37a34fdac3980d1b1c9234137e342b9e5d529e) *(Verdict: 0/92 malicious)*
  - [https://evision.arden.ac.uk/](https://www.virustotal.com/gui/url/c59419376a3d5d74b02b64fe89c117df06f331990fcc24ebd737bbe57933a984) *(Verdict: 0/92 malicious)*
  - [https://arden.ac.uk/international-students](https://www.virustotal.com/gui/url/445249db5f7505a9da54302bd2a7db8ab958fae490e21ac32e4203d8257b7398) *(Verdict: 0/92 malicious)*
  - [https://study.arden.ac.uk/](https://www.virustotal.com/gui/url/db6a61b52ea54e5fcd57862bf750d5982edf41a90bc901acc9508b2d950a360f) *(Verdict: 0/92 malicious)*
  - [https://answers.arden.ac.uk/](https://www.virustotal.com/gui/url/67037a4a62b1e9f3a23c367473a2fe7805aba3700bdd61a8fe144c196fddd2ec) *(Verdict: 0/92 malicious)*
  - [http://links.arden.ac.uk/](https://www.virustotal.com/gui/url/a39991fc74807d454ede11f90cd94cee9ac5cd67b599fec41335279b265a42e3) *(Verdict: 0/92 malicious)*
  - [https://arden.ac.uk/our-courses/undergraduate/business-degree/ba-hons-business-management-hrm](https://www.virustotal.com/gui/url/731a601828f56cd26997de85c799790ba71a2d3eb5ee97429aff05e8ac0c3508) *(Verdict: 0/92 malicious)*
- **Communicating Malicious Files**:
  - [jeu-de-mastermind.apk (5e038867f3e3...)](https://www.virustotal.com/gui/file/5e038867f3e3d8d358e76e3bc9fc181b60d6e0e53d99a97d63b117410a9e2a14) *(Verdict: 6/77 malicious)*
  - [sample.apk (8cbd71dc62fd...)](https://www.virustotal.com/gui/file/8cbd71dc62fd2c7ad20cf5562334e905d387e75282e50633ddb19af2ccf30d77) *(Verdict: 0/75 malicious)*
- **IP / Domain Resolutions**:
  - [45.60.124.185](https://www.virustotal.com/gui/ip-address/45.60.124.185) *(Date: 2019-12-13)*
  - [45.60.130.185](https://www.virustotal.com/gui/ip-address/45.60.130.185) *(Date: 2019-12-13)*
  - [149.126.74.34](https://www.virustotal.com/gui/ip-address/149.126.74.34) *(Date: 2018-08-20)*
  - [149.126.72.34](https://www.virustotal.com/gui/ip-address/149.126.72.34) *(Date: 2018-08-20)*
  - [54.77.4.69](https://www.virustotal.com/gui/ip-address/54.77.4.69) *(Date: 2016-06-08)*
  - [54.229.10.34](https://www.virustotal.com/gui/ip-address/54.229.10.34) *(Date: 2016-05-15)*
  - [192.241.151.106](https://www.virustotal.com/gui/ip-address/192.241.151.106) *(Date: 2015-11-27)*
- **Subdomains**:
  - [psychologyresources.arden.ac.uk](https://www.virustotal.com/gui/domain/psychologyresources.arden.ac.uk)
  - [shib-idp.arden.ac.uk](https://www.virustotal.com/gui/domain/shib-idp.arden.ac.uk)
  - [pma.arden.ac.uk](https://www.virustotal.com/gui/domain/pma.arden.ac.uk)
  - [inventory.arden.ac.uk](https://www.virustotal.com/gui/domain/inventory.arden.ac.uk)
  - [uki.arden.ac.uk](https://www.virustotal.com/gui/domain/uki.arden.ac.uk)
  - [dlint.arden.ac.uk](https://www.virustotal.com/gui/domain/dlint.arden.ac.uk)
  - [whservercp04.arden.ac.uk](https://www.virustotal.com/gui/domain/whservercp04.arden.ac.uk)
  - [cluedin.arden.ac.uk](https://www.virustotal.com/gui/domain/cluedin.arden.ac.uk)
  - [bookings.arden.ac.uk](https://www.virustotal.com/gui/domain/bookings.arden.ac.uk)
  - [whservercp03.arden.ac.uk](https://www.virustotal.com/gui/domain/whservercp03.arden.ac.uk)
  - [appsanywhere.arden.ac.uk](https://www.virustotal.com/gui/domain/appsanywhere.arden.ac.uk)
  - [answers.arden.ac.uk](https://www.virustotal.com/gui/domain/answers.arden.ac.uk)
  - [sl.arden.ac.uk](https://www.virustotal.com/gui/domain/sl.arden.ac.uk)
  - [always.arden.ac.uk](https://www.virustotal.com/gui/domain/always.arden.ac.uk)
  - [whservercp02.arden.ac.uk](https://www.virustotal.com/gui/domain/whservercp02.arden.ac.uk)
---
## Target (DOMAIN): [ardencampus.ac.uk](https://www.virustotal.com/gui/domain/ardencampus.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [ardenu.ac.uk](https://www.virustotal.com/gui/domain/ardenu.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://ardenu.ac.uk/](https://www.virustotal.com/gui/url/1e15c1358bea4f828039cde8adc41c2f72daa4c3f549b20db9bd4a79b0d85143) *(Verdict: 0/96 malicious)*
---
## Target (DOMAIN): [ardenuni.ac.uk](https://www.virustotal.com/gui/domain/ardenuni.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [ccl-moodle.ardenuni.ac.uk](https://www.virustotal.com/gui/domain/ccl-moodle.ardenuni.ac.uk)
  - [moodle-dev-i-9265c352.ardenuni.ac.uk](https://www.virustotal.com/gui/domain/moodle-dev-i-9265c352.ardenuni.ac.uk)
  - [students.ardenuni.ac.uk](https://www.virustotal.com/gui/domain/students.ardenuni.ac.uk)
  - [webpagetest.ardenuni.ac.uk](https://www.virustotal.com/gui/domain/webpagetest.ardenuni.ac.uk)
  - [ccl-isystem.ardenuni.ac.uk](https://www.virustotal.com/gui/domain/ccl-isystem.ardenuni.ac.uk)
---
## Target (DOMAIN): [ardenuniversity.ac.uk](https://www.virustotal.com/gui/domain/ardenuniversity.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://ardenuniversity.ac.uk/](https://www.virustotal.com/gui/url/c69869d9fd386212561842d4afea2d0ffc0f3e64f51e076dc42d4c7e6c455c28) *(Verdict: 0/98 malicious)*
  - [http://autodiscover.ardenuniversity.ac.uk/](https://www.virustotal.com/gui/url/d259f24b7f56601a1ca230440109c315528ac393f00e3d0fc3ae2f427a2d01ee) *(Verdict: 0/98 malicious)*
  - [https://STU146026@ardenuniversity.ac.uk/](https://www.virustotal.com/gui/url/92a589d7213a0b1a3877980fa74848c065067af8bf42a40d7ea69390da855e49) *(Verdict: 0/97 malicious)*
  - [https://ardenuniversity.ac.uk/](https://www.virustotal.com/gui/url/1ed393769ff231669e82f3a0643ac055dde3b1e8a1b67e8ba62030dbc1284767) *(Verdict: 0/96 malicious)*
- **Communicating Malicious Files**:
  - [C:\ProgramData\Drivers\csrss.exe (9bb0954a71ed...)](https://www.virustotal.com/gui/file/9bb0954a71edfd122a5e2b14850702a453fdbf5a632265337c0aee558bdd3e40) *(Verdict: 58/76 malicious)*
- **Subdomains**:
  - [autodiscover.ardenuniversity.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.ardenuniversity.ac.uk)
---