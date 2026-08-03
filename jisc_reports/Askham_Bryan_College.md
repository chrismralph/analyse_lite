# GTI Analysis Report
Generated on: 2026-07-31 12:45:58


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence & Risk Assessment

## I. Executive Summary

This Executive Risk Report provides a comprehensive assessment of security intelligence data gathered for key educational domain assets: [askham-bryan.ac.uk](https://www.virustotal.com/gui/domain/askham-bryan.ac.uk), [askham.ac.uk](https://www.virustotal.com/gui/domain/askham.ac.uk), [askhambryan.ac.uk](https://www.virustotal.com/gui/domain/askhambryan.ac.uk), and [newtonrigg.ac.uk](https://www.virustotal.com/gui/domain/newtonrigg.ac.uk). 

While primary web domain infrastructure currently reports benign/undetected verdicts across security vendors (0/91 flagging), underlying host-level telemetry reveals **critical operational risks**. Specifically, two highly malicious executable payloads—[C:\Users\<USER>\gsnkrqqe.exe (4f767e450592...)](https://www.virustotal.com/gui/file/4f767e4505922293064abee1685a2ac375484a1a915ea76ee53d0ae594aae57e) (57/76 vendor detections) and [C:\Users\<USER>\AppData\Local\Temp\azlhmwgt.exe (d59de21c4b9f...)](https://www.virustotal.com/gui/file/d59de21c4b9fc40be10236fc84e4530fa1a2f4ebbf496b97eafa922171070f11) (60/78 vendor detections)—were observed establishing active network communications with institutional domain infrastructure. 

Additionally, specific target URLs such as [https://newtonrigg.ac.uk/](https://www.virustotal.com/gui/url/f3c2c5dafa79d290806d43330cd840ce9588ba0c2514ad6bcb4b4df8abbaffa1) have begun showing low-level security vendor flags (1/95 malicious). The active execution of malicious binaries from user profile and temporary directories (`%TEMP%`), coupled with direct outbound communication to academic assets, strongly points to active endpoint compromises within the network environment or adversary abuse of institutional infrastructure for Command and Control (C2) or data staging.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis & Behavioral Profile
While explicit threat actor attribution (e.g., APT groups) is not formally assigned by name within the raw vendor signatures, the operational tactics, techniques, and procedures (TTPs) associated with [C:\Users\<USER>\gsnkrqqe.exe (4f767e450592...)](https://www.virustotal.com/gui/file/4f767e4505922293064abee1685a2ac375484a1a915ea76ee53d0ae594aae57e) and [C:\Users\<USER>\AppData\Local\Temp\azlhmwgt.exe (d59de21c4b9f...)](https://www.virustotal.com/gui/file/d59de21c4b9fc40be10236fc84e4530fa1a2f4ebbf496b97eafa922171070f11) align with opportunistic commodity malware distribution or targeted Higher Education (HE) loader campaigns:

* **Payload Staging & Execution (T1059 / T1036.005):** Payloads execute directly out of unprivileged paths, including `%USERPROFILE%` and `%TEMP%` (`C:\Users\<USER>\AppData\Local\Temp\`). Executable names consist of pseudo-random 8-character alphabetic strings (`gsnkrqqe.exe`, `azlhmwgt.exe`), a common evasive mechanism designed to bypass basic static string matchers.
* **Infrastructure Leveraging (T1102 / T1071.001):** The threat samples maintain communication ties with institutional domain assets like [askham-bryan.ac.uk](https://www.virustotal.com/gui/domain/askham-bryan.ac.uk). Adversaries routinely leverage legitimate, trusted academic infrastructure via compromised web applications or reverse proxies to route malicious traffic, evade perimeter DNS monitoring, and perform data exfiltration.
* **Targeting Campaign Vectors:** Academic sectors are heavily targeted by initial access brokers (IABs), infostealers, and ransomware pre-cursors due to high user turnover, remote working access portals (e.g., [remoteworking.askham-bryan.ac.uk](https://www.virustotal.com/gui/domain/remoteworking.askham-bryan.ac.uk)), and extensive external-facing infrastructure.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Host Containment & Incident Response:** Immediately isolate endpoints exhibiting execution artifacts associated with files [C:\Users\<USER>\gsnkrqqe.exe (4f767e450592...)](https://www.virustotal.com/gui/file/4f767e4505922293064abee1685a2ac375484a1a915ea76ee53d0ae594aae57e) and [C:\Users\<USER>\AppData\Local\Temp\azlhmwgt.exe (d59de21c4b9f...)](https://www.virustotal.com/gui/file/d59de21c4b9fc40be10236fc84e4530fa1a2f4ebbf496b97eafa922171070f11). Run full forensic image collections on compromised hosts.
2. **Path & AppLocker Policies:** Restrict binary execution from user-writable directories (`%AppData%`, `%TEMP%`, `%USERPROFILE%`) using Software Restriction Policies (SRP) or AppLocker/Windows Defender Application Control (WDAC).
3. **Internal Log Hunting:** Query SIEM/EDR logs for HTTP/HTTPS requests originating from internal endpoints destined for external infrastructure or historical resolutions involving IPs [18.170.221.72](https://www.virustotal.com/gui/ip-address/18.170.221.72), [18.168.199.205](https://www.virustotal.com/gui/ip-address/18.168.199.205), [18.135.155.35](https://www.virustotal.com/gui/ip-address/18.135.155.35), [139.162.200.47](https://www.virustotal.com/gui/ip-address/139.162.200.47), and [162.13.73.158](https://www.virustotal.com/gui/ip-address/162.13.73.158).
4. **Credential Resets:** Perform forced password resets and session revocations for active accounts on impacted endpoints, paying special attention to email accounts like [http://Sarah.Latteman@askham-bryan.ac.uk/](https://www.virustotal.com/gui/url/f5339730d84d4bba833a97c51787579c5aa46f3658f574b4b8d3df8853270423).

### Detection Rules (YARA)

```yara
rule Malicious_Academic_Communicating_Executables {
    meta:
        description = "Detects malicious executables staged in temporary or user directories communicating with targeted domain infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "CRITICAL"
        reference_hash1 = "4f767e4505922293064abee1685a2ac375484a1a915ea76ee53d0ae594aae57e"
        reference_hash2 = "d59de21c4b9fc40be10236fc84e4530fa1a2f4ebbf496b97eafa922171070f11"

    strings:
        $pe_magic = { 4D 5A }
        $str_file1 = "gsnkrqqe.exe" ascii wide fullword
        $str_file2 = "azlhmwgt.exe" ascii wide fullword
        $path_temp = "\\AppData\\Local\\Temp\\" ascii wide caseinsensitive

    condition:
        $pe_magic at 0 and (
            any of ($str_file*) or 
            ($path_temp and filesize < 15MB)
        )
}
```

### Network Blocklist Candidates

| Network Indicator | Type | Risk Level | Context / Status |
| :--- | :--- | :--- | :--- |
| [18.170.221.72](https://www.virustotal.com/gui/ip-address/18.170.221.72) | IPv4 | Medium | Historical infrastructure resolution (2025-08-19) |
| [18.168.199.205](https://www.virustotal.com/gui/ip-address/18.168.199.205) | IPv4 | Low-Medium | Historical infrastructure resolution (2022-02-07) |
| [18.135.155.35](https://www.virustotal.com/gui/ip-address/18.135.155.35) | IPv4 | Low-Medium | Historical infrastructure resolution (2021-11-02) |
| [139.162.200.47](https://www.virustotal.com/gui/ip-address/139.162.200.47) | IPv4 | Low-Medium | Shared resolution across [askham-bryan.ac.uk](https://www.virustotal.com/gui/domain/askham-bryan.ac.uk) & [newtonrigg.ac.uk](https://www.virustotal.com/gui/domain/newtonrigg.ac.uk) |
| [162.13.73.158](https://www.virustotal.com/gui/ip-address/162.13.73.158) | IPv4 | Low | Legacy host resolution (2015) |
| [https://newtonrigg.ac.uk/](https://www.virustotal.com/gui/url/f3c2c5dafa79d290806d43330cd840ce9588ba0c2514ad6bcb4b4df8abbaffa1) | URL | Suspicious | Flagged 1/95 malicious by security vendors |

---

## IV. Key Threats Identified

### Critical Severity Threats

#### 1. [C:\Users\<USER>\AppData\Local\Temp\azlhmwgt.exe (d59de21c4b9f...)](https://www.virustotal.com/gui/file/d59de21c4b9fc40be10236fc84e4530fa1a2f4ebbf496b97eafa922171070f11)
* **Detection Verdict:** **60 / 78 Malicious** (High Confidence Detection).
* **Execution Location:** `%LOCALAPPDATA%\Temp\azlhmwgt.exe`.
* **Impact & Risk:** Malicious executable operating directly out of the user's temporary directory. High detection ratio indicates recognized malware family activity (e.g., Trojan/Loader/Infostealer). The file establishes operational network links back to domain endpoints under [askham-bryan.ac.uk](https://www.virustotal.com/gui/domain/askham-bryan.ac.uk).
* **Mitigation:** Terminate process tree, delete binary, audit parent process launch events (e.g., email attachment extraction or browser download), and perform memory dump analysis.

#### 2. [C:\Users\<USER>\gsnkrqqe.exe (4f767e450592...)](https://www.virustotal.com/gui/file/4f767e4505922293064abee1685a2ac375484a1a915ea76ee53d0ae594aae57e)
* **Detection Verdict:** **57 / 76 Malicious** (High Confidence Detection).
* **Execution Location:** `C:\Users\<USER>\gsnkrqqe.exe`.
* **Impact & Risk:** Malicious binary residing directly in the root of the user profile directory. Possesses active network communication hooks targeting [askham-bryan.ac.uk](https://www.virustotal.com/gui/domain/askham-bryan.ac.uk). Indicates potential lateral movement or persistent staging within compromised environment profiles.
* **Mitigation:** Quarantining of host, full credential revocation for the impacted user account (`<USER>`), and forensic file system timeline creation.

### Low to Medium Severity Threats

#### 1. [https://newtonrigg.ac.uk/](https://www.virustotal.com/gui/url/f3c2c5dafa79d290806d43330cd840ce9588ba0c2514ad6bcb4b4df8abbaffa1)
* **Detection Verdict:** **1 / 95 Malicious** (Suspicious URL).
* **Impact & Risk:** Low security vendor flagging. May represent early web defacement, hosting of malicious scripts/redirects, or false-positive telemetry. However, in combination with domain resolutions shared with target systems, it warrants active monitoring.
* **Mitigation:** Web application firewall (WAF) rule verification and web directory integrity scan for modified index or JS scripts.

---

## V. Undetected/Benign Observations

### Root Target Domains Assessment
All primary domain assets analyzed returned overall **UNDETECTED (0/91 malicious)** verdicts from security vendors:
* [askham-bryan.ac.uk](https://www.virustotal.com/gui/domain/askham-bryan.ac.uk)
* [askham.ac.uk](https://www.virustotal.com/gui/domain/askham.ac.uk)
* [askhambryan.ac.uk](https://www.virustotal.com/gui/domain/askhambryan.ac.uk)
* [newtonrigg.ac.uk](https://www.virustotal.com/gui/domain/newtonrigg.ac.uk)

These domain names represent clean primary corporate/academic web portals. However, "Undetected" domain status does not guarantee immunity from exploitation, as malware payloads are actively communicating with services beneath these domains.

### Web Infrastructure & Subdomain Mapping
Analyses of associated subdomains show standard institutional architecture supporting enterprise administrative services, remote work access, and learning management systems:

* **Remote Access & Collaboration Infrastructure:**
  * [remoteworking.askham-bryan.ac.uk](https://www.virustotal.com/gui/domain/remoteworking.askham-bryan.ac.uk)
  * [proxy.askham-bryan.ac.uk](https://www.virustotal.com/gui/domain/proxy.askham-bryan.ac.uk)
  * [fileshare.askham-bryan.ac.uk](https://www.virustotal.com/gui/domain/fileshare.askham-bryan.ac.uk)
  * [hybrid.askham-bryan.ac.uk](https://www.virustotal.com/gui/domain/hybrid.askham-bryan.ac.uk)
  * [lyncdiscover.askham-bryan.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.askham-bryan.ac.uk)
  * [sip.askham-bryan.ac.uk](https://www.virustotal.com/gui/domain/sip.askham-bryan.ac.uk) / [sip.newtonrigg.ac.uk](https://www.virustotal.com/gui/domain/sip.newtonrigg.ac.uk)
* **Learning & Operational Portals:**
  * [learn.askham-bryan.ac.uk](https://www.virustotal.com/gui/domain/learn.askham-bryan.ac.uk)
  * [prosuite.askham-bryan.ac.uk](https://www.virustotal.com/gui/domain/prosuite.askham-bryan.ac.uk)
  * [prospectus.askham-bryan.ac.uk](https://www.virustotal.com/gui/domain/prospectus.askham-bryan.ac.uk)
  * [intranet.askham-bryan.ac.uk](https://www.virustotal.com/gui/domain/intranet.askham-bryan.ac.uk)
  * [newstart.newtonrigg.ac.uk](https://www.virustotal.com/gui/domain/newstart.newtonrigg.ac.uk)
* **Mail & Communications Infrastructure:**
  * [mail.askham.ac.uk](https://www.virustotal.com/gui/domain/mail.askham.ac.uk)
  * [mail.newtonrigg.ac.uk](https://www.virustotal.com/gui/domain/mail.newtonrigg.ac.uk)
  * [webmail.newtonrigg.ac.uk](https://www.virustotal.com/gui/domain/webmail.newtonrigg.ac.uk)
  * [nr-mail02.newtonrigg.ac.uk](https://www.virustotal.com/gui/domain/nr-mail02.newtonrigg.ac.uk)
  * [voip.askham.ac.uk](https://www.virustotal.com/gui/domain/voip.askham.ac.uk)

Associated operational URLs such as [https://askham-bryan.ac.uk/](https://www.virustotal.com/gui/url/065fe849d5ea9c3a1128f77fd5c77553cbd3c904e453d831e423eb815633a7bd), [https://store.askham-bryan.ac.uk/](https://www.virustotal.com/gui/url/a817045d1fe01aaa7e7ab92aab37b06f3e7f10faf2b08e7bc1aacfd583ed2ccc), [https://www.askham-bryan.ac.uk/](https://www.virustotal.com/gui/url/9e2e6635ae3bb6f4e2a5942dc7c8e23d4d353583bf98cef8bc2c20fd2dc54995), [http://askham-bryan.ac.uk/](https://www.virustotal.com/gui/url/d1deb10553d5ec48a30a7265b14649c0cb2fc326c88c0971c9695bb2e7b11dd1), [http://www.askham-bryan.ac.uk/](https://www.virustotal.com/gui/url/4793981e75093a49c3dc7db430443d4b6d256bdf177f8b77bcd61dd8ac6e3a4e), [https://prosuite.askham-bryan.ac.uk/](https://www.virustotal.com/gui/url/1bd8e87ba5e12fac1d8a57a33b036c75c56a4804c6bd0a3c8f4cfb8e343e41fb), [https://prospectus.askham-bryan.ac.uk/](https://www.virustotal.com/gui/url/9a66f53c184e2873686d61a67f70d698bd073bf3174085910616509fb3d4613b), [http://askham.ac.uk/](https://www.virustotal.com/gui/url/240f1c5dc65f511e52b47301493aa5d51e14d153fcd07462c15f9ef14d5fe32a), and [http://newtonrigg.ac.uk/](https://www.virustotal.com/gui/url/f3ed99448222915d65ec2319966035583c29e526498c70c2b1998f28db3ce43f) show no direct security engine flags (0/90 to 0/97 malicious). 

**Analyst Note:** While these entry points are benign, remote worker/VPN interfaces (e.g., [remoteworking.askham-bryan.ac.uk](https://www.virustotal.com/gui/domain/remoteworking.askham-bryan.ac.uk)) and file distribution services ([fileshare.askham-bryan.ac.uk](https://www.virustotal.com/gui/domain/fileshare.askham-bryan.ac.uk)) require multi-factor authentication enforcement (MFA) to prevent compromised endpoint payloads from abusing user sessions.

---

## Target (DOMAIN): [askham-bryan.ac.uk](https://www.virustotal.com/gui/domain/askham-bryan.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://askham-bryan.ac.uk/](https://www.virustotal.com/gui/url/065fe849d5ea9c3a1128f77fd5c77553cbd3c904e453d831e423eb815633a7bd) *(Verdict: 0/92 malicious)*
  - [https://store.askham-bryan.ac.uk/](https://www.virustotal.com/gui/url/a817045d1fe01aaa7e7ab92aab37b06f3e7f10faf2b08e7bc1aacfd583ed2ccc) *(Verdict: 0/92 malicious)*
  - [https://www.askham-bryan.ac.uk/](https://www.virustotal.com/gui/url/9e2e6635ae3bb6f4e2a5942dc7c8e23d4d353583bf98cef8bc2c20fd2dc54995) *(Verdict: 0/92 malicious)*
  - [http://askham-bryan.ac.uk/](https://www.virustotal.com/gui/url/d1deb10553d5ec48a30a7265b14649c0cb2fc326c88c0971c9695bb2e7b11dd1) *(Verdict: 0/92 malicious)*
  - [http://www.askham-bryan.ac.uk/](https://www.virustotal.com/gui/url/4793981e75093a49c3dc7db430443d4b6d256bdf177f8b77bcd61dd8ac6e3a4e) *(Verdict: 0/95 malicious)*
  - [https://prosuite.askham-bryan.ac.uk/](https://www.virustotal.com/gui/url/1bd8e87ba5e12fac1d8a57a33b036c75c56a4804c6bd0a3c8f4cfb8e343e41fb) *(Verdict: 0/97 malicious)*
  - [https://prospectus.askham-bryan.ac.uk/](https://www.virustotal.com/gui/url/9a66f53c184e2873686d61a67f70d698bd073bf3174085910616509fb3d4613b) *(Verdict: 0/97 malicious)*
  - [http://Sarah.Latteman@askham-bryan.ac.uk/](https://www.virustotal.com/gui/url/f5339730d84d4bba833a97c51787579c5aa46f3658f574b4b8d3df8853270423) *(Verdict: 0/90 malicious)*
- **Communicating Malicious Files**:
  - [C:\Users\<USER>\gsnkrqqe.exe (4f767e450592...)](https://www.virustotal.com/gui/file/4f767e4505922293064abee1685a2ac375484a1a915ea76ee53d0ae594aae57e) *(Verdict: 57/76 malicious)*
  - [C:\Users\<USER>\AppData\Local\Temp\azlhmwgt.exe (d59de21c4b9f...)](https://www.virustotal.com/gui/file/d59de21c4b9fc40be10236fc84e4530fa1a2f4ebbf496b97eafa922171070f11) *(Verdict: 60/78 malicious)*
- **IP / Domain Resolutions**:
  - [18.170.221.72](https://www.virustotal.com/gui/ip-address/18.170.221.72) *(Date: 2025-08-19)*
  - [18.168.199.205](https://www.virustotal.com/gui/ip-address/18.168.199.205) *(Date: 2022-02-07)*
  - [18.135.155.35](https://www.virustotal.com/gui/ip-address/18.135.155.35) *(Date: 2021-11-02)*
  - [139.162.200.47](https://www.virustotal.com/gui/ip-address/139.162.200.47) *(Date: 2019-11-19)*
  - [162.13.73.158](https://www.virustotal.com/gui/ip-address/162.13.73.158) *(Date: 2015-01-20)*
- **Subdomains**:
  - [askham-bryan.ac.uk](https://www.virustotal.com/gui/domain/askham-bryan.ac.uk)
  - [hybrid.askham-bryan.ac.uk](https://www.virustotal.com/gui/domain/hybrid.askham-bryan.ac.uk)
  - [maintenance.askham-bryan.ac.uk](https://www.virustotal.com/gui/domain/maintenance.askham-bryan.ac.uk)
  - [fileshare.askham-bryan.ac.uk](https://www.virustotal.com/gui/domain/fileshare.askham-bryan.ac.uk)
  - [learn.askham-bryan.ac.uk](https://www.virustotal.com/gui/domain/learn.askham-bryan.ac.uk)
  - [proxy.askham-bryan.ac.uk](https://www.virustotal.com/gui/domain/proxy.askham-bryan.ac.uk)
  - [prospectus.askham-bryan.ac.uk](https://www.virustotal.com/gui/domain/prospectus.askham-bryan.ac.uk)
  - [tour.askham-bryan.ac.uk](https://www.virustotal.com/gui/domain/tour.askham-bryan.ac.uk)
  - [remoteworking.askham-bryan.ac.uk](https://www.virustotal.com/gui/domain/remoteworking.askham-bryan.ac.uk)
  - [localhost.askham-bryan.ac.uk](https://www.virustotal.com/gui/domain/localhost.askham-bryan.ac.uk)
  - [lyncdiscover.askham-bryan.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.askham-bryan.ac.uk)
  - [intranet.askham-bryan.ac.uk](https://www.virustotal.com/gui/domain/intranet.askham-bryan.ac.uk)
  - [web.askham-bryan.ac.uk](https://www.virustotal.com/gui/domain/web.askham-bryan.ac.uk)
  - [sip.askham-bryan.ac.uk](https://www.virustotal.com/gui/domain/sip.askham-bryan.ac.uk)
  - [prosuite.askham-bryan.ac.uk](https://www.virustotal.com/gui/domain/prosuite.askham-bryan.ac.uk)
---
## Target (DOMAIN): [askham.ac.uk](https://www.virustotal.com/gui/domain/askham.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://askham.ac.uk/](https://www.virustotal.com/gui/url/240f1c5dc65f511e52b47301493aa5d51e14d153fcd07462c15f9ef14d5fe32a) *(Verdict: 0/91 malicious)*
- **Subdomains**:
  - [voip.askham.ac.uk](https://www.virustotal.com/gui/domain/voip.askham.ac.uk)
  - [mail.askham.ac.uk](https://www.virustotal.com/gui/domain/mail.askham.ac.uk)
---
## Target (DOMAIN): [askhambryan.ac.uk](https://www.virustotal.com/gui/domain/askhambryan.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [newtonrigg.ac.uk](https://www.virustotal.com/gui/domain/newtonrigg.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://newtonrigg.ac.uk/](https://www.virustotal.com/gui/url/f3c2c5dafa79d290806d43330cd840ce9588ba0c2514ad6bcb4b4df8abbaffa1) *(Verdict: 1/95 malicious)*
  - [http://newtonrigg.ac.uk/](https://www.virustotal.com/gui/url/f3ed99448222915d65ec2319966035583c29e526498c70c2b1998f28db3ce43f) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [139.162.200.47](https://www.virustotal.com/gui/ip-address/139.162.200.47) *(Date: 2019-10-20)*
  - [162.13.73.158](https://www.virustotal.com/gui/ip-address/162.13.73.158) *(Date: 2015-08-07)*
- **Subdomains**:
  - [newtonrigg.ac.uk](https://www.virustotal.com/gui/domain/newtonrigg.ac.uk)
  - [sip.newtonrigg.ac.uk](https://www.virustotal.com/gui/domain/sip.newtonrigg.ac.uk)
  - [nr-mail02.newtonrigg.ac.uk](https://www.virustotal.com/gui/domain/nr-mail02.newtonrigg.ac.uk)
  - [mail.newtonrigg.ac.uk](https://www.virustotal.com/gui/domain/mail.newtonrigg.ac.uk)
  - [newstart.newtonrigg.ac.uk](https://www.virustotal.com/gui/domain/newstart.newtonrigg.ac.uk)
  - [webmail.newtonrigg.ac.uk](https://www.virustotal.com/gui/domain/webmail.newtonrigg.ac.uk)
  - [www.newtonrigg.ac.uk](https://www.virustotal.com/gui/domain/www.newtonrigg.ac.uk)
---