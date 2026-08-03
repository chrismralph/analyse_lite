# GTI Analysis Report
Generated on: 2026-07-31 13:01:00


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

---

## I. Executive Summary

This Executive Risk Report presents an in-depth analysis of threat intelligence telemetry surrounding the legitimate academic domains **[craven-college.ac.uk](https://www.virustotal.com/gui/domain/craven-college.ac.uk)** and **[craven.ac.uk](https://www.virustotal.com/gui/domain/craven.ac.uk)**. Both primary domain assets currently maintain a clean vendor assessment (**0/91 detection count**, **UNDETECTED** status) across global security vendors. 

However, comprehensive correlation analysis reveals significant operational and exposure risks:
1. **Communicating Malicious Payloads**: Multiple high-severity executable files (with detection ratios as high as 62/78) have been identified communicating directly with or generating network traffic toward **[craven-college.ac.uk](https://www.virustotal.com/gui/domain/craven-college.ac.uk)**. These payloads exhibit classic info-stealer, Trojan, and dropped malware characteristics executing from user `%TEMP%` and `%windir%` directories.
2. **Favicon Correlation & Impersonation Exposure**: A cluster of **20 lookalike web assets/files** share the exact favicon hash with **[craven-college.ac.uk](https://www.virustotal.com/gui/domain/craven-college.ac.uk)**. This pattern typically indicates targeted phishing campaigns, spoofed portal infrastructure, or unauthorized replication of corporate identity to harvest credentials from staff and students.

While the institution's core infrastructure appears benign, the presence of communicating malware payloads and asset cloning highlights active threat activity leveraging or targeting the organization's network footprint.

---

## II. Threat Actors and Campaigns

While telemetry does not directly name a specific APT group in vendor signatures, the operational tactics, techniques, and procedures (TTPs) evidenced in the data point to active cybercrime and credential harvesting campaigns:

### 1. Phishing & Brand Impersonation Campaigns
The discovery of 20 correlated files/assets sharing the exact favicon signature of **[craven-college.ac.uk](https://www.virustotal.com/gui/domain/craven-college.ac.uk)** is indicative of organized credential-harvesting campaigns. Threat actors frequently clone legitimate login portals—such as single sign-on (SSO), Microsoft 365, or student management portals like **[portal.craven-college.ac.uk](https://www.virustotal.com/gui/domain/portal.craven-college.ac.uk)** and **[prosolution.craven-college.ac.uk](https://www.virustotal.com/gui/domain/prosolution.craven-college.ac.uk)**—to steal user credentials.

### 2. Commodity Malware & Infostealer Deployment
The communicating malicious binaries display file path staging typical of modern commodity loader/infostealer campaigns:
* Staging paths such as `C:\Users\user\AppData\Local\Temp\otphfiu.exe` and `%TEMP%\3174523315.exe` demonstrate automated execution via web downloads or malicious email attachments.
* Execution within `%windir%\SysWOW64\wknttets\hfugawhx.exe` highlights persistence mechanisms attempting to blend into core system directories.
* Malicious executables connecting to legitimate domains often use benign infrastructure as a proxy check, connectivity verification step, or data exfiltration route.

---

## III. Actionable Summary

### Remediation & Mitigation Steps
1. **Endpoint Protection & Hash Suppression**: Immediately deploy endpoint indicators of compromise (IoCs) to EDR/AV solutions to block and quarantine all identified malicious execution paths and file hashes.
2. **Host Isolation**: Conduct incident response triage on endpoints executing payloads located in `%TEMP%` or `%windir%\SysWOW64\wknttets\`.
3. **Phishing & Lookalike Site Takedown**: Review the 20 lookalike assets sharing the organizational favicon hash to initiate takedown requests for external phishing clones.
4. **Enhanced DNS & Proxy Logging**: Monitor internal host outbound queries to **[craven-college.ac.uk](https://www.virustotal.com/gui/domain/craven-college.ac.uk)** for anomalous agent headers or non-standard port traffic matching malware behavior.

### Draft YARA Rules Syntax

```yara
rule ThreatIntel_Communicating_Malicious_Executables {
    meta:
        description = "Detects malicious executables communicating with target academic infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "High"
        reference = "GTI Analysis Report - Craven College"
    strings:
        $p1 = "\\SysWOW64\\wknttets\\" ascii wide case_insensitive
        $p2 = "\\AppData\\Local\\Temp\\" ascii wide case_insensitive
        $f1 = "otphfiu.exe" ascii wide case_insensitive
        $f2 = "hfugawhx.exe" ascii wide case_insensitive
        $f3 = "3174523315.exe" ascii wide case_insensitive
    condition:
        uint16(0) == 0x5A4D and (any of ($p*) or any of ($f*))
}
```

### Network Blocklist & Monitoring Candidates

#### High-Risk Malicious File Indicators
* Executable: `otphfiu.exe` — Hash: **[80aa666757a220f258e1156883f033a9b60210f69c6a1e67b3a25ca2adb5b32f](https://www.virustotal.com/gui/file/80aa666757a220f258e1156883f033a9b60210f69c6a1e67b3a25ca2adb5b32f)**
* Executable: `drop/1624d364c9e6f03545e5760f4f3` — Hash: **[f52fe0cb0648cf6fdb120ac2e49fdb42b0700b11f8427602cf1939996d6ff7fa](https://www.virustotal.com/gui/file/f52fe0cb0648cf6fdb120ac2e49fdb42b0700b11f8427602cf1939996d6ff7fa)**
* Executable: `3174523315.exe` — Hash: **[2318a6d8b46b51bb4afa9dc003633a86670b5d12063c0063eaf16542937bbf39](https://www.virustotal.com/gui/file/2318a6d8b46b51bb4afa9dc003633a86670b5d12063c0063eaf16542937bbf39)**
* Executable: `hfugawhx.exe` — Hash: **[4766e20ad91f05f8429153767fe4a3923b785298021bc97cb71b506584d28010](https://www.virustotal.com/gui/file/4766e20ad91f05f8429153767fe4a3923b785298021bc97cb71b506584d28010)**

#### Historical IP Infrastructure (For Traffic Inspection)
* **[51.132.208.74](https://www.virustotal.com/gui/ip-address/51.132.208.74)**
* **[51.11.40.28](https://www.virustotal.com/gui/ip-address/51.11.40.28)**
* **[212.219.3.222](https://www.virustotal.com/gui/ip-address/212.219.3.222)**
* **[212.219.3.31](https://www.virustotal.com/gui/ip-address/212.219.3.31)**
* **[212.219.3.11](https://www.virustotal.com/gui/ip-address/212.219.3.11)**
* **[212.219.3.9](https://www.virustotal.com/gui/ip-address/212.219.3.9)**

---

## IV. Key Threats Identified

Malicious payloads identified in the GTI analysis are categorized by vendor confidence and severity:

### High Severity (Malicious Executables)
* **[80aa666757a220f258e1156883f033a9b60210f69c6a1e67b3a25ca2adb5b32f](https://www.virustotal.com/gui/file/80aa666757a220f258e1156883f033a9b60210f69c6a1e67b3a25ca2adb5b32f)**
  * **Path**: `C:\Users\user\AppData\Local\Temp\otphfiu.exe`
  * **Detection Verdict**: **62/78 security vendors**
  * **Impact**: Critical endpoint compromise; likely Trojan / InfoStealer payload executing from temporary directories.
* **[f52fe0cb0648cf6fdb120ac2e49fdb42b0700b11f8427602cf1939996d6ff7fa](https://www.virustotal.com/gui/file/f52fe0cb0648cf6fdb120ac2e49fdb42b0700b11f8427602cf1939996d6ff7fa)**
  * **Path**: `drop/1624d364c9e6f03545e5760f4f3`
  * **Detection Verdict**: **61/75 security vendors**
  * **Impact**: Dropped malware component intended for secondary payload execution.
* **[2318a6d8b46b51bb4afa9dc003633a86670b5d12063c0063eaf16542937bbf39](https://www.virustotal.com/gui/file/2318a6d8b46b51bb4afa9dc003633a86670b5d12063c0063eaf16542937bbf39)**
  * **Path**: `%TEMP%\3174523315.exe`
  * **Detection Verdict**: **54/77 security vendors**
  * **Impact**: Dropper/loader executable operating in user temporary folders.
* **[4766e20ad91f05f8429153767fe4a3923b785298021bc97cb71b506584d28010](https://www.virustotal.com/gui/file/4766e20ad91f05f8429153767fe4a3923b785298021bc97cb71b506584d28010)**
  * **Path**: `%windir%\SysWOW64\wknttets\hfugawhx.exe`
  * **Detection Verdict**: **38/74 security vendors**
  * **Impact**: Malicious system directory binary engineered for stealth and persistence.

### Medium Severity (Impersonation / Lookalike Favicon Files)
The following 20 file hashes match the exact web favicon of the primary target domain, representing potential phishing landing pages, offline portal mirrors, or malicious web templates:
* **[88277a0771e55732ba1e7b0461f03d5d12c2276905fc12d2c7e35d5c6e8a6bb2](https://www.virustotal.com/gui/file/88277a0771e55732ba1e7b0461f03d5d12c2276905fc12d2c7e35d5c6e8a6bb2)**
* **[4fcb02921de2407ba511eb4fb81e8f194a983994fe84a9a1dc15d3d6464ba704](https://www.virustotal.com/gui/file/4fcb02921de2407ba511eb4fb81e8f194a983994fe84a9a1dc15d3d6464ba704)**
* **[eab80ae77357a0a19a10be087666ebd8ff332cdaa4936c39d4678877e7219bbe](https://www.virustotal.com/gui/file/eab80ae77357a0a19a10be087666ebd8ff332cdaa4936c39d4678877e7219bbe)**
* **[0ae2176600bdd0498be2dca3450336f41ad17539cf633cd96ba451d045d2fde0](https://www.virustotal.com/gui/file/0ae2176600bdd0498be2dca3450336f41ad17539cf633cd96ba451d045d2fde0)**
* **[7b5e683a3cab224e45f40577c551e80a3a9fcf0a799d1997825b6d11b5cf7d41](https://www.virustotal.com/gui/file/7b5e683a3cab224e45f40577c551e80a3a9fcf0a799d1997825b6d11b5cf7d41)**
* **[be14c79015ac2002788c6565fafc0e46110fa663b5101465f9959fa8007a5634](https://www.virustotal.com/gui/file/be14c79015ac2002788c6565fafc0e46110fa663b5101465f9959fa8007a5634)**
* **[14858594d80d53cb27b57fe745217a3740d560e7ae8f609596a9dffee1839171](https://www.virustotal.com/gui/file/14858594d80d53cb27b57fe745217a3740d560e7ae8f609596a9dffee1839171)**
* **[bf4afbfd622e1f6d816b9f89941b77ecb728f8325a40ec6014f594ebb9ed2838](https://www.virustotal.com/gui/file/bf4afbfd622e1f6d816b9f89941b77ecb728f8325a40ec6014f594ebb9ed2838)**
* **[879707322cbee51766e2e7bbe52cdb0c26dc608da12b0ff4dfec33590153d3fd](https://www.virustotal.com/gui/file/879707322cbee51766e2e7bbe52cdb0c26dc608da12b0ff4dfec33590153d3fd)**
* **[e8768e5dcc74cbb72154728a26c820ecb12cac222114e7e9bcbaa222b5de7588](https://www.virustotal.com/gui/file/e8768e5dcc74cbb72154728a26c820ecb12cac222114e7e9bcbaa222b5de7588)**
* **[6a44537c85a3fb6739a0603d120e132546730df30b2dfa2de09eb455ba1c41ee](https://www.virustotal.com/gui/file/6a44537c85a3fb6739a0603d120e132546730df30b2dfa2de09eb455ba1c41ee)**
* **[21e8d8742c2ca46621a433a86756b30816331f8b709fd03ff459134c4ec79b9f](https://www.virustotal.com/gui/file/21e8d8742c2ca46621a433a86756b30816331f8b709fd03ff459134c4ec79b9f)**
* **[ac917858bf89d4b0a1bca41340216847c2e7f7211ea99cab29820f2604631929](https://www.virustotal.com/gui/file/ac917858bf89d4b0a1bca41340216847c2e7f7211ea99cab29820f2604631929)**
* **[b30b2ace2424a355a8978c9cd3fb6bfb3a6491abd797794cfb8ef731bc310390](https://www.virustotal.com/gui/file/b30b2ace2424a355a8978c9cd3fb6bfb3a6491abd797794cfb8ef731bc310390)**
* **[66e3215cd734690ef5891cbfbf5f562c859360f2423bfb92581453a2aa51d2d6](https://www.virustotal.com/gui/file/66e3215cd734690ef5891cbfbf5f562c859360f2423bfb92581453a2aa51d2d6)**
* **[7181300656abe300a9b5beca0484261528bbdec3b7dc12d59b39c80ed28f5e67](https://www.virustotal.com/gui/file/7181300656abe300a9b5beca0484261528bbdec3b7dc12d59b39c80ed28f5e67)**
* **[ab86cc875d5b94ade652123321a02940d913170dd4c7bf4091744761fdf12a02](https://www.virustotal.com/gui/file/ab86cc875d5b94ade652123321a02940d913170dd4c7bf4091744761fdf12a02)**
* **[35cbc1788929cf6eb7652a7879e47cc472056d8ab85a21cfa862e7cbd6826817](https://www.virustotal.com/gui/file/35cbc1788929cf6eb7652a7879e47cc472056d8ab85a21cfa862e7cbd6826817)**
* **[89673213326501f3b5b24e9aa72e47b9d104616af2f60298d21e8403ef28e7f4](https://www.virustotal.com/gui/file/89673213326501f3b5b24e9aa72e47b9d104616af2f60298d21e8403ef28e7f4)**
* **[37d5a0505d2cd2a88563183c4f66391cc3b1e2ebb7cc240722001ff14100a1c9](https://www.virustotal.com/gui/file/37d5a0505d2cd2a88563183c4f66391cc3b1e2ebb7cc240722001ff14100a1c9)**

---

## V. Undetected/Benign Observations

Analysis confirms that official web services across both primary domain targets are standard, benign operational endpoints:

### Legitimate Target Domains & Web Resources
* Primary Domains: **[craven-college.ac.uk](https://www.virustotal.com/gui/domain/craven-college.ac.uk)** (0/91) and **[craven.ac.uk](https://www.virustotal.com/gui/domain/craven.ac.uk)** (0/91).
* Web Endpoints:
  * **[https://www.craven-college.ac.uk/](https://www.virustotal.com/gui/url/0475fca5a95884fba6029ef0a43fd945c40364d6c816cf894a77c2f3864a0d4d)** (0/92)
  * **[https://craven-college.ac.uk/](https://www.virustotal.com/gui/url/f66c1a8618dfd15c39affd1ec8581e3c82c178ed77d5ed3eda617250aacc1038)** (0/93)
  * **[http://www.craven-college.ac.uk/](https://www.virustotal.com/gui/url/b7942d9a43ec42c2c4b233ebef49c228f8b9ce3e98b3e8706ad2e5839b37d88b)** (0/91)
  * **[https://jobs.craven-college.ac.uk/](https://www.virustotal.com/gui/url/b5aeddfdec9cad42c3d9e41bf6d09df00819ddc5a22ffe3284e870ec2bab6f0c)** (0/97)
  * **[https://observer.craven-college.ac.uk/](https://www.virustotal.com/gui/url/8b100eb106800bd1256abc333f21e3b3e7c97e4bbbc3724fe03dfad03327111a)** (0/98)
  * **[https://apply.craven-college.ac.uk/](https://www.virustotal.com/gui/url/c8315247124dc7a80a09e976c4adcd186699291dbb1bcc9c2e8e16dd9bbb642a)** (0/97)
  * **[https://shop.craven-college.ac.uk/](https://www.virustotal.com/gui/url/f5fbc5d01c3af8e4dc1a6c84e320b03d2cdf20635faf80ab2f3be58e2e1170f6)** (0/97)
  * **[https://enrolments.craven-college.ac.uk/](https://www.virustotal.com/gui/url/fd0c9e255728ec905b02f6d8b6a67af70d3e5c20a0fdc796c1a8e0f579f90817)** (0/97)
  * **[http://part-time.craven-college.ac.uk/](https://www.virustotal.com/gui/url/3e333af17ea233d787b0d669c5e762dd252702e53188d1338402854bdcc9e785)** (0/96)
  * **[https://enrolment.craven-college.ac.uk/](https://www.virustotal.com/gui/url/4012305b6ed1083b5c5d070ec5ebd291ee4a80cc2ee55d145f21329611d7b8cf)** (0/96)
  * **[http://email.craven.ac.uk/](https://www.virustotal.com/gui/url/e6952bb678df5177abbcfb89b8769f4d3d4135ddd8fccf36ea288d896ec37ec0)** (0/97)
  * **[http://craven.ac.uk/](https://www.virustotal.com/gui/url/4b1012b9917fb36b5afb2062b3531ca6cfed41d67ab0b8b046b76e431a099d10)** (0/94)

### Legitimate Subdomain Structure
The following discovered subdomains serve operational functions (e.g., authentication, portal management, mobile device management, DNS):
* **[portal.craven-college.ac.uk](https://www.virustotal.com/gui/domain/portal.craven-college.ac.uk)**
* **[new.craven-college.ac.uk](https://www.virustotal.com/gui/domain/new.craven-college.ac.uk)**
* **[prosolution.craven-college.ac.uk](https://www.virustotal.com/gui/domain/prosolution.craven-college.ac.uk)**
* **[dashboard.craven-college.ac.uk](https://www.virustotal.com/gui/domain/dashboard.craven-college.ac.uk)**
* **[horticulture.craven-college.ac.uk](https://www.virustotal.com/gui/domain/horticulture.craven-college.ac.uk)**
* **[fortiems.craven-college.ac.uk](https://www.virustotal.com/gui/domain/fortiems.craven-college.ac.uk)**
* **[lyncdiscover.craven-college.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.craven-college.ac.uk)**
* **[enterpriseenrollment.craven-college.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.craven-college.ac.uk)**
* **[enterpriseregistration.craven-college.ac.uk](https://www.virustotal.com/gui/domain/enterpriseregistration.craven-college.ac.uk)**
* **[msoid.craven-college.ac.uk](https://www.virustotal.com/gui/domain/msoid.craven-college.ac.uk)**
* **[sip.craven-college.ac.uk](https://www.virustotal.com/gui/domain/sip.craven-college.ac.uk)**
* **[idp.craven-college.ac.uk](https://www.virustotal.com/gui/domain/idp.craven-college.ac.uk)**
* **[enrolment.craven-college.ac.uk](https://www.virustotal.com/gui/domain/enrolment.craven-college.ac.uk)**
* **[ns3.craven-college.ac.uk](https://www.virustotal.com/gui/domain/ns3.craven-college.ac.uk)**
* **[email.craven.ac.uk](https://www.virustotal.com/gui/domain/email.craven.ac.uk)**

**Conclusion:** The benign status of these infrastructure elements indicates that the institution itself is not serving malicious content directly. Instead, external threat vectors and infected client endpoints are attempting to leverage the college's digital footprint for unauthorized activity.

---

## Target (DOMAIN): [craven-college.ac.uk](https://www.virustotal.com/gui/domain/craven-college.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
- **Correlated Lookalike Sites (Same Favicon)**:
  - [88277a0771e55732ba1e7b0461f03d5d12c2276905fc12d2c7e35d5c6e8a6bb2](https://www.virustotal.com/gui/file/88277a0771e55732ba1e7b0461f03d5d12c2276905fc12d2c7e35d5c6e8a6bb2) (Type: FILE)
  - [4fcb02921de2407ba511eb4fb81e8f194a983994fe84a9a1dc15d3d6464ba704](https://www.virustotal.com/gui/file/4fcb02921de2407ba511eb4fb81e8f194a983994fe84a9a1dc15d3d6464ba704) (Type: FILE)
  - [eab80ae77357a0a19a10be087666ebd8ff332cdaa4936c39d4678877e7219bbe](https://www.virustotal.com/gui/file/eab80ae77357a0a19a10be087666ebd8ff332cdaa4936c39d4678877e7219bbe) (Type: FILE)
  - [0ae2176600bdd0498be2dca3450336f41ad17539cf633cd96ba451d045d2fde0](https://www.virustotal.com/gui/file/0ae2176600bdd0498be2dca3450336f41ad17539cf633cd96ba451d045d2fde0) (Type: FILE)
  - [7b5e683a3cab224e45f40577c551e80a3a9fcf0a799d1997825b6d11b5cf7d41](https://www.virustotal.com/gui/file/7b5e683a3cab224e45f40577c551e80a3a9fcf0a799d1997825b6d11b5cf7d41) (Type: FILE)
  - [be14c79015ac2002788c6565fafc0e46110fa663b5101465f9959fa8007a5634](https://www.virustotal.com/gui/file/be14c79015ac2002788c6565fafc0e46110fa663b5101465f9959fa8007a5634) (Type: FILE)
  - [14858594d80d53cb27b57fe745217a3740d560e7ae8f609596a9dffee1839171](https://www.virustotal.com/gui/file/14858594d80d53cb27b57fe745217a3740d560e7ae8f609596a9dffee1839171) (Type: FILE)
  - [bf4afbfd622e1f6d816b9f89941b77ecb728f8325a40ec6014f594ebb9ed2838](https://www.virustotal.com/gui/file/bf4afbfd622e1f6d816b9f89941b77ecb728f8325a40ec6014f594ebb9ed2838) (Type: FILE)
  - [879707322cbee51766e2e7bbe52cdb0c26dc608da12b0ff4dfec33590153d3fd](https://www.virustotal.com/gui/file/879707322cbee51766e2e7bbe52cdb0c26dc608da12b0ff4dfec33590153d3fd) (Type: FILE)
  - [e8768e5dcc74cbb72154728a26c820ecb12cac222114e7e9bcbaa222b5de7588](https://www.virustotal.com/gui/file/e8768e5dcc74cbb72154728a26c820ecb12cac222114e7e9bcbaa222b5de7588) (Type: FILE)
  - [6a44537c85a3fb6739a0603d120e132546730df30b2dfa2de09eb455ba1c41ee](https://www.virustotal.com/gui/file/6a44537c85a3fb6739a0603d120e132546730df30b2dfa2de09eb455ba1c41ee) (Type: FILE)
  - [21e8d8742c2ca46621a433a86756b30816331f8b709fd03ff459134c4ec79b9f](https://www.virustotal.com/gui/file/21e8d8742c2ca46621a433a86756b30816331f8b709fd03ff459134c4ec79b9f) (Type: FILE)
  - [ac917858bf89d4b0a1bca41340216847c2e7f7211ea99cab29820f2604631929](https://www.virustotal.com/gui/file/ac917858bf89d4b0a1bca41340216847c2e7f7211ea99cab29820f2604631929) (Type: FILE)
  - [b30b2ace2424a355a8978c9cd3fb6bfb3a6491abd797794cfb8ef731bc310390](https://www.virustotal.com/gui/file/b30b2ace2424a355a8978c9cd3fb6bfb3a6491abd797794cfb8ef731bc310390) (Type: FILE)
  - [66e3215cd734690ef5891cbfbf5f562c859360f2423bfb92581453a2aa51d2d6](https://www.virustotal.com/gui/file/66e3215cd734690ef5891cbfbf5f562c859360f2423bfb92581453a2aa51d2d6) (Type: FILE)
  - [7181300656abe300a9b5beca0484261528bbdec3b7dc12d59b39c80ed28f5e67](https://www.virustotal.com/gui/file/7181300656abe300a9b5beca0484261528bbdec3b7dc12d59b39c80ed28f5e67) (Type: FILE)
  - [ab86cc875d5b94ade652123321a02940d913170dd4c7bf4091744761fdf12a02](https://www.virustotal.com/gui/file/ab86cc875d5b94ade652123321a02940d913170dd4c7bf4091744761fdf12a02) (Type: FILE)
  - [35cbc1788929cf6eb7652a7879e47cc472056d8ab85a21cfa862e7cbd6826817](https://www.virustotal.com/gui/file/35cbc1788929cf6eb7652a7879e47cc472056d8ab85a21cfa862e7cbd6826817) (Type: FILE)
  - [89673213326501f3b5b24e9aa72e47b9d104616af2f60298d21e8403ef28e7f4](https://www.virustotal.com/gui/file/89673213326501f3b5b24e9aa72e47b9d104616af2f60298d21e8403ef28e7f4) (Type: FILE)
  - [37d5a0505d2cd2a88563183c4f66391cc3b1e2ebb7cc240722001ff14100a1c9](https://www.virustotal.com/gui/file/37d5a0505d2cd2a88563183c4f66391cc3b1e2ebb7cc240722001ff14100a1c9) (Type: FILE)

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.craven-college.ac.uk/](https://www.virustotal.com/gui/url/0475fca5a95884fba6029ef0a43fd945c40364d6c816cf894a77c2f3864a0d4d) *(Verdict: 0/92 malicious)*
  - [https://craven-college.ac.uk/](https://www.virustotal.com/gui/url/f66c1a8618dfd15c39affd1ec8581e3c82c178ed77d5ed3eda617250aacc1038) *(Verdict: 0/93 malicious)*
  - [http://www.craven-college.ac.uk/](https://www.virustotal.com/gui/url/b7942d9a43ec42c2c4b233ebef49c228f8b9ce3e98b3e8706ad2e5839b37d88b) *(Verdict: 0/91 malicious)*
  - [https://jobs.craven-college.ac.uk/](https://www.virustotal.com/gui/url/b5aeddfdec9cad42c3d9e41bf6d09df00819ddc5a22ffe3284e870ec2bab6f0c) *(Verdict: 0/97 malicious)*
  - [https://observer.craven-college.ac.uk/](https://www.virustotal.com/gui/url/8b100eb106800bd1256abc333f21e3b3e7c97e4bbbc3724fe03dfad03327111a) *(Verdict: 0/98 malicious)*
  - [https://apply.craven-college.ac.uk/](https://www.virustotal.com/gui/url/c8315247124dc7a80a09e976c4adcd186699291dbb1bcc9c2e8e16dd9bbb642a) *(Verdict: 0/97 malicious)*
  - [https://shop.craven-college.ac.uk/](https://www.virustotal.com/gui/url/f5fbc5d01c3af8e4dc1a6c84e320b03d2cdf20635faf80ab2f3be58e2e1170f6) *(Verdict: 0/97 malicious)*
  - [https://enrolments.craven-college.ac.uk/](https://www.virustotal.com/gui/url/fd0c9e255728ec905b02f6d8b6a67af70d3e5c20a0fdc796c1a8e0f579f90817) *(Verdict: 0/97 malicious)*
  - [http://craven-college.ac.uk/](https://www.virustotal.com/gui/url/166f8785b7fa53798ae4caa192a96b0c436932cf29fa63834b3598408c1d3f00) *(Verdict: 0/93 malicious)*
  - [http://part-time.craven-college.ac.uk/](https://www.virustotal.com/gui/url/3e333af17ea233d787b0d669c5e762dd252702e53188d1338402854bdcc9e785) *(Verdict: 0/96 malicious)*
  - [https://enrolment.craven-college.ac.uk/](https://www.virustotal.com/gui/url/4012305b6ed1083b5c5d070ec5ebd291ee4a80cc2ee55d145f21329611d7b8cf) *(Verdict: 0/96 malicious)*
- **Communicating Malicious Files**:
  - [%TEMP%\3174523315.exe (2318a6d8b46b...)](https://www.virustotal.com/gui/file/2318a6d8b46b51bb4afa9dc003633a86670b5d12063c0063eaf16542937bbf39) *(Verdict: 54/77 malicious)*
  - [%windir%\SysWOW64\wknttets\hfugawhx.exe (4766e20ad91f...)](https://www.virustotal.com/gui/file/4766e20ad91f05f8429153767fe4a3923b785298021bc97cb71b506584d28010) *(Verdict: 38/74 malicious)*
  - [C:\Users\user\AppData\Local\Temp\otphfiu.exe (80aa666757a2...)](https://www.virustotal.com/gui/file/80aa666757a220f258e1156883f033a9b60210f69c6a1e67b3a25ca2adb5b32f) *(Verdict: 62/78 malicious)*
  - [drop/1624d364c9e6f03545e5760f4f3 (f52fe0cb0648...)](https://www.virustotal.com/gui/file/f52fe0cb0648cf6fdb120ac2e49fdb42b0700b11f8427602cf1939996d6ff7fa) *(Verdict: 61/75 malicious)*
- **IP / Domain Resolutions**:
  - [51.132.208.74](https://www.virustotal.com/gui/ip-address/51.132.208.74) *(Date: 2021-05-17)*
  - [51.11.40.28](https://www.virustotal.com/gui/ip-address/51.11.40.28) *(Date: 2021-04-23)*
  - [212.219.3.222](https://www.virustotal.com/gui/ip-address/212.219.3.222) *(Date: 2020-03-19)*
  - [212.219.3.31](https://www.virustotal.com/gui/ip-address/212.219.3.31) *(Date: 2019-12-03)*
  - [212.219.3.11](https://www.virustotal.com/gui/ip-address/212.219.3.11) *(Date: 2018-06-01)*
  - [212.219.3.9](https://www.virustotal.com/gui/ip-address/212.219.3.9) *(Date: 2013-11-11)*
- **Subdomains**:
  - [portal.craven-college.ac.uk](https://www.virustotal.com/gui/domain/portal.craven-college.ac.uk)
  - [new.craven-college.ac.uk](https://www.virustotal.com/gui/domain/new.craven-college.ac.uk)
  - [prosolution.craven-college.ac.uk](https://www.virustotal.com/gui/domain/prosolution.craven-college.ac.uk)
  - [dashboard.craven-college.ac.uk](https://www.virustotal.com/gui/domain/dashboard.craven-college.ac.uk)
  - [horticulture.craven-college.ac.uk](https://www.virustotal.com/gui/domain/horticulture.craven-college.ac.uk)
  - [craven-college.ac.uk](https://www.virustotal.com/gui/domain/craven-college.ac.uk)
  - [fortiems.craven-college.ac.uk](https://www.virustotal.com/gui/domain/fortiems.craven-college.ac.uk)
  - [lyncdiscover.craven-college.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.craven-college.ac.uk)
  - [enterpriseenrollment.craven-college.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.craven-college.ac.uk)
  - [enterpriseregistration.craven-college.ac.uk](https://www.virustotal.com/gui/domain/enterpriseregistration.craven-college.ac.uk)
  - [msoid.craven-college.ac.uk](https://www.virustotal.com/gui/domain/msoid.craven-college.ac.uk)
  - [sip.craven-college.ac.uk](https://www.virustotal.com/gui/domain/sip.craven-college.ac.uk)
  - [idp.craven-college.ac.uk](https://www.virustotal.com/gui/domain/idp.craven-college.ac.uk)
  - [enrolment.craven-college.ac.uk](https://www.virustotal.com/gui/domain/enrolment.craven-college.ac.uk)
  - [ns3.craven-college.ac.uk](https://www.virustotal.com/gui/domain/ns3.craven-college.ac.uk)
---
## Target (DOMAIN): [craven.ac.uk](https://www.virustotal.com/gui/domain/craven.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://email.craven.ac.uk/](https://www.virustotal.com/gui/url/e6952bb678df5177abbcfb89b8769f4d3d4135ddd8fccf36ea288d896ec37ec0) *(Verdict: 0/97 malicious)*
  - [http://craven.ac.uk/](https://www.virustotal.com/gui/url/4b1012b9917fb36b5afb2062b3531ca6cfed41d67ab0b8b046b76e431a099d10) *(Verdict: 0/94 malicious)*
- **Subdomains**:
  - [email.craven.ac.uk](https://www.virustotal.com/gui/domain/email.craven.ac.uk)
---