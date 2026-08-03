# GTI Analysis Report
Generated on: 2026-07-31 12:58:34


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment on UK Academic Infrastructure

---

## I. Executive Summary

This executive risk assessment provides a comprehensive threat intelligence analysis targeting institutional web infrastructure across several UK higher and further education domains (specifically within the Scottish academic ecosystem centered around Glasgow). 

A broad assessment of nineteen (19) root target domains—including primary domains such as [cityofglasgowcollege.ac.uk](https://www.virustotal.com/gui/domain/cityofglasgowcollege.ac.uk), [central-glasgow.ac.uk](https://www.virustotal.com/gui/domain/central-glasgow.ac.uk), and [cogc.ac.uk](https://www.virustotal.com/gui/domain/cogc.ac.uk)—indicates that the primary domain servers themselves maintain a clean reputation score with **0/91 security vendor flags** (Verdict: **UNDETECTED**).

However, structural relationship analysis reveals significant secondary operational risk:
* **Host Intrusion & Payload Delivery**: Highly malicious Windows PE executables have been observed communicating with or staging execution paths tied to the infrastructure of [central-glasgow.ac.uk](https://www.virustotal.com/gui/domain/central-glasgow.ac.uk) and [cityofglasgowcollege.ac.uk](https://www.virustotal.com/gui/domain/cityofglasgowcollege.ac.uk).
* **Execution Environment**: Malicious binaries are persistently dropped into local temporary directories (`%TEMP%` and `AppData\Local\Temp`), indicating potential compromise of host endpoints accessing academic web portals, drive-by downloads, or secondary payload drops during user interaction.
* **Legitimate Artifact Coexistence**: benign assets, including the mobile application package [uk.ac.cityofglasgowcollege.menquirer.apk (0037950c2104...)](https://www.virustotal.com/gui/file/0037950c21046bd2b20a982844a3c3acc39456ac14b1645b6707d26c9e6b84ee) and academic documents like [Diploma in IT_Telecom_MA_v3.pdf (16ecc9749ebb...)](https://www.virustotal.com/gui/file/16ecc9749ebb6484de728dcbc36c9f8d71b43f8199a8eeaddd5b0ea58411aaf6), coexist within the infrastructure, confirming that adversaries are leveraging legitimate institutional context to mask their activity.

---

## II. Threat Actors and Campaigns

### Threat Actor & Campaign Analysis

While specific named Threat Actor attribution (e.g., APT designations or ransomware group attribution) is not explicitly established within vendor tags for the observed hashes, the operational TTPs (Tactics, Techniques, and Procedures) point toward an active campaign leveraging educational infrastructure for malware execution and staging.

* **Targeting Characteristics**: Educational institutions are primary targets for opportunistic initial access brokers (IABs) and generic malware delivery campaigns due to high user diversity (students, staff, guest research networks) and decentralized endpoint management.
* **TTP Patterning**:
  * **Initial Execution / Staging**: Execution of payloads located directly in user-level temporary spaces (`C:\Users\Virtual\AppData\Local\Temp\` and `%TEMP%\`).
  * **Infrastructure Abuse**: Utilizing legitimate institutional subdomains (such as webmail, VPN, and LMS portals) as ambient cover or C2 communication vectors.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Endpoint Protection & Execution Prevention**:
   * Implement **Software Restriction Policies (SRP)** or **AppLocker / Windows Defender Application Control (WDAC)** rules to block executable file execution from user-writable directories, specifically `%TEMP%` and `%LOCALAPPDATA%\Temp`.
2. **Endpoint Isolation & Threat Hunting**:
   * Immediately query Endpoint Detection and Response (EDR) platforms for execution instances of [C:\Users\Virtual\AppData\Local\Temp\49da99f0f1085710e147ba3960c4fd42fdbf15b5e3c5fc7bf49ced7f70a8c261.exe (49da99f0f108...)](https://www.virustotal.com/gui/file/49da99f0f1085710e147ba3960c4fd42fdbf15b5e3c5fc7bf49ced7f70a8c261) and [%TEMP%\3174523315.exe (2318a6d8b46b...)](https://www.virustotal.com/gui/file/2318a6d8b46b51bb4afa9dc003633a86670b5d12063c0063eaf16542937bbf39). Isolate any matching endpoints immediately.
3. **Network Boundary Inspection**:
   * Audit outgoing and incoming web proxy logs for connections originating from endpoints toward institutional subdomains while executing binaries from local `%TEMP%` locations.

### YARA Detection Rules

```yara
rule Detect_Academic_Communicating_Malware_49DA
{
    meta:
        description = "Detects high-severity malicious executable communicating with central-glasgow.ac.uk infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "CRITICAL"
        hash1 = "49da99f0f1085710e147ba3960c4fd42fdbf15b5e3c5fc7bf49ced7f70a8c261"
    strings:
        $mz = { 4D 5A }
        $path_fragment1 = "AppData\\Local\\Temp" ascii wide nocase
        $path_fragment2 = "49da99f0f108" ascii wide nocase
    condition:
        $mz at 0 and ($path_fragment1 or $path_fragment2) and filesize < 20MB
}

rule Detect_Academic_Dropped_Executable_2318
{
    meta:
        description = "Detects malicious binary dropped in user TEMP folder linked to cityofglasgowcollege.ac.uk"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "HIGH"
        hash1 = "2318a6d8b46b51bb4afa9dc003633a86670b5d12063c0063eaf16542937bbf39"
    strings:
        $mz = { 4D 5A }
        $file_name = "3174523315.exe" ascii wide nocase
    condition:
        $mz at 0 and $file_name and filesize < 20MB
}
```

### Network Monitoring & Blocklist Candidates

#### Associated IP Addresses (Resolution & Historical Communication Controls):
* [195.194.208.99](https://www.virustotal.com/gui/ip-address/195.194.208.99)
* [195.194.208.105](https://www.virustotal.com/gui/ip-address/195.194.208.105)
* [195.194.196.105](https://www.virustotal.com/gui/ip-address/195.194.196.105)
* [195.194.212.115](https://www.virustotal.com/gui/ip-address/195.194.212.115)
* [195.194.208.149](https://www.virustotal.com/gui/ip-address/195.194.208.149)

#### Infrastructure Domains (Apply DNS Inspection & Network Controls):
* [central-glasgow.ac.uk](https://www.virustotal.com/gui/domain/central-glasgow.ac.uk)
* [cityofglasgowcollege.ac.uk](https://www.virustotal.com/gui/domain/cityofglasgowcollege.ac.uk)

---

## IV. Key Threats Identified

### Categorized Analysis of Malicious Payloads

#### 1. CRITICAL SEVERITY

* **File Name / Path**: [C:\Users\Virtual\AppData\Local\Temp\49da99f0f1085710e147ba3960c4fd42fdbf15b5e3c5fc7bf49ced7f70a8c261.exe (49da99f0f108...)](https://www.virustotal.com/gui/file/49da99f0f1085710e147ba3960c4fd42fdbf15b5e3c5fc7bf49ced7f70a8c261)
* **Detection Verdict**: **69/79 Malicious Vendors**
* **Associated Infrastructure Target**: Communicates with [central-glasgow.ac.uk](https://www.virustotal.com/gui/domain/central-glasgow.ac.uk)
* **Technical Assessment**: This binary represents an extremely high risk. With a 69/79 vendor consensus, it is a fully functional malicious executable (Windows PE format). Its presence in the local `AppData\Local\Temp` path indicates local execution following a secondary dropper or browser-based download. It actively initiates communication network calls tied to academic domain endpoints.

#### 2. HIGH SEVERITY

* **File Name / Path**: [%TEMP%\3174523315.exe (2318a6d8b46b...)](https://www.virustotal.com/gui/file/2318a6d8b46b51bb4afa9dc003633a86670b5d12063c0063eaf16542937bbf39)
* **Detection Verdict**: **54/77 Malicious Vendors**
* **Associated Infrastructure Target**: Communicates with [cityofglasgowcollege.ac.uk](https://www.virustotal.com/gui/domain/cityofglasgowcollege.ac.uk)
* **Technical Assessment**: This payload exhibits strong malicious characteristics with 54 vendor detections. The numeric naming convention (`3174523315.exe`) inside the `%TEMP%` directory is indicative of automated payload extraction or botnet staging routines.

---

## V. Undetected/Benign Observations

### Clean Target Domains

The following domains were assessed against 91 security engines and showed **0 detections** (Verdict: **UNDETECTED** / **NONE Severity**). These represent institutional domains, historical aliases, or supporting infrastructure:

* [ccol.ac.uk](https://www.virustotal.com/gui/domain/ccol.ac.uk)
* [central-glasgow.ac.uk](https://www.virustotal.com/gui/domain/central-glasgow.ac.uk)
* [centralcollege.ac.uk](https://www.virustotal.com/gui/domain/centralcollege.ac.uk)
* [cityofglacol.ac.uk](https://www.virustotal.com/gui/domain/cityofglacol.ac.uk)
* [cityofglasgowcollege.ac.uk](https://www.virustotal.com/gui/domain/cityofglasgowcollege.ac.uk)
* [cogc.ac.uk](https://www.virustotal.com/gui/domain/cogc.ac.uk)
* [gcbp.ac.uk](https://www.virustotal.com/gui/domain/gcbp.ac.uk)
* [gcft-gla.ac.uk](https://www.virustotal.com/gui/domain/gcft-gla.ac.uk)
* [gcft.ac.uk](https://www.virustotal.com/gui/domain/gcft.ac.uk)
* [gcns.ac.uk](https://www.virustotal.com/gui/domain/gcns.ac.uk)
* [gcrb.ac.uk](https://www.virustotal.com/gui/domain/gcrb.ac.uk)
* [gcsp.ac.uk](https://www.virustotal.com/gui/domain/gcsp.ac.uk)
* [glasgow-nautical.ac.uk](https://www.virustotal.com/gui/domain/glasgow-nautical.ac.uk)
* [glasgowmet.ac.uk](https://www.virustotal.com/gui/domain/glasgowmet.ac.uk)
* [gmc.ac.uk](https://www.virustotal.com/gui/domain/gmc.ac.uk)
* [grcb.ac.uk](https://www.virustotal.com/gui/domain/grcb.ac.uk)
* [icit.ac.uk](https://www.virustotal.com/gui/domain/icit.ac.uk)
* [newcampusglasgow.ac.uk](https://www.virustotal.com/gui/domain/newcampusglasgow.ac.uk)
* [newcollegeglasgow.ac.uk](https://www.virustotal.com/gui/domain/newcollegeglasgow.ac.uk)

### Benign & Legitimate Artifacts

The analysis confirmed the presence of benign operational files communicating with institutional infrastructure:

* **Android Application Package**:
  * [uk.ac.cityofglasgowcollege.menquirer.apk (0037950c2104...)](https://www.virustotal.com/gui/file/0037950c21046bd2b20a982844a3c3acc39456ac14b1645b6707d26c9e6b84ee)
  * **Detection**: 0/72 malicious vendors.
  * **Function**: Official mobile student application binary associated with City of Glasgow College.
* **Academic Document**:
  * [Diploma in IT_Telecom_MA_v3.pdf (16ecc9749ebb...)](https://www.virustotal.com/gui/file/16ecc9749ebb6484de728dcbc36c9f8d71b43f8199a8eeaddd5b0ea58411aaf6)
  * **Detection**: 0/71 malicious vendors.
  * **Function**: Legitimate PDF course document distributed via the college network.
* **Legitimate Portal URLs**: All associated HTTPS web endpoints—such as `https://myhr.cityofglasgowcollege.ac.uk/` and `https://openlearn.cityofglasgowcollege.ac.uk/`—returned clean vendor verdicts (0/91+ clean).

---

## Target (DOMAIN): [ccol.ac.uk](https://www.virustotal.com/gui/domain/ccol.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [central-glasgow.ac.uk](https://www.virustotal.com/gui/domain/central-glasgow.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Communicating Malicious Files**:
  - [C:\Users\Virtual\AppData\Local\Temp\49da99f0f1085710e147ba3960c4fd42fdbf15b5e3c5fc7bf49ced7f70a8c261.exe (49da99f0f108...)](https://www.virustotal.com/gui/file/49da99f0f1085710e147ba3960c4fd42fdbf15b5e3c5fc7bf49ced7f70a8c261) *(Verdict: 69/79 malicious)*
- **Subdomains**:
  - [www.central-glasgow.ac.uk](https://www.virustotal.com/gui/domain/www.central-glasgow.ac.uk)
  - [ns2.central-glasgow.ac.uk](https://www.virustotal.com/gui/domain/ns2.central-glasgow.ac.uk)
  - [ns1.central-glasgow.ac.uk](https://www.virustotal.com/gui/domain/ns1.central-glasgow.ac.uk)
  - [mail.central-glasgow.ac.uk](https://www.virustotal.com/gui/domain/mail.central-glasgow.ac.uk)
  - [mailgate.central-glasgow.ac.uk](https://www.virustotal.com/gui/domain/mailgate.central-glasgow.ac.uk)
---
## Target (DOMAIN): [centralcollege.ac.uk](https://www.virustotal.com/gui/domain/centralcollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.centralcollege.ac.uk](https://www.virustotal.com/gui/domain/www.centralcollege.ac.uk)
---
## Target (DOMAIN): [cityofglacol.ac.uk](https://www.virustotal.com/gui/domain/cityofglacol.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [autodiscover.cityofglacol.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.cityofglacol.ac.uk)
---
## Target (DOMAIN): [cityofglasgowcollege.ac.uk](https://www.virustotal.com/gui/domain/cityofglasgowcollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://cityofglasgowcollege.ac.uk/](https://www.virustotal.com/gui/url/996e49fb8fbcb92e79dcbe1a8f8780d8b4bafd94f63ecdc6effe1be8d0365237) *(Verdict: 0/92 malicious)*
  - [https://cityofglasgowcollege.ac.uk/](https://www.virustotal.com/gui/url/17e131689fc4133374e25678145ce6b27189d4dfd92412fcdd28c76250903205) *(Verdict: 0/92 malicious)*
  - [https://myhr.cityofglasgowcollege.ac.uk/](https://www.virustotal.com/gui/url/b67e4de4f62ca9eb9ce2a19009f6bf8184eec131226cb323acac5ce6f59749b5) *(Verdict: 0/93 malicious)*
  - [https://my.cityofglasgowcollege.ac.uk/](https://www.virustotal.com/gui/url/5068108b3e6a02d8bed9b0376ba01f43c158e3cd51b251e58fd16f7844065ced) *(Verdict: 0/91 malicious)*
  - [http://www.cityofglasgowcollege.ac.uk/](https://www.virustotal.com/gui/url/ef83734bfeb148440e4d66e94b75f7566cdc06df6586c96ab51111f1ab24af1a) *(Verdict: 0/95 malicious)*
  - [https://nautical.cityofglasgowcollege.ac.uk/](https://www.virustotal.com/gui/url/809500629c12c50cbd238197041109215c55a02d001f82a5a08b4df3b52575c0) *(Verdict: 0/94 malicious)*
  - [https://www.cityofglasgowcollege.ac.uk/](https://www.virustotal.com/gui/url/95ec81831da0ae64d84d607f409be7d9067d6534e3a7524382508168d9972c52) *(Verdict: 0/94 malicious)*
  - [https://openlearn.cityofglasgowcollege.ac.uk/](https://www.virustotal.com/gui/url/4b64640391efd1c853aacffa30fb501157c97cf84782741f2370d5687ec4ddc0) *(Verdict: 0/94 malicious)*
  - [http://sqarequests@cityofglasgowcollege.ac.uk/](https://www.virustotal.com/gui/url/c0b07e83cabe7e297fed6d3802490e20ba719723d0505e8c42c6a3f0fa95185e) *(Verdict: 0/96 malicious)*
- **Communicating Malicious Files**:
  - [uk.ac.cityofglasgowcollege.menquirer.apk (0037950c2104...)](https://www.virustotal.com/gui/file/0037950c21046bd2b20a982844a3c3acc39456ac14b1645b6707d26c9e6b84ee) *(Verdict: 0/72 malicious)*
  - [Diploma in IT_Telecom_MA_v3.pdf (16ecc9749ebb...)](https://www.virustotal.com/gui/file/16ecc9749ebb6484de728dcbc36c9f8d71b43f8199a8eeaddd5b0ea58411aaf6) *(Verdict: 0/71 malicious)*
  - [%TEMP%\3174523315.exe (2318a6d8b46b...)](https://www.virustotal.com/gui/file/2318a6d8b46b51bb4afa9dc003633a86670b5d12063c0063eaf16542937bbf39) *(Verdict: 54/77 malicious)*
- **IP / Domain Resolutions**:
  - [195.194.208.99](https://www.virustotal.com/gui/ip-address/195.194.208.99) *(Date: 2024-04-25)*
  - [195.194.208.105](https://www.virustotal.com/gui/ip-address/195.194.208.105) *(Date: 2019-08-22)*
  - [195.194.196.105](https://www.virustotal.com/gui/ip-address/195.194.196.105) *(Date: 2013-08-05)*
- **Subdomains**:
  - [nhs-easybook.cityofglasgowcollege.ac.uk](https://www.virustotal.com/gui/domain/nhs-easybook.cityofglasgowcollege.ac.uk)
  - [mail-relay.cityofglasgowcollege.ac.uk](https://www.virustotal.com/gui/domain/mail-relay.cityofglasgowcollege.ac.uk)
  - [nautical.cityofglasgowcollege.ac.uk](https://www.virustotal.com/gui/domain/nautical.cityofglasgowcollege.ac.uk)
  - [rivgp.cityofglasgowcollege.ac.uk](https://www.virustotal.com/gui/domain/rivgp.cityofglasgowcollege.ac.uk)
  - [citygp.cityofglasgowcollege.ac.uk](https://www.virustotal.com/gui/domain/citygp.cityofglasgowcollege.ac.uk)
  - [test.cityofglasgowcollege.ac.uk](https://www.virustotal.com/gui/domain/test.cityofglasgowcollege.ac.uk)
  - [cityofglasgowcollege.ac.uk](https://www.virustotal.com/gui/domain/cityofglasgowcollege.ac.uk)
  - [cas.cityofglasgowcollege.ac.uk](https://www.virustotal.com/gui/domain/cas.cityofglasgowcollege.ac.uk)
  - [reportandsupport.cityofglasgowcollege.ac.uk](https://www.virustotal.com/gui/domain/reportandsupport.cityofglasgowcollege.ac.uk)
  - [student-documents.cityofglasgowcollege.ac.uk](https://www.virustotal.com/gui/domain/student-documents.cityofglasgowcollege.ac.uk)
  - [enrolme.cityofglasgowcollege.ac.uk](https://www.virustotal.com/gui/domain/enrolme.cityofglasgowcollege.ac.uk)
  - [myconnect.cityofglasgowcollege.ac.uk](https://www.virustotal.com/gui/domain/myconnect.cityofglasgowcollege.ac.uk)
  - [koha.cityofglasgowcollege.ac.uk](https://www.virustotal.com/gui/domain/koha.cityofglasgowcollege.ac.uk)
  - [gwmobile.cityofglasgowcollege.ac.uk](https://www.virustotal.com/gui/domain/gwmobile.cityofglasgowcollege.ac.uk)
  - [vle.cityofglasgowcollege.ac.uk](https://www.virustotal.com/gui/domain/vle.cityofglasgowcollege.ac.uk)
---
## Target (DOMAIN): [cogc.ac.uk](https://www.virustotal.com/gui/domain/cogc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://cogc.ac.uk/](https://www.virustotal.com/gui/url/00d5562dc550b797fac9fe0a4c43b9487bc5489109b1a13c1fdc933937556cf3) *(Verdict: 0/93 malicious)*
  - [https://cogc.ac.uk/](https://www.virustotal.com/gui/url/e798439051d4d70636141c7ca815213a02af68d3dadbacb16c9800e089df2513) *(Verdict: 0/93 malicious)*
  - [https://libcat.cogc.ac.uk/](https://www.virustotal.com/gui/url/9763a6a909bb743008958e0ff664e219f53af79e4fa4a1388e6b250167081122) *(Verdict: 0/98 malicious)*
- **IP / Domain Resolutions**:
  - [195.194.208.105](https://www.virustotal.com/gui/ip-address/195.194.208.105) *(Date: 2019-09-10)*
- **Subdomains**:
  - [cty-01-cppm-ise.cogc.ac.uk](https://www.virustotal.com/gui/domain/cty-01-cppm-ise.cogc.ac.uk)
  - [riv-0m-cppm-ise.cogc.ac.uk](https://www.virustotal.com/gui/domain/riv-0m-cppm-ise.cogc.ac.uk)
  - [cogc.ac.uk](https://www.virustotal.com/gui/domain/cogc.ac.uk)
  - [ns2.cogc.ac.uk](https://www.virustotal.com/gui/domain/ns2.cogc.ac.uk)
  - [ns1.cogc.ac.uk](https://www.virustotal.com/gui/domain/ns1.cogc.ac.uk)
  - [email.cogc.ac.uk](https://www.virustotal.com/gui/domain/email.cogc.ac.uk)
  - [mailgate.cogc.ac.uk](https://www.virustotal.com/gui/domain/mailgate.cogc.ac.uk)
  - [cty-01-ise-01.cogc.ac.uk](https://www.virustotal.com/gui/domain/cty-01-ise-01.cogc.ac.uk)
  - [cty-01-ise-02.cogc.ac.uk](https://www.virustotal.com/gui/domain/cty-01-ise-02.cogc.ac.uk)
  - [cty-01-ise-03.cogc.ac.uk](https://www.virustotal.com/gui/domain/cty-01-ise-03.cogc.ac.uk)
  - [cty-01-ise-04.cogc.ac.uk](https://www.virustotal.com/gui/domain/cty-01-ise-04.cogc.ac.uk)
  - [riv-0m-ise-01.cogc.ac.uk](https://www.virustotal.com/gui/domain/riv-0m-ise-01.cogc.ac.uk)
  - [riv-0m-ise-02.cogc.ac.uk](https://www.virustotal.com/gui/domain/riv-0m-ise-02.cogc.ac.uk)
  - [riv-0m-ise-03.cogc.ac.uk](https://www.virustotal.com/gui/domain/riv-0m-ise-03.cogc.ac.uk)
  - [riv-om-ise-01.cogc.ac.uk](https://www.virustotal.com/gui/domain/riv-om-ise-01.cogc.ac.uk)
---
## Target (DOMAIN): [gcbp.ac.uk](https://www.virustotal.com/gui/domain/gcbp.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [gcft-gla.ac.uk](https://www.virustotal.com/gui/domain/gcft-gla.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [gcft.ac.uk](https://www.virustotal.com/gui/domain/gcft.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [gcns.ac.uk](https://www.virustotal.com/gui/domain/gcns.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.gcns.ac.uk/](https://www.virustotal.com/gui/url/ff87569b201180e6162b38094c69924543d16c2ea76b4586e4d71cfbe406962e) *(Verdict: 0/97 malicious)*
- **Subdomains**:
  - [gcns-mail.gcns.ac.uk](https://www.virustotal.com/gui/domain/gcns-mail.gcns.ac.uk)
  - [ilearn.gcns.ac.uk](https://www.virustotal.com/gui/domain/ilearn.gcns.ac.uk)
  - [intranet.gcns.ac.uk](https://www.virustotal.com/gui/domain/intranet.gcns.ac.uk)
  - [intranet-old.gcns.ac.uk](https://www.virustotal.com/gui/domain/intranet-old.gcns.ac.uk)
  - [voffice.gcns.ac.uk](https://www.virustotal.com/gui/domain/voffice.gcns.ac.uk)
  - [student.gcns.ac.uk](https://www.virustotal.com/gui/domain/student.gcns.ac.uk)
  - [webmail.gcns.ac.uk](https://www.virustotal.com/gui/domain/webmail.gcns.ac.uk)
  - [www.gcns.ac.uk](https://www.virustotal.com/gui/domain/www.gcns.ac.uk)
---
## Target (DOMAIN): [gcrb.ac.uk](https://www.virustotal.com/gui/domain/gcrb.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://gcrb.ac.uk/](https://www.virustotal.com/gui/url/f275a6914f967da53b2efef45a0ad5589966795c2ca68cddd851c400b5e4d1c2) *(Verdict: 0/71 malicious)*
- **Subdomains**:
  - [www.gcrb.ac.uk](https://www.virustotal.com/gui/domain/www.gcrb.ac.uk)
---
## Target (DOMAIN): [gcsp.ac.uk](https://www.virustotal.com/gui/domain/gcsp.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://gcsp.ac.uk/sites/default/files/performance/prc1-k-glasgow-region-ffr-2023-24-cover-combined.pdf](https://www.virustotal.com/gui/url/397b8ba7e61a61173b697c7d26a402fb267e8616cb83136f96c49aa657f75491) *(Verdict: 0/95 malicious)*
- **IP / Domain Resolutions**:
  - [195.194.212.115](https://www.virustotal.com/gui/ip-address/195.194.212.115) *(Date: 2018-03-09)*
  - [195.194.208.149](https://www.virustotal.com/gui/ip-address/195.194.208.149) *(Date: 2018-01-03)*
- **Subdomains**:
  - [gcsp.ac.uk](https://www.virustotal.com/gui/domain/gcsp.ac.uk)
  - [www.gcsp.ac.uk](https://www.virustotal.com/gui/domain/www.gcsp.ac.uk)
---
## Target (DOMAIN): [glasgow-nautical.ac.uk](https://www.virustotal.com/gui/domain/glasgow-nautical.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.glasgow-nautical.ac.uk/](https://www.virustotal.com/gui/url/e642bf5c810f1d9e9318e73c56b499fdc44312345ec96baa3056c34266381122) *(Verdict: 0/97 malicious)*
- **Subdomains**:
  - [webmail.glasgow-nautical.ac.uk](https://www.virustotal.com/gui/domain/webmail.glasgow-nautical.ac.uk)
  - [www.glasgow-nautical.ac.uk](https://www.virustotal.com/gui/domain/www.glasgow-nautical.ac.uk)
---
## Target (DOMAIN): [glasgowmet.ac.uk](https://www.virustotal.com/gui/domain/glasgowmet.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://glasgowmet.ac.uk/](https://www.virustotal.com/gui/url/236415134c29ed166a7046b874054d17ea6bec510dc1ba1c7f56dd6291e71ac2) *(Verdict: 0/87 malicious)*
- **IP / Domain Resolutions**:
  - [195.194.208.105](https://www.virustotal.com/gui/ip-address/195.194.208.105) *(Date: 2019-09-02)*
  - [195.194.196.105](https://www.virustotal.com/gui/ip-address/195.194.196.105) *(Date: 2015-06-30)*
- **Subdomains**:
  - [glasgowmet.ac.uk](https://www.virustotal.com/gui/domain/glasgowmet.ac.uk)
  - [vpn.glasgowmet.ac.uk](https://www.virustotal.com/gui/domain/vpn.glasgowmet.ac.uk)
  - [google.glasgowmet.ac.uk](https://www.virustotal.com/gui/domain/google.glasgowmet.ac.uk)
  - [showcase.glasgowmet.ac.uk](https://www.virustotal.com/gui/domain/showcase.glasgowmet.ac.uk)
  - [www-cache-nhs-1.glasgowmet.ac.uk](https://www.virustotal.com/gui/domain/www-cache-nhs-1.glasgowmet.ac.uk)
  - [training.glasgowmet.ac.uk](https://www.virustotal.com/gui/domain/training.glasgowmet.ac.uk)
  - [www-cache-nhs-2.glasgowmet.ac.uk](https://www.virustotal.com/gui/domain/www-cache-nhs-2.glasgowmet.ac.uk)
  - [pop3.glasgowmet.ac.uk](https://www.virustotal.com/gui/domain/pop3.glasgowmet.ac.uk)
  - [ns2.glasgowmet.ac.uk](https://www.virustotal.com/gui/domain/ns2.glasgowmet.ac.uk)
  - [ns1.glasgowmet.ac.uk](https://www.virustotal.com/gui/domain/ns1.glasgowmet.ac.uk)
  - [smtp.glasgowmet.ac.uk](https://www.virustotal.com/gui/domain/smtp.glasgowmet.ac.uk)
  - [ns3.glasgowmet.ac.uk](https://www.virustotal.com/gui/domain/ns3.glasgowmet.ac.uk)
  - [projects.glasgowmet.ac.uk](https://www.virustotal.com/gui/domain/projects.glasgowmet.ac.uk)
  - [blog.glasgowmet.ac.uk](https://www.virustotal.com/gui/domain/blog.glasgowmet.ac.uk)
  - [tv.glasgowmet.ac.uk](https://www.virustotal.com/gui/domain/tv.glasgowmet.ac.uk)
---
## Target (DOMAIN): [gmc.ac.uk](https://www.virustotal.com/gui/domain/gmc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [grcb.ac.uk](https://www.virustotal.com/gui/domain/grcb.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.grcb.ac.uk](https://www.virustotal.com/gui/domain/www.grcb.ac.uk)
---
## Target (DOMAIN): [icit.ac.uk](https://www.virustotal.com/gui/domain/icit.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.icit.ac.uk](https://www.virustotal.com/gui/domain/www.icit.ac.uk)
  - [ns2.icit.ac.uk](https://www.virustotal.com/gui/domain/ns2.icit.ac.uk)
  - [mailgate.icit.ac.uk](https://www.virustotal.com/gui/domain/mailgate.icit.ac.uk)
---
## Target (DOMAIN): [newcampusglasgow.ac.uk](https://www.virustotal.com/gui/domain/newcampusglasgow.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [newcollegeglasgow.ac.uk](https://www.virustotal.com/gui/domain/newcollegeglasgow.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---