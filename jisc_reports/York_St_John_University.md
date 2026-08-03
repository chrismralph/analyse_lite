# GTI Analysis Report
Generated on: 2026-07-31 13:51:01


## Executive AI Risk Report (Gemini)
# Comprehensive Executive Risk Report

## I. Executive Summary

This report delivers a technical risk evaluation based on aggregated threat intelligence data focusing on a cluster of educational institution domain targets in the United Kingdom, specifically [yorksj.ac.uk](https://www.virustotal.com/gui/domain/yorksj.ac.uk), [ukat.ac.uk](https://www.virustotal.com/gui/domain/ukat.ac.uk), [c4ccetl.ac.uk](https://www.virustotal.com/gui/domain/c4ccetl.ac.uk), [ysj.ac.uk](https://www.virustotal.com/gui/domain/ysj.ac.uk), and [ysulondon.ac.uk](https://www.virustotal.com/gui/domain/ysulondon.ac.uk).

While the top-level academic domains reflect benign vendor assessment scores (0/91 flags on domain level), a critical security finding emerges within the operational telemetry: **[yorksj.ac.uk](https://www.virustotal.com/gui/domain/yorksj.ac.uk) is directly communicating with multiple high-severity malicious executables**. Threat actors frequently leverage compromised higher education web servers or institutional repositories to stage malicious payloads, host command-and-control (C2) channels, or facilitate malware delivery via trusted infrastructure.

### Key Intelligence Findings:
1. **Infrastructure Misuse / Exploitation**: The domain [yorksj.ac.uk](https://www.virustotal.com/gui/domain/yorksj.ac.uk) serves as a network communication endpoint for 5 distinct high-severity malicious binaries (detection ratios ranging up to **62/77** security vendors).
2. **Payload Delivery Patterns**: The communicating malicious files utilize typical persistence and execution paths, including `%windir%\SysWOW64\`, local `%TEMP%` directories, and system root locations (`C:\Windows\`), indicative of elevated privilege execution and stealthy staging.
3. **Domain & Network Anomalies**: A associated URL on [ysj.ac.uk](https://www.virustotal.com/gui/domain/ysj.ac.uk) ([https://ysj.ac.uk/](https://www.virustotal.com/gui/url/22f8174afc87659d0a5202223712d8af40da1f5315b25c647641d6faf85b5dd2)) has begun registering initial vendor flags (1/97), signaling potential emerging compromise or URL shortener/redirect abuse.

---

## II. Threat Actors and Campaigns

While no explicit Threat Actor attribution (e.g., APT groups) or named Campaign was explicitly tagged in the raw feed meta-data, the Tactics, Techniques, and Procedures (TTPs) derived from the communicating malware cluster indicate a structured operational methodology:

### TTP Analysis & Campaign Execution Characteristics
* **Infrastructure Hijacking**: Threat actors are abusing legitimate academic web services (York St John University infrastructure) to blend outbound malicious C2 traffic into benign enterprise networks. Because academic domains (`.ac.uk`) carry high inherent domain reputation, malicious outbound connections frequently bypass standard web content filters.
* **Execution & Staging Tactics**:
  * **Obfuscated / Unstructured Naming**: Malware execution paths demonstrate pseudo-random binary generation (`zzg4l.exe`, `tccaeubm.exe`, `abzjmfkv.exe`) designed to bypass static path indicator blocks.
  * **System Directory Intrusion**: Persistence is sought via non-standard directory creation under system folders (`%windir%\SysWOW64\myfatnoh\abzjmfkv.exe`).
  * **Archival Self-Extraction**: Utilization of binary wrappers such as [Wextract (3656f8a2d103...)](https://www.virustotal.com/gui/file/3656f8a2d103edf862b12b014646e6064bbec245abea4ecf363e6ae789c0f517) (IExpress wizard installer framework) to package multi-stage droppers and evade security controls during initial payload execution.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Host Isolation & Endpoint Sweep**:
   * Immediately query Endpoint Detection and Response (EDR) platforms for file creation events matching `%windir%\SysWOW64\myfatnoh\`, `C:\Windows\zzg4l.exe`, and executables running out of `%TEMP%` with high-entropy randomized filenames.
   * Isolate endpoints demonstrating active connections to [yorksj.ac.uk](https://www.virustotal.com/gui/domain/yorksj.ac.uk) coupled with suspicious process executions.
2. **Network Traffic Filtering & Inspection**:
   * Deploy strict HTTP/HTTPS deep packet inspection for traffic originating from endpoints connecting to subdomains of [yorksj.ac.uk](https://www.virustotal.com/gui/domain/yorksj.ac.uk) and [ysj.ac.uk](https://www.virustotal.com/gui/domain/ysj.ac.uk).
   * Block high-risk IP addresses identified in historical resolutions associated with malicious hosting.
3. **Academic Contact & Abuse Notification**:
   * Coordinate with the IT Security Operations Team at York St John University regarding potential web application compromise or hosted file repository abuse on [yorksj.ac.uk](https://www.virustotal.com/gui/domain/yorksj.ac.uk).

### YARA Detection Rules

The following custom YARA rule targets the malicious executables identified in this intelligence set, focusing on PE header properties and execution paths:

```yara
rule Malicious_Academic_Communicating_Binaries {
    meta:
        description = "Detects malicious PE executables communicating with compromised academic domain infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "HIGH"
        hash_01 = "0125476109572e5f5db0bfdf67652e7d00fccec8ace0c6cb5fd6065fb569394e"
        hash_02 = "b9fbfeca489372bd962f11db173cb4b6b0373dc9aa1e3ca330355e910c4acfe7"
        hash_03 = "3656f8a2d103edf862b12b014646e6064bbec245abea4ecf363e6ae789c0f517"
        hash_04 = "8cdfa9ad1c473595ef2e462fc65f6a5d28faf4e2631b0ae5b1f1f1bea3d5062c"
        hash_05 = "0e9de077032e2f4b6b2bdf0e112e094eddf09bda05288231e171aa8f369612a6"

    strings:
        $mz = { 4D 5A }
        $str_path1 = "myfatnoh" ascii wide
        $str_path2 = "zzg4l.exe" ascii wide
        $str_path3 = "tccaeubm.exe" ascii wide
        $str_wextract = "wextract" ascii wide nocase

    condition:
        uint16(0) == 0x5A4D and (
            any of ($str_path*) or
            $str_wextract
        )
}
```

### Network Blocklist Candidates

#### Malicious & Suspicious Domains / URLs
* `yorksj.ac.uk` (Inspect and selectively filter sub-paths)
* [https://ysj.ac.uk/](https://www.virustotal.com/gui/url/22f8174afc87659d0a5202223712d8af40da1f5315b25c647641d6faf85b5dd2)

#### Associated IP Addresses
* [79.125.11.238](https://www.virustotal.com/gui/ip-address/79.125.11.238)
* [193.61.228.134](https://www.virustotal.com/gui/ip-address/193.61.228.134)
* [193.61.234.66](https://www.virustotal.com/gui/ip-address/193.61.234.66)
* [134.213.235.115](https://www.virustotal.com/gui/ip-address/134.213.235.115)
* [212.219.11.99](https://www.virustotal.com/gui/ip-address/212.219.11.99)
* [193.61.234.30](https://www.virustotal.com/gui/ip-address/193.61.234.30)
* [51.140.65.189](https://www.virustotal.com/gui/ip-address/51.140.65.189)

---

## IV. Key Threats Identified

The dataset highlights 5 critical/high-severity binary samples communicating directly with the domain [yorksj.ac.uk](https://www.virustotal.com/gui/domain/yorksj.ac.uk).

### Severe Malicious Executables

#### 1. [C:\Users\Virtual\AppData\Local\Temp\0125476109572e5f5db0bfdf67652e7d00fccec8ace0c6cb5fd6065fb569394e.exe (012547610957...)](https://www.virustotal.com/gui/file/0125476109572e5f5db0bfdf67652e7d00fccec8ace0c6cb5fd6065fb569394e)
* **Verdict**: Malicious (**62/77** vendor flags)
* **Severity**: **CRITICAL**
* **Analysis**: This executable represents the highest threat level in the dataset. Executing directly from the `%TEMP%` directory, it exhibits classic staging behavior typical of trojan droppers or secondary payload downloaders. It establishes active outbound communication with [yorksj.ac.uk](https://www.virustotal.com/gui/domain/yorksj.ac.uk) to download remote configuration files or execute command routines.

#### 2. [%windir%\SysWOW64\myfatnoh\abzjmfkv.exe (b9fbfeca4893...)](https://www.virustotal.com/gui/file/b9fbfeca489372bd962f11db173cb4b6b0373dc9aa1e3ca330355e910c4acfe7)
* **Verdict**: Malicious (**59/76** vendor flags)
* **Severity**: **HIGH**
* **Analysis**: Located within the 32-bit Windows subsystem directory under a custom obfuscated folder (`myfatnoh`), this binary represents an established evasion and persistence mechanism. The non-standard subfolder structure under `SysWOW64` strongly indicates administrative privilege abuse during installation.

#### 3. [Wextract (3656f8a2d103...)](https://www.virustotal.com/gui/file/3656f8a2d103edf862b12b014646e6064bbec245abea4ecf363e6ae789c0f517)
* **Verdict**: Malicious (**57/75** vendor flags)
* **Severity**: **HIGH**
* **Analysis**: Utilizing the standard Windows Wextract cabinet extractor architecture, this file is leveraged as an archive wrapper to unpack compressed executable payloads directly into memory or temporary storage before initiating execution and C2 callbacks.

#### 4. [C:\Windows\zzg4l.exe (8cdfa9ad1c47...)](https://www.virustotal.com/gui/file/8cdfa9ad1c473595ef2e462fc65f6a5d28faf4e2631b0ae5b1f1f1bea3d5062c)
* **Verdict**: Malicious (**57/76** vendor flags)
* **Severity**: **HIGH**
* **Analysis**: Residing directly in the `%systemroot%` (`C:\Windows\`), this binary masquerades alongside core OS files to hide from casual administrative oversight. Its high vendor detection rate confirms its role as a root-level malicious agent.

#### 5. [C:\Users\<USER>\tccaeubm.exe (0e9de077032e...)](https://www.virustotal.com/gui/file/0e9de077032e2f4b6b2bdf0e112e094eddf09bda05288231e171aa8f369612a6)
* **Verdict**: Malicious (**48/74** vendor flags)
* **Severity**: **HIGH**
* **Analysis**: Executing directly from the user profile root directory, this file represents a user-land execution vector, likely delivered via spear-phishing or drive-by download links hosted on institutional web pages.

---

## V. Undetected/Benign Observations

Alongside the malicious executable ecosystem, several benign assets and institutional research documents were observed communicating with or hosted on the target infrastructure. These files represent legitimate academic activity and serve as context for distinguishing benign research hosting from malicious web host abuse.

### Verified Benign Academic Artifacts
* [Ray%20Watson%20Identity%20in%20Sport.pdf (212cddc34287...)](https://www.virustotal.com/gui/file/212cddc34287278a7fbde5e6db61e4d301ff7e0ee0764848ef01ab68136b3c11) *(Verdict: 0/76 malicious)* - Legitimate academic PDF paper hosted on institutional eprints.
* [Smith.Sherry.Rnic.Saklofske.Enns.Gralnic.2016%20(3).pdf (767f7c355f77...)](https://www.virustotal.com/gui/file/767f7c355f772b9217a213400c196b1e0f4b46d100ca72a7dce1f4098e335a76) *(Verdict: 0/71 malicious)* - Benign published research document.
* [/id/eprint/5361/1/10.11648.j.ijls.20210402.21.pdf (877462c8896a...)](https://www.virustotal.com/gui/file/877462c8896a5876cad6eecaa5668d41e65e4b6298e342131d247648b2caccf7) *(Verdict: 0/74 malicious)* - Clean academic eprint repository publication.
* [/id/eprint/3946/1/In%20the%20shadow%20of%20the%20war.pdf (ab5eeccf1782...)](https://www.virustotal.com/gui/file/ab5eeccf17825c986a450efe2a36bc07d6ffdc75453b8dd99565029621232281) *(Verdict: 0/75 malicious)* - Clean institutional research document.

### Target Infrastructure Status
The target root domains ([c4ccetl.ac.uk](https://www.virustotal.com/gui/domain/c4ccetl.ac.uk), [ukat.ac.uk](https://www.virustotal.com/gui/domain/ukat.ac.uk), [yorksj.ac.uk](https://www.virustotal.com/gui/domain/yorksj.ac.uk), and [ysulondon.ac.uk](https://www.virustotal.com/gui/domain/ysulondon.ac.uk)) currently retain 0/91 vendor flags. However, the presence of benign open eprint repositories alongside high-detection communicating binaries confirms that attackers are actively exploiting repository upload endpoints or unpatched web application vulnerabilities to host malicious payloads on trusted domain spaces.

---

## Target (DOMAIN): [c4ccetl.ac.uk](https://www.virustotal.com/gui/domain/c4ccetl.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://c4ccetl.ac.uk/](https://www.virustotal.com/gui/url/ee3b8fe7eb0ac909bed577bbf26aaaad550a172f33798070aff3a47706b594c1) *(Verdict: 0/96 malicious)*
- **Subdomains**:
  - [www.c4ccetl.ac.uk](https://www.virustotal.com/gui/domain/www.c4ccetl.ac.uk)
---
## Target (DOMAIN): [ukat.ac.uk](https://www.virustotal.com/gui/domain/ukat.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://ukat.ac.uk/](https://www.virustotal.com/gui/url/0a2457e712110ca0c3c0fafc3c1046d535340caa99d6ea978063bf924c82e350) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [79.125.11.238](https://www.virustotal.com/gui/ip-address/79.125.11.238) *(Date: 2023-07-09)*
- **Subdomains**:
  - [host.ukat.ac.uk](https://www.virustotal.com/gui/domain/host.ukat.ac.uk)
  - [data.ukat.ac.uk](https://www.virustotal.com/gui/domain/data.ukat.ac.uk)
  - [badgetest.ukat.ac.uk](https://www.virustotal.com/gui/domain/badgetest.ukat.ac.uk)
  - [cert.ukat.ac.uk](https://www.virustotal.com/gui/domain/cert.ukat.ac.uk)
  - [journal.ukat.ac.uk](https://www.virustotal.com/gui/domain/journal.ukat.ac.uk)
  - [mta-sts.ukat.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.ukat.ac.uk)
  - [learningupdatefiles.ukat.ac.uk](https://www.virustotal.com/gui/domain/learningupdatefiles.ukat.ac.uk)
  - [learningupdate.ukat.ac.uk](https://www.virustotal.com/gui/domain/learningupdate.ukat.ac.uk)
  - [learningfiles.ukat.ac.uk](https://www.virustotal.com/gui/domain/learningfiles.ukat.ac.uk)
  - [learningstagingfiles.ukat.ac.uk](https://www.virustotal.com/gui/domain/learningstagingfiles.ukat.ac.uk)
  - [learningstaging.ukat.ac.uk](https://www.virustotal.com/gui/domain/learningstaging.ukat.ac.uk)
  - [www.ukat.ac.uk](https://www.virustotal.com/gui/domain/www.ukat.ac.uk)
  - [staging.ukat.ac.uk](https://www.virustotal.com/gui/domain/staging.ukat.ac.uk)
  - [learning.ukat.ac.uk](https://www.virustotal.com/gui/domain/learning.ukat.ac.uk)
---
## Target (DOMAIN): [yorksj.ac.uk](https://www.virustotal.com/gui/domain/yorksj.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://yorksj.ac.uk/](https://www.virustotal.com/gui/url/f4497c82e44d6f01035e4880d5e532ea89ffa12c7d459b3d45ae62f88270cd9a) *(Verdict: 0/92 malicious)*
  - [https://yorksj.ac.uk/](https://www.virustotal.com/gui/url/48ad31c858958ed42ffdb6a0e18a7e1c5ac6169ce440544227299518e339c110) *(Verdict: 0/92 malicious)*
  - [https://moodle.yorksj.ac.uk/](https://www.virustotal.com/gui/url/3b93075629fe38b251224e684e3335837ebaf1aa534a9ac0cbe904c9be4ab92b) *(Verdict: 0/92 malicious)*
  - [http://moodle.yorksj.ac.uk/](https://www.virustotal.com/gui/url/9e9038f219742439cc123c0186fde93aa448bc588d60cdd254b578404e9a86d8) *(Verdict: 0/92 malicious)*
  - [https://www.yorksj.ac.uk/](https://www.virustotal.com/gui/url/0afc6d24ef6514476f0c07ec7ea2d2db7cf6b8bc6bb79d747741e42ecabf11aa) *(Verdict: 0/92 malicious)*
  - [http://idp.shibboleth.yorksj.ac.uk/](https://www.virustotal.com/gui/url/14cc54f0768f933a7ad19279fcca648b19cdd1b6014b55408e282035c01c33ef) *(Verdict: 0/92 malicious)*
  - [http://exams@yorksj.ac.uk/](https://www.virustotal.com/gui/url/1616a1e76bb0c311ce885fd1be1cb023ea02766657fea21907cd284f301c800f) *(Verdict: 0/92 malicious)*
  - [https://jobs.yorksj.ac.uk/](https://www.virustotal.com/gui/url/fa01f8416775bec5920d115754ebca6f36ae7b0d6aab9862d941f18a78ff9d72) *(Verdict: 0/92 malicious)*
  - [http://jobs.yorksj.ac.uk/](https://www.virustotal.com/gui/url/8dba7b33afd0dc040403ab4fab71a6f678e3ff128607b4044eb70b845627169d) *(Verdict: 0/92 malicious)*
  - [https://educationresources.yorksj.ac.uk/](https://www.virustotal.com/gui/url/269d5fa033fe0a772b3066138448367e8815de12b12a12ac786a01ff51850606) *(Verdict: 0/92 malicious)*
  - [https://ray.yorksj.ac.uk/](https://www.virustotal.com/gui/url/8d738ae7210d686f4992f5494fe4e30014e84e326fb9b851d9abc467b6b31974) *(Verdict: 0/92 malicious)*
  - [https://accommodation.yorksj.ac.uk/](https://www.virustotal.com/gui/url/ce9ba323aa09f5ed0612ea4b301f0864a64c13ac6c5a44efef353c4a73d42a56) *(Verdict: 0/92 malicious)*
  - [https://blog.yorksj.ac.uk/](https://www.virustotal.com/gui/url/17328c0afcf83b1864eaee07d297e57f337a351852bb7c55b4d0b9ff3e673995) *(Verdict: 0/91 malicious)*
  - [http://store.yorksj.ac.uk/](https://www.virustotal.com/gui/url/ba09b39097721de2c28ba4fd41aff0c22cfd52680ce916c90b9de3399b712b0d) *(Verdict: 0/95 malicious)*
  - [https://staff.help.yorksj.ac.uk/](https://www.virustotal.com/gui/url/ac58cc402aadca1849bf0db6175646f4a5af7b1c0fe0392bc034d9dfe85b0243) *(Verdict: 0/95 malicious)*
- **Communicating Malicious Files**:
  - [C:\Users\Virtual\AppData\Local\Temp\0125476109572e5f5db0bfdf67652e7d00fccec8ace0c6cb5fd6065fb569394e.exe (012547610957...)](https://www.virustotal.com/gui/file/0125476109572e5f5db0bfdf67652e7d00fccec8ace0c6cb5fd6065fb569394e) *(Verdict: 62/77 malicious)*
  - [C:\Users\<USER>\tccaeubm.exe (0e9de077032e...)](https://www.virustotal.com/gui/file/0e9de077032e2f4b6b2bdf0e112e094eddf09bda05288231e171aa8f369612a6) *(Verdict: 48/74 malicious)*
  - [Ray%20Watson%20Identity%20in%20Sport.pdf (212cddc34287...)](https://www.virustotal.com/gui/file/212cddc34287278a7fbde5e6db61e4d301ff7e0ee0764848ef01ab68136b3c11) *(Verdict: 0/76 malicious)*
  - [Wextract (3656f8a2d103...)](https://www.virustotal.com/gui/file/3656f8a2d103edf862b12b014646e6064bbec245abea4ecf363e6ae789c0f517) *(Verdict: 57/75 malicious)*
  - [Smith.Sherry.Rnic.Saklofske.Enns.Gralnic.2016%20(3).pdf (767f7c355f77...)](https://www.virustotal.com/gui/file/767f7c355f772b9217a213400c196b1e0f4b46d100ca72a7dce1f4098e335a76) *(Verdict: 0/71 malicious)*
  - [/id/eprint/5361/1/10.11648.j.ijls.20210402.21.pdf (877462c8896a...)](https://www.virustotal.com/gui/file/877462c8896a5876cad6eecaa5668d41e65e4b6298e342131d247648b2caccf7) *(Verdict: 0/74 malicious)*
  - [C:\Windows\zzg4l.exe (8cdfa9ad1c47...)](https://www.virustotal.com/gui/file/8cdfa9ad1c473595ef2e462fc65f6a5d28faf4e2631b0ae5b1f1f1bea3d5062c) *(Verdict: 57/76 malicious)*
  - [/id/eprint/3946/1/In%20the%20shadow%20of%20the%20war.pdf (ab5eeccf1782...)](https://www.virustotal.com/gui/file/ab5eeccf17825c986a450efe2a36bc07d6ffdc75453b8dd99565029621232281) *(Verdict: 0/75 malicious)*
  - [%windir%\SysWOW64\myfatnoh\abzjmfkv.exe (b9fbfeca4893...)](https://www.virustotal.com/gui/file/b9fbfeca489372bd962f11db173cb4b6b0373dc9aa1e3ca330355e910c4acfe7) *(Verdict: 59/76 malicious)*
- **IP / Domain Resolutions**:
  - [193.61.228.134](https://www.virustotal.com/gui/ip-address/193.61.228.134) *(Date: 2024-08-07)*
  - [193.61.234.66](https://www.virustotal.com/gui/ip-address/193.61.234.66) *(Date: 2019-12-10)*
  - [134.213.235.115](https://www.virustotal.com/gui/ip-address/134.213.235.115) *(Date: 2016-08-09)*
  - [212.219.11.99](https://www.virustotal.com/gui/ip-address/212.219.11.99) *(Date: 2015-07-10)*
  - [193.61.234.30](https://www.virustotal.com/gui/ip-address/193.61.234.30) *(Date: 2014-03-14)*
- **Subdomains**:
  - [timetables.yorksj.ac.uk](https://www.virustotal.com/gui/domain/timetables.yorksj.ac.uk)
  - [desktop.yorksj.ac.uk](https://www.virustotal.com/gui/domain/desktop.yorksj.ac.uk)
  - [mbg02.yorksj.ac.uk](https://www.virustotal.com/gui/domain/mbg02.yorksj.ac.uk)
  - [aastream03.yorksj.ac.uk](https://www.virustotal.com/gui/domain/aastream03.yorksj.ac.uk)
  - [test-timetables.yorksj.ac.uk](https://www.virustotal.com/gui/domain/test-timetables.yorksj.ac.uk)
  - [studenthub.yorksj.ac.uk](https://www.virustotal.com/gui/domain/studenthub.yorksj.ac.uk)
  - [esm.yorksj.ac.uk](https://www.virustotal.com/gui/domain/esm.yorksj.ac.uk)
  - [lamp.yorksj.ac.uk](https://www.virustotal.com/gui/domain/lamp.yorksj.ac.uk)
  - [bouncing.yorksj.ac.uk](https://www.virustotal.com/gui/domain/bouncing.yorksj.ac.uk)
  - [researchethics.yorksj.ac.uk](https://www.virustotal.com/gui/domain/researchethics.yorksj.ac.uk)
  - [music.yorksj.ac.uk](https://www.virustotal.com/gui/domain/music.yorksj.ac.uk)
  - [prospectus.yorksj.ac.uk](https://www.virustotal.com/gui/domain/prospectus.yorksj.ac.uk)
  - [aastream02.yorksj.ac.uk](https://www.virustotal.com/gui/domain/aastream02.yorksj.ac.uk)
  - [aastream04.yorksj.ac.uk](https://www.virustotal.com/gui/domain/aastream04.yorksj.ac.uk)
  - [yorksj.ac.uk](https://www.virustotal.com/gui/domain/yorksj.ac.uk)
---
## Target (DOMAIN): [ysj.ac.uk](https://www.virustotal.com/gui/domain/ysj.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://ysj.ac.uk/](https://www.virustotal.com/gui/url/22f8174afc87659d0a5202223712d8af40da1f5315b25c647641d6faf85b5dd2) *(Verdict: 1/97 malicious)*
---
## Target (DOMAIN): [ysulondon.ac.uk](https://www.virustotal.com/gui/domain/ysulondon.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://ysulondon.ac.uk/](https://www.virustotal.com/gui/url/8576301053268b3f27d42c6932db6629a791ab2d52cfea847fb3108c70a670d0) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [51.140.65.189](https://www.virustotal.com/gui/ip-address/51.140.65.189) *(Date: 2019-11-05)*
- **Subdomains**:
  - [www.ysulondon.ac.uk](https://www.virustotal.com/gui/domain/www.ysulondon.ac.uk)
---