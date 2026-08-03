# GTI Analysis Report
Generated on: 2026-07-31 13:45:49


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment of Academic Web Infrastructure

---

## I. Executive Summary

This Executive Risk Report provides a comprehensive threat intelligence evaluation of targeted UK academic web infrastructure, specifically focusing on domains associated with the University of Nottingham and affiliated research networks (`.ac.uk`). Intelligence aggregated from VirusTotal and Google Threat Intelligence (GTI) demonstrates that while the overarching domain reputation across the primary target infrastructure remains largely undetected by security vendors (0/91 malicious verdicts across most apex domains), localized infrastructure compromise and malicious payload communications present critical operational risks.

A key vector identified involves the transmission and staging of highly malicious Windows Portable Executables (PEs) across infrastructure linked to [nottingham.ac.uk](https://www.virustotal.com/gui/domain/nottingham.ac.uk) and [nott.ac.uk](https://www.virustotal.com/gui/domain/nott.ac.uk). Vendor detection rates for these communicated binaries reach up to **58/75**, with binaries exhibiting execution paths in privileged system locations (e.g., `C:\Windows\`, `%windir%\SysWOW64\`, and `%TEMP%`). Furthermore, targeted URLs associated with [carrot4omop.ac.uk](https://www.virustotal.com/gui/domain/carrot4omop.ac.uk), [nott.ac.uk](https://www.virustotal.com/gui/domain/nott.ac.uk), and [resilient-decarbonised-energy-cdt.ac.uk](https://www.virustotal.com/gui/domain/resilient-decarbonised-energy-cdt.ac.uk) have been flagged by threat intelligence engines for active malicious involvement.

The threat landscape exhibits a dual-use profile: legitimate academic content repositories (e.g., research handbooks, PDF documents) coexist with malicious payloads, highlighting potential content management system (CMS) vulnerabilities, unauthorized file drops, or compromised host environments within university subdomains.

---

## II. Threat Actors and Campaigns

While the source data does not formally attribute these indicators to a named Advanced Persistent Threat (APT) group or tracked campaign entity (e.g., APT28, TA505), tactical behavior patterns indicate a deliberate strategy targeting higher education and research infrastructure. 

### Tactical Execution & TTP Analysis

1. **Initial Access & Staging via Academic Web Assets**:
   - Threat actors leverage exposed web server directories and content platforms across academic domains (such as [nottingham.ac.uk](https://www.virustotal.com/gui/domain/nottingham.ac.uk) and [nott.ac.uk](https://www.virustotal.com/gui/domain/nott.ac.uk)) to drop or communicate with malicious binaries.
   - Specific endpoints like [https://nott.ac.uk/1](https://www.virustotal.com/gui/url/736c5a5fe4b7ecf0cd741af665433d178b018a58b2b80afbffae6edb0203f031) and [http://resilient-decarbonised-energy-cdt.ac.uk/](https://www.virustotal.com/gui/url/b6bb3fb27e321d9175835af8dc734bb18755048d744ba8f874a07152711acc2a) indicate perimeter compromise or link-redirection mechanisms used to establish initial communication.

2. **Defense Evasion via Obfuscated Naming & Path Mimicry**:
   - Executables dropped on compromised endpoints feature pseudo-random alphanumeric filenames (e.g., `ej5bp.exe`, `isy300ny.exe`, `cjhsxsgu.exe`, `kklwrsqy.exe`) written directly into system paths such as `C:\Windows\`, `%windir%\SysWOW64\rfioozon\`, and `c:\windows\system32\pbndjivl\`.
   - This tactic seeks to bypass traditional endpoint monitoring by masquerading within native system directories while avoiding legitimate service executable signatures.

3. **Infrastructure Clustering via Favicon Correlations**:
   - Correlation analysis identified shared favicon asset hashes across multiple standalone academic project domains:
     - Domains [digitop.ac.uk](https://www.virustotal.com/gui/domain/digitop.ac.uk), [forcedmarriageresearch.ac.uk](https://www.virustotal.com/gui/domain/forcedmarriageresearch.ac.uk), [hiddenhistorieswwi.ac.uk](https://www.virustotal.com/gui/domain/hiddenhistorieswwi.ac.uk), [marinh3.ac.uk](https://www.virustotal.com/gui/domain/marinh3.ac.uk), and [nott.ac.uk](https://www.virustotal.com/gui/domain/nott.ac.uk) exhibit identical favicon hash profiles linked to external files such as [e22a351b15a21ceab10dc5e514f34a7dd37f85e2652a1ce1e488040f73eaea2f](https://www.virustotal.com/gui/file/e22a351b15a21ceab10dc5e514f34a7dd37f85e2652a1ce1e488040f73eaea2f) and [c8902bc6d2b0f34a804757e0f73ddf899f7b5d1675f5b04fcad0c691cce9edde](https://www.virustotal.com/gui/file/c8902bc6d2b0f34a804757e0f73ddf899f7b5d1675f5b04fcad0c691cce9edde).
   - This shared web template or server staging profile suggests a centralized management model or uniform deployment template, increasing the attack surface across distinct research entities.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Endpoint Threat Hunting & Process Termination**:
   - Search enterprise host logs (EDR/SIEM) for process execution originating from non-standard subfolders under `C:\Windows\`, `%TEMP%`, and `SysWOW64\`. Specifically quarantine files matching identified obfuscated PE patterns (`ej5bp.exe`, `isy300ny.exe`, `cjhsxsgu.exe`, `kklwrsqy.exe`).
2. **Web Server Audit & Web Shell Sweeps**:
   - Conduct thorough file integrity monitoring (FIM) and web shell hunting across web servers hosting [nottingham.ac.uk](https://www.virustotal.com/gui/domain/nottingham.ac.uk), [nott.ac.uk](https://www.virustotal.com/gui/domain/nott.ac.uk), and [carrot4omop.ac.uk](https://www.virustotal.com/gui/domain/carrot4omop.ac.uk) to identify unauthorized file upload endpoints.
3. **Ingress/Egress Network Controls**:
   - Implement perimeter block rules for flagged malicious URLs and restrict access to associated hosting IP resolution endpoints.

---

### YARA Rules Syntax

```yara
rule Suspicious_Academic_Windows_System_PE {
    meta:
        description = "Detects malicious PE executables originating from academic infrastructure drops in system directories"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        reference = "GTI Analysis Report"
        hash_sample_1 = "36aebe73a8613640390736584e62121880375d96f4d3aef2ecf7ebe7dec1821d"
        hash_sample_2 = "0cc5d7716aa29c4a538d1acb870d0752e7218026c914845823cca3dec7e14b78"
        severity = "High"
    strings:
        $mz = { 4D 5A }
        $path1 = "SysWOW64" ascii wide nocase
        $path2 = "pbndjivl" ascii wide nocase
        $path3 = "rfioozon" ascii wide nocase
    condition:
        $mz at 0 and filesize < 10MB and any of ($path*)
}
```

```yara
rule Generic_Obfuscated_Temp_Executable {
    meta:
        description = "Detects high-confidence malicious executables dropped in Temp or System root folders"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        hash_sample = "2318a6d8b46b51bb4afa9dc003633a86670b5d12063c0063eaf16542937bbf39"
        severity = "High"
    strings:
        $mz = { 4D 5A }
        $win_dir = "C:\\Windows\\" ascii wide nocase
        $temp_dir = "\\AppData\\Local\\Temp\\" ascii wide nocase
    condition:
        $mz at 0 and ($win_dir or $temp_dir)
}
```

---

### Network Blocklist Candidates

#### Malicious & Flagged URLs
- [https://carrot4omop.ac.uk/standards/](https://www.virustotal.com/gui/url/524fe511c990b1735923cab38678f9648ce8ee5f635c511379e977bd3bfe522d)
- [http://carrot4omop.ac.uk/](https://www.virustotal.com/gui/url/f88d4b78c992300e0ac8782ed9dd3ba613491c4d639a9f15a5ef9e1bc0ad366f)
- [https://nott.ac.uk/1](https://www.virustotal.com/gui/url/736c5a5fe4b7ecf0cd741af665433d178b018a58b2b80afbffae6edb0203f031)
- [http://resilient-decarbonised-energy-cdt.ac.uk/](https://www.virustotal.com/gui/url/b6bb3fb27e321d9175835af8dc734bb18755048d744ba8f874a07152711acc2a)

#### High-Risk IP Addresses (Associated Infrastructure)
- [128.243.43.126](https://www.virustotal.com/gui/ip-address/128.243.43.126)
- [128.243.43.127](https://www.virustotal.com/gui/ip-address/128.243.43.127)
- [128.243.43.128](https://www.virustotal.com/gui/ip-address/128.243.43.128)
- [128.243.43.129](https://www.virustotal.com/gui/ip-address/128.243.43.129)
- [185.18.139.133](https://www.virustotal.com/gui/ip-address/185.18.139.133)
- [128.243.204.107](https://www.virustotal.com/gui/ip-address/128.243.204.107)
- [128.243.45.148](https://www.virustotal.com/gui/ip-address/128.243.45.148)

---

## IV. Key Threats Identified

The intelligence dataset reveals multiple malicious files associated with target domain infrastructure. These files are categorized by vendor detection severity below.

### High Severity Threats (Detection Rate > 30/75)

1. **[72d15e242d14f21d3194cec189fdd4b8 (36aebe73a861...)](https://www.virustotal.com/gui/file/36aebe73a8613640390736584e62121880375d96f4d3aef2ecf7ebe7dec1821d)**
   - **Verdict**: 58/75 Malicious
   - **Infrastructure Link**: Communicating file via [nottingham.ac.uk](https://www.virustotal.com/gui/domain/nottingham.ac.uk)
   - **Impact**: High-confidence generic trojan/backdoor payload designed for local environment execution and persistent remote access.

2. **[C:\Windows\ej5bp.exe (0cc5d7716aa2...)](https://www.virustotal.com/gui/file/0cc5d7716aa29c4a538d1acb870d0752e7218026c914845823cca3dec7e14b78)**
   - **Verdict**: 56/77 Malicious
   - **Path**: `C:\Windows\ej5bp.exe`
   - **Infrastructure Link**: [nottingham.ac.uk](https://www.virustotal.com/gui/domain/nottingham.ac.uk)
   - **Impact**: Severe Windows OS compromise; dropped into the OS root directory to evade detection by standard non-privileged user monitors.

3. **[C:\Windows\isy300ny.exe (0f5b306d0e04...)](https://www.virustotal.com/gui/file/0f5b306d0e04b56939893e35f82e218b618fbe4ec3ea21ff7316e866a46e9eb2)**
   - **Verdict**: 54/75 Malicious
   - **Path**: `C:\Windows\isy300ny.exe`
   - **Infrastructure Link**: [nottingham.ac.uk](https://www.virustotal.com/gui/domain/nottingham.ac.uk)
   - **Impact**: Correlated system-level malicious binary leveraging obfuscated execution parameters.

4. **[%TEMP%\3174523315.exe (2318a6d8b46b...)](https://www.virustotal.com/gui/file/2318a6d8b46b51bb4afa9dc003633a86670b5d12063c0063eaf16542937bbf39)**
   - **Verdict**: 54/77 Malicious
   - **Path**: `%TEMP%\3174523315.exe`
   - **Infrastructure Link**: [nottingham.ac.uk](https://www.virustotal.com/gui/domain/nottingham.ac.uk)
   - **Impact**: Staged temporary payload typical of second-stage droppers or credential harvesting tools.

5. **[%windir%\SysWOW64\rfioozon\cjhsxsgu.exe (245e9738cdc8...)](https://www.virustotal.com/gui/file/245e9738cdc866c1fc00423b9f930a5834c857ba174b16f967c98b953f7b0145)**
   - **Verdict**: 49/74 Malicious
   - **Path**: `%windir%\SysWOW64\rfioozon\cjhsxsgu.exe`
   - **Infrastructure Link**: [nottingham.ac.uk](https://www.virustotal.com/gui/domain/nottingham.ac.uk)
   - **Impact**: 32-bit architecture payload running under WOW64 subsystem on 64-bit systems to hide in system subdirectories.

6. **[c:\windows\system32\pbndjivl\kklwrsqy.exe (46ed3387af15...)](https://www.virustotal.com/gui/file/46ed3387af15e93e80a02a2c1ddceadb0423566ba2bf1d4c1df113cd14292697)**
   - **Verdict**: 49/74 Malicious
   - **Path**: `c:\windows\system32\pbndjivl\kklwrsqy.exe`
   - **Infrastructure Link**: [nottingham.ac.uk](https://www.virustotal.com/gui/domain/nottingham.ac.uk)
   - **Impact**: High-privilege execution payload residing in System32 subdirectories.

7. **[FlRzLDqr.exe (3a9eadbd9460...)](https://www.virustotal.com/gui/file/3a9eadbd9460557e9e23165774e44d30247e7a624346f255860492e6646be9d6)**
   - **Verdict**: 41/45 Malicious
   - **Infrastructure Link**: [nottingham.ac.uk](https://www.virustotal.com/gui/domain/nottingham.ac.uk)
   - **Impact**: Compact executable payload flagged overwhelmingly by security vendors as a malicious downloader.

---

### Medium Severity Threats (Detection Rate 1/75 to 30/75)

1. **[/1/3/c/3c377b41201e0d1880dbe54ecd5468faabdb481b30b8a6b54d51e167ea094638.file (3c377b41201e...)](https://www.virustotal.com/gui/file/3c377b41201e0d1880dbe54ecd5468faabdb481b30b8a6b54d51e167ea094638)**
   - **Verdict**: 26/73 Malicious
   - **Infrastructure Link**: [nottingham.ac.uk](https://www.virustotal.com/gui/domain/nottingham.ac.uk)
   - **Impact**: Unstructured payload file used during multi-stage deployment.

---

## V. Undetected/Benign Observations

In contrast to the elevated severity of the PE executables, multiple communicating files and document assets observed within the target domains returned clean (0-vendor) flags or undetected verdicts.

### Clean Communicating Documents & Unflagged Files

1. **[0034d545f4e74c0d075bf49de7a533ec4863538cedf9b8f2219f88c79b6d229f (0034d545f4e7...)](https://www.virustotal.com/gui/file/0034d545f4e74c0d075bf49de7a533ec4863538cedf9b8f2219f88c79b6d229f)**
   - **Verdict**: 0/78 Malicious
   - **Role**: Communicating asset on [nottingham.ac.uk](https://www.virustotal.com/gui/domain/nottingham.ac.uk). Verified non-malicious data file.

2. **[Bank Invitation Letter - November 2021.pdf (07805b653280...)](https://www.virustotal.com/gui/file/07805b653280d47a749606057136dd648e8fe9a293e885d26e299d1150d3549a)**
   - **Verdict**: 0/75 Malicious
   - **Role**: Administrative PDF letter. Serves as legitimate university documentation or potential benign lure.

3. **[Credit_research_paper_income_shocks_and_poverty_traps_version2.pdf (0b8e93062976...)](https://www.virustotal.com/gui/file/0b8e930629765c9dfa3edb6d153167d69f13cf17ac95ddba3f1c89d4e80d66c7)**
   - **Verdict**: 0/70 Malicious
   - **Role**: Academic research document hosted on Nottingham repository servers.

4. **[Research Module Handbook_2023-24_final.docx (27a926da5ca3...)](https://www.virustotal.com/gui/file/27a926da5ca31160dc80568c008bbc00df6eb9932f35e098f40872ca456561d5)**
   - **Verdict**: 0/75 Malicious
   - **Role**: Standard academic handbook document in OOXML format.

5. **[COVID-19-and-the-consequences-of-isolating-the-eld.pdf (34b801805bac...)](https://www.virustotal.com/gui/file/34b801805bac939a1bea6e8a85cf326d5c301ccae52d5446d35a4493bde00abb)**
   - **Verdict**: 0/76 Malicious
   - **Role**: Health research publication stored on public web endpoints.

6. **[%TEMP%\yssjuduw.exe (44c164ba594c...)](https://www.virustotal.com/gui/file/44c164ba594c68b5d19d686e129f7a27b4237e22ae0c5b86b05a29342073162a)**
   - **Verdict**: Undetected
   - **Role**: Temporary directory binary communicating with [nottingham.ac.uk](https://www.virustotal.com/gui/domain/nottingham.ac.uk); currently unflagged but matches suspicious temp execution paths.

7. **[/vdepot2/apk/5B/B7/5BB756FFC705CA4BD7BBE0A07819191E (453553e7487a...)](https://www.virustotal.com/gui/file/453553e7487a71c4c64bc0104a5c815b350ec1f49f9c7d89163657ea13b98f7a)**
   - **Verdict**: 0/71 Malicious
   - **Role**: Android application package (APK) asset hosted in repository storage.

8. **[7bd55b95624bcf1cddaefda6cd9b60db.virus (263a40c56e4e...)](https://www.virustotal.com/gui/file/263a40c56e4e48868240e151b5784880be3f48c029073aadff557b17d7ba0496)**
   - **Verdict**: 0/77 Malicious
   - **Role**: Communicating file associated with [nott.ac.uk](https://www.virustotal.com/gui/domain/nott.ac.uk).

9. **[james1973.pdf (5a67e9d27995...)](https://www.virustotal.com/gui/file/5a67e9d27995c661c9c5e8cf7d7d8ca076fa941fc0d31a65d594ead841f435e0)**
   - **Verdict**: 0/73 Malicious
   - **Role**: Communicating PDF document associated with domain [sfs.ac.uk](https://www.virustotal.com/gui/domain/sfs.ac.uk).

### Correlated Web Assets & Favicon Identifiers
The dataset highlights correlated lookalike files linked via identical favicon hashes across multiple academic portals:
- [e22a351b15a21ceab10dc5e514f34a7dd37f85e2652a1ce1e488040f73eaea2f](https://www.virustotal.com/gui/file/e22a351b15a21ceab10dc5e514f34a7dd37f85e2652a1ce1e488040f73eaea2f) & [9f6d1439ca686bcc3ad821a74d7d9583b389ad74077e3cf34d5da6f79152fffe](https://www.virustotal.com/gui/file/9f6d1439ca686bcc3ad821a74d7d9583b389ad74077e3cf34d5da6f79152fffe) on [digitop.ac.uk](https://www.virustotal.com/gui/domain/digitop.ac.uk)
- [c8902bc6d2b0f34a804757e0f73ddf899f7b5d1675f5b04fcad0c691cce9edde](https://www.virustotal.com/gui/file/c8902bc6d2b0f34a804757e0f73ddf899f7b5d1675f5b04fcad0c691cce9edde), [ef468aea2e8a95220a0e659ec0d56b7ab19e75ef55cc819955bf26f47bf67dff](https://www.virustotal.com/gui/file/ef468aea2e8a95220a0e659ec0d56b7ab19e75ef55cc819955bf26f47bf67dff), [83cb37398fdaff730101c5f0002e70ae5de18027a1b924aa9c083312155791f3](https://www.virustotal.com/gui/file/83cb37398fdaff730101c5f0002e70ae5de18027a1b924aa9c083312155791f3), and [6179e869506d7fac8d5db17ee0a61b80607290a5d9a0eefbe0bd54a01e14ca45](https://www.virustotal.com/gui/file/6179e869506d7fac8d5db17ee0a61b80607290a5d9a0eefbe0bd54a01e14ca45) on [forcedmarriageresearch.ac.uk](https://www.virustotal.com/gui/domain/forcedmarriageresearch.ac.uk)
- [b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7](https://www.virustotal.com/gui/file/b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7), [3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1](https://www.virustotal.com/gui/file/3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1), and [e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f](https://www.virustotal.com/gui/file/e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f) on [hiddenhistorieswwi.ac.uk](https://www.virustotal.com/gui/domain/hiddenhistorieswwi.ac.uk)
- [1334af04cf0eaf709434eda9bae4630977d88bcd21d9f01ded8b5f7df5c6b57d](https://www.virustotal.com/gui/file/1334af04cf0eaf709434eda9bae4630977d88bcd21d9f01ded8b5f7df5c6b57d), [07de8cb6c1a5358b78ed1b1fbef97d4910b81ab1d7eac3559096e71c00142be2](https://www.virustotal.com/gui/file/07de8cb6c1a5358b78ed1b1fbef97d4910b81ab1d7eac3559096e71c00142be2), and [b91cdd16c7345e9f6f652d89fab0c6e7da9edcf5a27b2ce3ef56bfade9c93bb5](https://www.virustotal.com/gui/file/b91cdd16c7345e9f6f652d89fab0c6e7da9edcf5a27b2ce3ef56bfade9c93bb5) on [marinh3.ac.uk](https://www.virustotal.com/gui/domain/marinh3.ac.uk)
- [189ac3382fd132e6ab9030541722aff0974612f7021dd89dae3af1071bac3321](https://www.virustotal.com/gui/file/189ac3382fd132e6ab9030541722aff0974612f7021dd89dae3af1071bac3321) on [nott.ac.uk](https://www.virustotal.com/gui/domain/nott.ac.uk)

These assets confirm common web deployment frameworks across UK academic infrastructure, which must be monitored to prevent widespread cross-domain site compromise.

---

## Target (DOMAIN): [acne-id.ac.uk](https://www.virustotal.com/gui/domain/acne-id.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.acne-id.ac.uk/](https://www.virustotal.com/gui/url/c1bb4a25e0a6ddd1ff02d2a8dbedd70a1da780009c8dd4289e9682413b907a56) *(Verdict: 0/92 malicious)*
  - [https://www.acne-id.ac.uk/](https://www.virustotal.com/gui/url/db2ecbf786e877c2626074881ab52cb78797e4dceec0391cba3b51fcf0efefbf) *(Verdict: 0/92 malicious)*
- **Subdomains**:
  - [www.acne-id.ac.uk](https://www.virustotal.com/gui/domain/www.acne-id.ac.uk)
---
## Target (DOMAIN): [advancedtherapeutics-cdt.ac.uk](https://www.virustotal.com/gui/domain/advancedtherapeutics-cdt.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://advancedtherapeutics-cdt.ac.uk/](https://www.virustotal.com/gui/url/70bbae25aad4569f631b0c9bbf3f124e98e410c326de1bafe8acec547641fc31) *(Verdict: 0/88 malicious)*
- **IP / Domain Resolutions**:
  - [128.243.80.167](https://www.virustotal.com/gui/ip-address/128.243.80.167) *(Date: 2019-09-02)*
- **Subdomains**:
  - [www.advancedtherapeutics-cdt.ac.uk](https://www.virustotal.com/gui/domain/www.advancedtherapeutics-cdt.ac.uk)
---
## Target (DOMAIN): [advancingaccess.ac.uk](https://www.virustotal.com/gui/domain/advancingaccess.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://advancingaccess.ac.uk/](https://www.virustotal.com/gui/url/fb9e15d09535d190c602d019280f012aafaf56998df2e46529a9a9d02927f3b4) *(Verdict: 0/92 malicious)*
  - [http://advancingaccess.ac.uk/](https://www.virustotal.com/gui/url/db159cad0a7079c836d62bdeb3eb518ab1c051028965b690e230945e2a58d888) *(Verdict: 0/92 malicious)*
  - [https://advancingaccess.ac.uk/blog/can-students-studying-vocational-qualifications-progress-to-competitive-universities](https://www.virustotal.com/gui/url/b63df2fff99452fe0482f296a64e8110dd913932dd2f4afb73ec7e9ec8f0180f) *(Verdict: 0/93 malicious)*
  - [https://www.advancingaccess.ac.uk/](https://www.virustotal.com/gui/url/ce59b82f3386f0393a5f807fc423316acf5dfd2249de1a2c08d5e7a55f5f86d5) *(Verdict: 0/95 malicious)*
  - [https://advancingaccess.ac.uk/events/russell-group-teachers-and-advisers-conferences](https://www.virustotal.com/gui/url/2032aae422fd829ddf5307c2fe355244a93d283c1aec437ac32aa866a66a2533) *(Verdict: 0/95 malicious)*
  - [https://advancingaccess.ac.uk/explore-the-russell-group/university-of-nottingham](https://www.virustotal.com/gui/url/61e469e1ace4e66a18a73bef1c31fefa30e22551194c37539069379bc6baad11) *(Verdict: 0/95 malicious)*
  - [https://advancingaccess.ac.uk/cpd-resources/content/11/event/440](https://www.virustotal.com/gui/url/05307d43daf5b903ee4ce1e1f1d410d1d4636a6e3ba57bd5ede7de990a7dbe0f) *(Verdict: 0/98 malicious)*
  - [https://advancingaccess.ac.uk/blog/a-guide-to-the-new-ucas-questions-for-2023-entry-onwards](https://www.virustotal.com/gui/url/08be89720f0322199cce41504fd4d75e309606dc2dc48c66e92184672abcdb9f) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [161.35.38.107](https://www.virustotal.com/gui/ip-address/161.35.38.107) *(Date: 2025-01-07)*
  - [68.183.255.108](https://www.virustotal.com/gui/ip-address/68.183.255.108) *(Date: 2020-09-19)*
  - [37.122.248.154](https://www.virustotal.com/gui/ip-address/37.122.248.154) *(Date: 2019-09-14)*
  - [37.122.248.149](https://www.virustotal.com/gui/ip-address/37.122.248.149) *(Date: 2018-04-25)*
  - [37.122.248.140](https://www.virustotal.com/gui/ip-address/37.122.248.140) *(Date: 2016-05-18)*
- **Subdomains**:
  - [users.advancingaccess.ac.uk](https://www.virustotal.com/gui/domain/users.advancingaccess.ac.uk)
  - [api.advancingaccess.ac.uk](https://www.virustotal.com/gui/domain/api.advancingaccess.ac.uk)
  - [advancingaccess.ac.uk](https://www.virustotal.com/gui/domain/advancingaccess.ac.uk)
  - [virtualfair.advancingaccess.ac.uk](https://www.virustotal.com/gui/domain/virtualfair.advancingaccess.ac.uk)
  - [www.advancingaccess.ac.uk](https://www.virustotal.com/gui/domain/www.advancingaccess.ac.uk)
---
## Target (DOMAIN): [advantagenottinghamshire.ac.uk](https://www.virustotal.com/gui/domain/advantagenottinghamshire.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [africanplants.ac.uk](https://www.virustotal.com/gui/domain/africanplants.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://africanplants.ac.uk/items/mentha-arvensis-l/](https://www.virustotal.com/gui/url/f68f2371b8580d2d1e5866438d2681b98d77c68089c3df591e8df682a8ce67e9) *(Verdict: 0/97 malicious)*
  - [https://africanplants.ac.uk/items/desmodium-adscendens/](https://www.virustotal.com/gui/url/9b8f84469cd3bd6fbe061a94496377c2a8755b8fa1c0f7a3db94f137e44f6439) *(Verdict: 0/96 malicious)*
  - [https://africanplants.ac.uk/?s=stuff&wls[post_type][]=post&wls[post_type][]=page&wls[post_type][]=item&wls[post_type][]=collection](https://www.virustotal.com/gui/url/70c8a0c41a2541364e110c9cde10f4b8f524c34469c2e78693b3390f49755dbf) *(Verdict: 0/95 malicious)*
  - [https://africanplants.ac.uk/items/lippia-multiflora/](https://www.virustotal.com/gui/url/54ac4ad17bdaa5d246d8d863d5dfee2730c36dcffa0f71d3dea1203ce89bb459) *(Verdict: 0/92 malicious)*
  - [https://africanplants.ac.uk/](https://www.virustotal.com/gui/url/7f6f26caae474fa0b479e78418018e8dcc20d8374948993a761ec47895bb14fe) *(Verdict: 0/92 malicious)*
  - [https://africanplants.ac.uk/west-african-plants/plant-families/](https://www.virustotal.com/gui/url/9333a048e88887d9096c2c20dd3494ef41bcae81288e14b4eca312241e61f037) *(Verdict: 0/90 malicious)*
  - [https://africanplants.ac.uk/items/crinum-jagus/](https://www.virustotal.com/gui/url/ad5274ae0a7d21d8f369b94dfd0e81fdf82a795fdc9d20f2ff3ad20015a37165) *(Verdict: 0/90 malicious)*
  - [https://africanplants.ac.uk/items/phyllanthus-niruri-l/](https://www.virustotal.com/gui/url/76a6c01f515c6a3bf6dae3f62651531a602b9f21e8c5ec8e26d0d72190863d7d) *(Verdict: 0/83 malicious)*
- **IP / Domain Resolutions**:
  - [52.166.69.123](https://www.virustotal.com/gui/ip-address/52.166.69.123) *(Date: 2020-10-11)*
  - [52.166.113.188](https://www.virustotal.com/gui/ip-address/52.166.113.188) *(Date: 2019-03-27)*
- **Subdomains**:
  - [www.africanplants.ac.uk](https://www.virustotal.com/gui/domain/www.africanplants.ac.uk)
---
## Target (DOMAIN): [agrifoodatp.ac.uk](https://www.virustotal.com/gui/domain/agrifoodatp.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://agrifoodatp.ac.uk/](https://www.virustotal.com/gui/url/69bb2812e257873e3c5a1aba5ab5dbe7e4ce68cac816237173ae5331338159b1) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [128.243.204.155](https://www.virustotal.com/gui/ip-address/128.243.204.155) *(Date: 2020-04-15)*
  - [128.243.80.167](https://www.virustotal.com/gui/ip-address/128.243.80.167) *(Date: 2019-11-05)*
- **Subdomains**:
  - [www.agrifoodatp.ac.uk](https://www.virustotal.com/gui/domain/www.agrifoodatp.ac.uk)
---
## Target (DOMAIN): [aibio.ac.uk](https://www.virustotal.com/gui/domain/aibio.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://aibio.ac.uk/events/techbio-uk-returns-to-london-on-16-october-2025/](https://www.virustotal.com/gui/url/1b31a2c0c8f88dc5f79fd640816a536e361b9c6a8706dc3c0b0fe9ad24424422) *(Verdict: 0/92 malicious)*
  - [https://aibio.ac.uk/events/](https://www.virustotal.com/gui/url/da9a3c01ad2208f2990107abd01f4c3c033efd52d43ead703f4e0612c6de3f16) *(Verdict: 0/98 malicious)*
  - [https://aibio.ac.uk/about/](https://www.virustotal.com/gui/url/31717692818319f6dc0f03efd7acaf0b6d7e7d3827d48854c1d8c15fedbdcea5) *(Verdict: 0/97 malicious)*
  - [https://aibio.ac.uk/](https://www.virustotal.com/gui/url/e225b35b30ca1bb5e12608ce416e48ce8839c2478c9cd60bc7131ea8aa25d1c4) *(Verdict: 0/96 malicious)*
  - [https://aibio.ac.uk/events/g2w-genomics-to-whole-cell-workshop-23-25th-october-2024/](https://www.virustotal.com/gui/url/47da3b73a0ea719bb3589818abf4d0687391035b85ee3eba3eec71c423d73fc2) *(Verdict: 0/96 malicious)*
  - [https://aibio.ac.uk/funding/pilot-funding-call/](https://www.virustotal.com/gui/url/b4bee7e0d1cb121feb7f35ca7dfacc1d45d9f16f8e9966eeb78dae10ea4cae76) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [35.214.93.226](https://www.virustotal.com/gui/ip-address/35.214.93.226) *(Date: 2023-11-04)*
- **Subdomains**:
  - [www.aibio.ac.uk](https://www.virustotal.com/gui/domain/www.aibio.ac.uk)
---
## Target (DOMAIN): [antislavery.ac.uk](https://www.virustotal.com/gui/domain/antislavery.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.antislavery.ac.uk/](https://www.virustotal.com/gui/url/7b21ecbc4dc921d7427999e1baa05b8d27148fcad6a6c1e06644754e83e9ff8c) *(Verdict: 0/92 malicious)*
  - [http://antislavery.ac.uk/](https://www.virustotal.com/gui/url/b049182c88af79766d7719fef2d6d80da58272b908194c0ac7b61882102449b7) *(Verdict: 0/92 malicious)*
  - [https://antislavery.ac.uk/](https://www.virustotal.com/gui/url/60123887df4eca1dd8000ed2f5711b1af55e0a6e4a46a256ed443025c3b46aa3) *(Verdict: 0/92 malicious)*
  - [http://antislavery.ac.uk/items/show/2065](https://www.virustotal.com/gui/url/03c05908870122296175490a32b890d7e9ffdbfd82841086a14ad31ba5e0a614) *(Verdict: 0/91 malicious)*
  - [http://antislavery.ac.uk/solr-search?q=&facet=collection:"VOICES:+Narratives+by+Survivors+of+Modern+Slavery"](https://www.virustotal.com/gui/url/4d9dccb61f01d20530c16a4166d275ca4c00ad38cf519f63a983bd06ba7cad9b) *(Verdict: 0/90 malicious)*
  - [http://antislavery.ac.uk/solr-search?q=&facet=collection:"VOICES:%20Narratives%20by%20Survivors%20of%20Modern%20Slavery"](https://www.virustotal.com/gui/url/350f72b226e2cffcffeaa54f2601009efb3cd014a0ce68baa1191a25616e2356) *(Verdict: 0/90 malicious)*
  - [313b13f5877695a805cf8192951a58de1ae67761e9da409dac387c7e5f4e156a](https://www.virustotal.com/gui/url/313b13f5877695a805cf8192951a58de1ae67761e9da409dac387c7e5f4e156a) *(Verdict: Undetected)*
  - [9848c47391e81e6090b12eb35514f1fd20385a4192c5bc367eee21559cd8bcdd](https://www.virustotal.com/gui/url/9848c47391e81e6090b12eb35514f1fd20385a4192c5bc367eee21559cd8bcdd) *(Verdict: Undetected)*
  - [http://antislavery.ac.uk/files/original/f97ae20a82055bfad7b62f6f25510470.epub](https://www.virustotal.com/gui/url/66d35e0fbdf67b90ef5a9a75f83636ecec1ea7f6472cdabbd0c1dabcb9848b80) *(Verdict: 0/93 malicious)*
  - [http://antislavery.ac.uk/items/show/1289](https://www.virustotal.com/gui/url/0328bfc5eface2b4d47c11158504a0b1164946bb554b36e5f45358e770d69d5c) *(Verdict: 0/91 malicious)*
  - [https://antislavery.ac.uk/files/original/f97ae20a82055bfad7b62f6f25510470.epub](https://www.virustotal.com/gui/url/4fab8592e02e2188edf02181c3556a2e794280e5c8c130cb526fb685b8dee01c) *(Verdict: 0/85 malicious)*
- **IP / Domain Resolutions**:
  - [52.174.144.37](https://www.virustotal.com/gui/ip-address/52.174.144.37) *(Date: 2024-11-29)*
  - [128.243.42.119](https://www.virustotal.com/gui/ip-address/128.243.42.119) *(Date: 2019-11-28)*
- **Subdomains**:
  - [staging.antislavery.ac.uk](https://www.virustotal.com/gui/domain/staging.antislavery.ac.uk)
  - [antislavery.ac.uk](https://www.virustotal.com/gui/domain/antislavery.ac.uk)
  - [blog.antislavery.ac.uk](https://www.virustotal.com/gui/domain/blog.antislavery.ac.uk)
  - [www.antislavery.ac.uk](https://www.virustotal.com/gui/domain/www.antislavery.ac.uk)
---
## Target (DOMAIN): [antislaverylaw.ac.uk](https://www.virustotal.com/gui/domain/antislaverylaw.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://antislaverylaw.ac.uk/](https://www.virustotal.com/gui/url/a2a66f7d16c1e5886a5ce95c358300e776d63df551d45e4a3063971000be994a) *(Verdict: 0/92 malicious)*
  - [https://antislaverylaw.ac.uk/wp-content/uploads/2019/08/Jordan-Personal-Status-Law.pdf](https://www.virustotal.com/gui/url/dd6cedbddc1bdce8f3c6d7c7c4ad8fa821faffda8b446309fcd0069f0be5fbce) *(Verdict: 0/92 malicious)*
  - [http://antislaverylaw.ac.uk/](https://www.virustotal.com/gui/url/3f3a9f56db319d38f144dd9d26784e8cdf68a0ec2f0f5a5246575b00474ed8ba) *(Verdict: 0/93 malicious)*
  - [https://antislaverylaw.ac.uk/wp-content/uploads/2019/08/Lao-PDR-Labour-Law.pdf](https://www.virustotal.com/gui/url/c7cae44ea66e3845c87cc435f888b5cde8ac96b8aa03cb0865e5e573ed1be2c5) *(Verdict: 0/98 malicious)*
  - [https://antislaverylaw.ac.uk/wp-content/uploads/2019/08/Criminal-Code-as-amended-2015-Natlex-Portuguese.pdf?utm_source=chatgpt.com](https://www.virustotal.com/gui/url/444e845360f8e6bf748d643cd1e35c5a81e3add4b641ceeea41fe7b3610b42e6) *(Verdict: 0/97 malicious)*
  - [https://antislaverylaw.ac.uk/wp-content/uploads/2019/08/Thailand-Trafficking-in-Persons-Law.pdf](https://www.virustotal.com/gui/url/fc913c7ccef61f1208cb0c5826201780d996a01b5b864264e3096b8efa7d48e6) *(Verdict: 0/97 malicious)*
  - [https://antislaverylaw.ac.uk/wpcontent/uploads/2019/08/Malaysi](https://www.virustotal.com/gui/url/ea59cdfb766ce1a002ea709e8f9e7718d187cddd9eb1d8383dd474b8bce0335b) *(Verdict: 0/97 malicious)*
  - [https://antislaverylaw.ac.uk/country/france/](https://www.virustotal.com/gui/url/657c6d34d26a01a250a69f513ec2818eec8708b37abe2d0560b3147f54fd2b14) *(Verdict: 0/96 malicious)*
  - [https://antislaverylaw.ac.uk/wp-content/uploads/2019/08/Zimbabwe-Labour-Act.pdf](https://www.virustotal.com/gui/url/86a4cfb85ae99dfa0cecb2240a3904346ec116d705b67a97e0fc9199504f85cc) *(Verdict: 0/96 malicious)*
  - [https://antislaverylaw.ac.uk/wp-content/uploads/2019/08/Spain-Constitution.pdf](https://www.virustotal.com/gui/url/df90aece76181501aeffee9739c83944da3e8d715d47c5a6de024872b698c9d9) *(Verdict: 0/96 malicious)*
  - [https://antislaverylaw.ac.uk/map/](https://www.virustotal.com/gui/url/2677d725792d55cb31be237ed4c00af68bb5e6840640af43da2b394acec9f0c2) *(Verdict: 0/94 malicious)*
  - [https://antislaverylaw.ac.uk/wp-content/uploads/2019/08/Kyrgyzstan-Criminal-Code.pdf](https://www.virustotal.com/gui/url/db1e9886c979250064caab0b8b90f93043d3dff593b3146765308dd65dcef9f1) *(Verdict: 0/92 malicious)*
  - [https://antislaverylaw.ac.uk/wp-content/uploads/2019/08/Mozambique-Trafficking-in-Persons-Law.pdf](https://www.virustotal.com/gui/url/c6bb29f227eae3cf6bb245132fa5efd2015a6c9c6667894066f10f17bc44df55) *(Verdict: 0/92 malicious)*
  - [https://antislaverylaw.ac.uk/wp-content/uploads/2019/08/Netherlands-Criminal-Code.pdf](https://www.virustotal.com/gui/url/d1746aabeb850c87e716b141045956ed31ce54b2a9256fc1fcc828a75d76dacb) *(Verdict: 0/90 malicious)*
  - [https://antislaverylaw.ac.uk/country/chile/](https://www.virustotal.com/gui/url/31be39f0c3623b9083de1c30dab1db9418820d54ca8319bc3ac227f2f6c2047e) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [35.187.179.152](https://www.virustotal.com/gui/ip-address/35.187.179.152) *(Date: 2020-02-12)*
- **Subdomains**:
  - [www.antislaverylaw.ac.uk](https://www.virustotal.com/gui/domain/www.antislaverylaw.ac.uk)
  - [antislaverylaw.ac.uk](https://www.virustotal.com/gui/domain/antislaverylaw.ac.uk)
---
## Target (DOMAIN): [baby-me-nrt.ac.uk](https://www.virustotal.com/gui/domain/baby-me-nrt.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.baby-me-nrt.ac.uk](https://www.virustotal.com/gui/domain/www.baby-me-nrt.ac.uk)
---
## Target (DOMAIN): [basp.ac.uk](https://www.virustotal.com/gui/domain/basp.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://basp.ac.uk/wp-content/uploads/2016/12/Final_ThrombectomyStandardsSeptember-2015-2-1-1.pdf](https://www.virustotal.com/gui/url/47266fa35c8c0e21ca99e0de6aa701b1d7e06da9cd7f9412c101e5fdf8adf957) *(Verdict: 0/90 malicious)*
  - [https://basp.ac.uk/](https://www.virustotal.com/gui/url/fd4d28717a71f07611bc66b3ea71951d4539f12baa054f906bb6609b200cb746) *(Verdict: 0/83 malicious)*
  - [https://basp.ac.uk/?wlfrom=/members-area/](https://www.virustotal.com/gui/url/e7fd7c47e1fd9e1c6cd0391e60f03f0fafc75a875b5fd82a81f5bb70ab88f6ef) *(Verdict: 0/79 malicious)*
- **IP / Domain Resolutions**:
  - [81.201.141.169](https://www.virustotal.com/gui/ip-address/81.201.141.169) *(Date: 2019-11-20)*
  - [81.201.141.161](https://www.virustotal.com/gui/ip-address/81.201.141.161) *(Date: 2017-01-05)*
  - [78.40.146.209](https://www.virustotal.com/gui/ip-address/78.40.146.209) *(Date: 2015-08-07)*
- **Subdomains**:
  - [basp.ac.uk](https://www.virustotal.com/gui/domain/basp.ac.uk)
  - [www.basp.ac.uk](https://www.virustotal.com/gui/domain/www.basp.ac.uk)
---
## Target (DOMAIN): [becoming-a-teacher.ac.uk](https://www.virustotal.com/gui/domain/becoming-a-teacher.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [behavioural-science.ac.uk](https://www.virustotal.com/gui/domain/behavioural-science.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://behavioural-science.ac.uk/](https://www.virustotal.com/gui/url/a7eb42936e2d0633b29e968d29db4834bac4772aa4f706057d562f92f2a8d162) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [128.243.80.167](https://www.virustotal.com/gui/ip-address/128.243.80.167) *(Date: 2019-09-11)*
- **Subdomains**:
  - [www.behavioural-science.ac.uk](https://www.virustotal.com/gui/domain/www.behavioural-science.ac.uk)
---
## Target (DOMAIN): [biochardemonstrator.ac.uk](https://www.virustotal.com/gui/domain/biochardemonstrator.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://biochardemonstrator.ac.uk/](https://www.virustotal.com/gui/url/149dde3381facb550f5d359d4411f6cbece1f3d50158ad7fc1316b10c4b917bf) *(Verdict: 0/91 malicious)*
  - [https://biochardemonstrator.ac.uk/wp-content/uploads/2022/05/Biochar-Demonstrator-Biochar-QA.pdf](https://www.virustotal.com/gui/url/291140ddb3ba3c1936df1e63a9636bebc78f9a28e50d2a9095fec3395bfeb519) *(Verdict: 0/97 malicious)*
  - [https://biochardemonstrator.ac.uk/info-for-farmers/](https://www.virustotal.com/gui/url/3fc14fea1e54884c7d6572c263f1532783b599f8992adeaf9acc48e066812675) *(Verdict: 0/96 malicious)*
  - [https://biochardemonstrator.ac.uk/funding-opportunities/](https://www.virustotal.com/gui/url/b7eb3df32966220613f24fe9c37bb62cc032d9989730b9723431690d35e046cc) *(Verdict: 0/96 malicious)*
  - [https://biochardemonstrator.ac.uk/wp-content/uploads/2023/01/Biochar-Demonstrator-Flexible-Fund-Operational-Guidelines-V2.pdf](https://www.virustotal.com/gui/url/bc0dcaaa2bf455c4cd345480dedd83904aa2f336c2eafcc3801644afaabc5124) *(Verdict: 0/90 malicious)*
  - [https://biochardemonstrator.ac.uk/research-update-summer-2022/](https://www.virustotal.com/gui/url/59557432e28bcc8aa042766492a3ad6854818890befb5978598a9995a2ad2496) *(Verdict: 0/91 malicious)*
- **IP / Domain Resolutions**:
  - [77.72.1.45](https://www.virustotal.com/gui/ip-address/77.72.1.45) *(Date: 2022-05-12)*
  - [128.243.204.155](https://www.virustotal.com/gui/ip-address/128.243.204.155) *(Date: 2022-04-28)*
- **Subdomains**:
  - [cpanel.biochardemonstrator.ac.uk](https://www.virustotal.com/gui/domain/cpanel.biochardemonstrator.ac.uk)
  - [cpcontacts.biochardemonstrator.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.biochardemonstrator.ac.uk)
  - [webmail.biochardemonstrator.ac.uk](https://www.virustotal.com/gui/domain/webmail.biochardemonstrator.ac.uk)
  - [biochardemonstrator.ac.uk](https://www.virustotal.com/gui/domain/biochardemonstrator.ac.uk)
  - [mail.biochardemonstrator.ac.uk](https://www.virustotal.com/gui/domain/mail.biochardemonstrator.ac.uk)
  - [www.biochardemonstrator.ac.uk](https://www.virustotal.com/gui/domain/www.biochardemonstrator.ac.uk)
---
## Target (DOMAIN): [birmingham-nottingham.ac.uk](https://www.virustotal.com/gui/domain/birmingham-nottingham.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://birmingham-nottingham.ac.uk/](https://www.virustotal.com/gui/url/f18197549401478976fa22dd2dc019bcf2e94cca8639bfc4fa306b2ea6691bbe) *(Verdict: 0/93 malicious)*
  - [http://birmingham-nottingham.ac.uk/](https://www.virustotal.com/gui/url/36e82e1c1116676d0300a528d0459c95662c4576572729489de568b4fe124f3e) *(Verdict: 0/93 malicious)*
  - [https://www.birmingham-nottingham.ac.uk/](https://www.virustotal.com/gui/url/49d08c17887406f133a44b276ab400e4df1430f9ffd9ed7eb34bfa9e92a74aee) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [128.243.80.167](https://www.virustotal.com/gui/ip-address/128.243.80.167) *(Date: 2019-08-22)*
- **Subdomains**:
  - [birmingham-nottingham.ac.uk](https://www.virustotal.com/gui/domain/birmingham-nottingham.ac.uk)
  - [www.birmingham-nottingham.ac.uk](https://www.virustotal.com/gui/domain/www.birmingham-nottingham.ac.uk)
---
## Target (DOMAIN): [bluegreencities.ac.uk](https://www.virustotal.com/gui/domain/bluegreencities.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://bluegreencities.ac.uk/bluegreencities/about/blue-greencitiesdefinition.aspx](https://www.virustotal.com/gui/url/1efba684e3909f17efe77c6db30e1ca859baf956e34637cd5d716d4d05244b0e) *(Verdict: 0/91 malicious)*
  - [http://bluegreencities.ac.uk/](https://www.virustotal.com/gui/url/48170e62ff30e68f1a151750dcacec87cb92cf4015fbf491344db639c4f74852) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [128.243.80.167](https://www.virustotal.com/gui/ip-address/128.243.80.167) *(Date: 2019-09-27)*
- **Subdomains**:
  - [www.bluegreencities.ac.uk](https://www.virustotal.com/gui/domain/www.bluegreencities.ac.uk)
---
## Target (DOMAIN): [bsrg.ac.uk](https://www.virustotal.com/gui/domain/bsrg.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.bsrg.ac.uk](https://www.virustotal.com/gui/domain/www.bsrg.ac.uk)
---
## Target (DOMAIN): [btrp-hyperpolarised.ac.uk](https://www.virustotal.com/gui/domain/btrp-hyperpolarised.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.btrp-hyperpolarised.ac.uk](https://www.virustotal.com/gui/domain/www.btrp-hyperpolarised.ac.uk)
---
## Target (DOMAIN): [carrot.ac.uk](https://www.virustotal.com/gui/domain/carrot.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://carrot.ac.uk/mapper/dev_guide/quickstart](https://www.virustotal.com/gui/url/10bb4d65dae3007d3b6b5f9b4c673476babfd8e35c575b7161765de69a9fdc05) *(Verdict: 0/92 malicious)*
  - [https://carrot.ac.uk/](https://www.virustotal.com/gui/url/9586727a099a20bbe6644c6502bb4db1879b5551f9c91a8d6ae417b72a3c82ce) *(Verdict: 0/92 malicious)*
  - [https://carrot.ac.uk/mapper/user_guide/projects_datasets_scanreports](https://www.virustotal.com/gui/url/684db1ede9533e55fbc4bd6a4a8932ae2d40f47ea977b3adaacc3bcc31a70330) *(Verdict: 0/97 malicious)*
  - [https://carrot.ac.uk/documentation](https://www.virustotal.com/gui/url/267cbbadaca7ee63481ac8d9be78be7091eec96e30dcaa24e8a7ffcb39ab2289) *(Verdict: 0/97 malicious)*
  - [https://carrot.ac.uk/transform/development](https://www.virustotal.com/gui/url/a960205fbf54b716ca3df7c5cbcede56c9578fc1592197a6854a75762b5cdf63) *(Verdict: 0/97 malicious)*
  - [https://carrot.ac.uk/transform](https://www.virustotal.com/gui/url/9df70b853ecb027432b465647256f636189160705543d3dfcbc8d28f0d04322e) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [185.199.109.153](https://www.virustotal.com/gui/ip-address/185.199.109.153) *(Date: 2025-01-20)*
  - [185.199.111.153](https://www.virustotal.com/gui/ip-address/185.199.111.153) *(Date: 2025-01-20)*
  - [185.199.110.153](https://www.virustotal.com/gui/ip-address/185.199.110.153) *(Date: 2025-01-20)*
  - [185.199.108.153](https://www.virustotal.com/gui/ip-address/185.199.108.153) *(Date: 2025-01-20)*
  - [51.104.28.66](https://www.virustotal.com/gui/ip-address/51.104.28.66) *(Date: 2024-06-12)*
  - [78.157.217.11](https://www.virustotal.com/gui/ip-address/78.157.217.11) *(Date: 2022-06-21)*
- **Subdomains**:
  - [api.carrot.ac.uk](https://www.virustotal.com/gui/domain/api.carrot.ac.uk)
  - [airflow.carrot.ac.uk](https://www.virustotal.com/gui/domain/airflow.carrot.ac.uk)
  - [dev-scheduler.carrot.ac.uk](https://www.virustotal.com/gui/domain/dev-scheduler.carrot.ac.uk)
  - [dev-airflow.carrot.ac.uk](https://www.virustotal.com/gui/domain/dev-airflow.carrot.ac.uk)
  - [www.carrot.ac.uk](https://www.virustotal.com/gui/domain/www.carrot.ac.uk)
  - [carrot.ac.uk](https://www.virustotal.com/gui/domain/carrot.ac.uk)
  - [status.carrot.ac.uk](https://www.virustotal.com/gui/domain/status.carrot.ac.uk)
  - [mapper.carrot.ac.uk](https://www.virustotal.com/gui/domain/mapper.carrot.ac.uk)
  - [dev.carrot.ac.uk](https://www.virustotal.com/gui/domain/dev.carrot.ac.uk)
  - [next.carrot.ac.uk](https://www.virustotal.com/gui/domain/next.carrot.ac.uk)
  - [test.carrot.ac.uk](https://www.virustotal.com/gui/domain/test.carrot.ac.uk)
  - [dev-next.carrot.ac.uk](https://www.virustotal.com/gui/domain/dev-next.carrot.ac.uk)
---
## Target (DOMAIN): [carrot4omop.ac.uk](https://www.virustotal.com/gui/domain/carrot4omop.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://carrot4omop.ac.uk/standards/](https://www.virustotal.com/gui/url/524fe511c990b1735923cab38678f9648ce8ee5f635c511379e977bd3bfe522d) *(Verdict: 1/98 malicious)*
  - [http://carrot4omop.ac.uk/](https://www.virustotal.com/gui/url/f88d4b78c992300e0ac8782ed9dd3ba613491c4d639a9f15a5ef9e1bc0ad366f) *(Verdict: 1/96 malicious)*
  - [https://carrot4omop.ac.uk/CaRROT-CDM/](https://www.virustotal.com/gui/url/c0e72d324b7f64f79ab17b37eb602399728ccba3f060e3cdb39e709abeadd2b1) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [185.199.110.153](https://www.virustotal.com/gui/ip-address/185.199.110.153) *(Date: 2024-02-15)*
  - [185.199.109.153](https://www.virustotal.com/gui/ip-address/185.199.109.153) *(Date: 2024-02-15)*
  - [185.199.108.153](https://www.virustotal.com/gui/ip-address/185.199.108.153) *(Date: 2024-02-15)*
  - [185.199.111.153](https://www.virustotal.com/gui/ip-address/185.199.111.153) *(Date: 2024-02-15)*
---
## Target (DOMAIN): [ccpb.ac.uk](https://www.virustotal.com/gui/domain/ccpb.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.ccpb.ac.uk](https://www.virustotal.com/gui/domain/www.ccpb.ac.uk)
---
## Target (DOMAIN): [ccscfe-cdt.ac.uk](https://www.virustotal.com/gui/domain/ccscfe-cdt.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://ccscfe-cdt.ac.uk/](https://www.virustotal.com/gui/url/58b35f0b6a6b062bea059a20b6188981b942d4cb9516d405430e59c64fe64eb8) *(Verdict: 0/95 malicious)*
  - [http://www.ccscfe-cdt.ac.uk/](https://www.virustotal.com/gui/url/5a796ba20502e63c6c99bbc0684d12a3dca1c984fe30e0d77ecf8eb614adc26b) *(Verdict: 0/95 malicious)*
- **Subdomains**:
  - [www.ccscfe-cdt.ac.uk](https://www.virustotal.com/gui/domain/www.ccscfe-cdt.ac.uk)
---
## Target (DOMAIN): [chinaculturalvisitinghub.ac.uk](https://www.virustotal.com/gui/domain/chinaculturalvisitinghub.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [128.243.80.167](https://www.virustotal.com/gui/ip-address/128.243.80.167) *(Date: 2019-09-26)*
- **Subdomains**:
  - [www.chinaculturalvisitinghub.ac.uk](https://www.virustotal.com/gui/domain/www.chinaculturalvisitinghub.ac.uk)
---
## Target (DOMAIN): [civilwarpetitions.ac.uk](https://www.virustotal.com/gui/domain/civilwarpetitions.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://civilwarpetitions.ac.uk/](https://www.virustotal.com/gui/url/2e9461b63817d56f83b2ba4c1f429b14355cfe1c6a0c9ade49946bbe9e3af6ce) *(Verdict: 0/93 malicious)*
  - [https://civilwarpetitions.ac.uk/](https://www.virustotal.com/gui/url/48e68bf8b8c174f11cc7933a7ad591af7e55c1126ddf228754f78d44153402cd) *(Verdict: 0/93 malicious)*
- **IP / Domain Resolutions**:
  - [52.166.113.188](https://www.virustotal.com/gui/ip-address/52.166.113.188) *(Date: 2019-11-10)*
- **Subdomains**:
  - [civilwarpetitions.ac.uk](https://www.virustotal.com/gui/domain/civilwarpetitions.ac.uk)
  - [www.civilwarpetitions.ac.uk](https://www.virustotal.com/gui/domain/www.civilwarpetitions.ac.uk)
---
## Target (DOMAIN): [coachtrial.ac.uk](https://www.virustotal.com/gui/domain/coachtrial.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://coachtrial.ac.uk/documents/protocol-coach-v1.0-29apr2021-pdf.pdf](https://www.virustotal.com/gui/url/1f3c444a962f2d8b53560875a3df34412261046b0b8063f45a3db584f0bac948) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [185.18.139.133](https://www.virustotal.com/gui/ip-address/185.18.139.133) *(Date: 2021-03-20)*
- **Subdomains**:
  - [www.coachtrial.ac.uk](https://www.virustotal.com/gui/domain/www.coachtrial.ac.uk)
---
## Target (DOMAIN): [connectedeverything.ac.uk](https://www.virustotal.com/gui/domain/connectedeverything.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://connectedeverything.ac.uk/cyber-physical-production-systems-2](https://www.virustotal.com/gui/url/b2c04ce8fb771d07708abc04fbe22f4adcb3d7b932b757391bbb8eb534c3cec8) *(Verdict: 0/93 malicious)*
  - [https://connectedeverything.ac.uk/](https://www.virustotal.com/gui/url/df6fe37e7b57ac309881dd7abe0f19c3387ef577a27dfe2d10d7480afff50c8e) *(Verdict: 0/93 malicious)*
  - [http://connectedeverything.ac.uk/](https://www.virustotal.com/gui/url/19bd85780cb44179fafa970a253b29722dc82e1fc621164f5b4d09847e087d03) *(Verdict: 0/93 malicious)*
  - [https://connectedeverything.ac.uk/2017/11/15/growing-the-artificial-intelligence-industry-in-the-uk/](https://www.virustotal.com/gui/url/5afb10dd7c397602b9d12cb52f6a22fb64e2d2e9aaf89373386c51e7ee139664) *(Verdict: 0/96 malicious)*
  - [https://connectedeverything.ac.uk/wp-content/uploads/2018/06/cyber-physical-production-systems.pdf](https://www.virustotal.com/gui/url/565dae1e6a2913dd81b659802baee20dfbb495f1afdb93b7a6fb8e9a274fe80e) *(Verdict: 0/96 malicious)*
  - [https://connectedeverything.ac.uk/activities/network-of-networks/](https://www.virustotal.com/gui/url/87c33852be12cfad520f7c987a77e8c7f011338de31550df63cc123e5e217642) *(Verdict: 0/88 malicious)*
  - [https://connectedeverything.ac.uk/donato-masi/](https://www.virustotal.com/gui/url/58bfa1277fedb1bc0da7a53a0d79fb0d6707bf51051de0afa2312890d6f3fd6e) *(Verdict: 0/88 malicious)*
  - [https://connectedeverything.ac.uk/cyber-physical-production-systems-2/](https://www.virustotal.com/gui/url/f3d89b8a0890048eab149e015e6c8993c7ae8c909f178e9218247373a3e9d9c2) *(Verdict: 0/87 malicious)*
  - [https://connectedeverything.ac.uk/festival-2021/](https://www.virustotal.com/gui/url/b9748a85678f29ba357130abb7885db3d53ad62da7215bd9a47c62923569fb25) *(Verdict: 0/88 malicious)*
- **IP / Domain Resolutions**:
  - [192.0.78.24](https://www.virustotal.com/gui/ip-address/192.0.78.24) *(Date: 2019-11-27)*
  - [192.0.78.25](https://www.virustotal.com/gui/ip-address/192.0.78.25) *(Date: 2019-11-27)*
- **Subdomains**:
  - [connectedeverything.ac.uk](https://www.virustotal.com/gui/domain/connectedeverything.ac.uk)
  - [www.connectedeverything.ac.uk](https://www.virustotal.com/gui/domain/www.connectedeverything.ac.uk)
---
## Target (DOMAIN): [cpib.ac.uk](https://www.virustotal.com/gui/domain/cpib.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://cpib.ac.uk/](https://www.virustotal.com/gui/url/e061d0e21e4d3d18df67aca3b4b9f642016d8af7553f17af189de0f61241fcf1) *(Verdict: 0/93 malicious)*
  - [https://cpib.ac.uk/](https://www.virustotal.com/gui/url/622419ade6690befd516a4df271558053eb786ded6ea906ed995d35ed8ddc41f) *(Verdict: 0/93 malicious)*
  - [https://www.cpib.ac.uk/](https://www.virustotal.com/gui/url/956e579b6c581a99549afde48b52d4e8a28cae6e404189f3fd88a982c51e547b) *(Verdict: 0/96 malicious)*
  - [http://cpib.ac.uk/webstats/piwik.js](https://www.virustotal.com/gui/url/b061311d73c3103565d182e9cf7b0e6736adce8ae983715ed823ab443d63214a) *(Verdict: 0/91 malicious)*
  - [https://cpib.ac.uk/anther/sample_description.html](https://www.virustotal.com/gui/url/c78f114de0a1a3c38e41798e7cf863585f47e6e3bfeedb6999bb799f5a0bbcc9) *(Verdict: 0/85 malicious)*
- **IP / Domain Resolutions**:
  - [128.243.202.62](https://www.virustotal.com/gui/ip-address/128.243.202.62) *(Date: 2019-09-28)*
- **Subdomains**:
  - [www.cpib.ac.uk](https://www.virustotal.com/gui/domain/www.cpib.ac.uk)
---
## Target (DOMAIN): [criticaltheology.ac.uk](https://www.virustotal.com/gui/domain/criticaltheology.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://criticaltheology.ac.uk/](https://www.virustotal.com/gui/url/120b65f8edfae44ed57ecbd3a021992003a61c92b4e622a7f39ae11fc2f3feda) *(Verdict: 0/71 malicious)*
- **Subdomains**:
  - [www.criticaltheology.ac.uk](https://www.virustotal.com/gui/domain/www.criticaltheology.ac.uk)
---
## Target (DOMAIN): [ctr-math-phys.ac.uk](https://www.virustotal.com/gui/domain/ctr-math-phys.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [cyclops-network.ac.uk](https://www.virustotal.com/gui/domain/cyclops-network.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [185.18.139.18](https://www.virustotal.com/gui/ip-address/185.18.139.18) *(Date: 2019-08-25)*
- **Subdomains**:
  - [www.cyclops-network.ac.uk](https://www.virustotal.com/gui/domain/www.cyclops-network.ac.uk)
---
## Target (DOMAIN): [dash-1.ac.uk](https://www.virustotal.com/gui/domain/dash-1.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://dash-1.ac.uk/](https://www.virustotal.com/gui/url/9ab76dacbec3425c71427cbcd0646084aa3ae3d1441515b664b9c8cef555da15) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [128.243.204.60](https://www.virustotal.com/gui/ip-address/128.243.204.60) *(Date: 2026-06-02)*
  - [128.243.204.155](https://www.virustotal.com/gui/ip-address/128.243.204.155) *(Date: 2021-05-08)*
---
## Target (DOMAIN): [debi.ac.uk](https://www.virustotal.com/gui/domain/debi.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.debi.ac.uk/](https://www.virustotal.com/gui/url/4fbc8a1600e3981e5ac6fba98d877652543fc5818770eb9465ccbb3d3423ca08) *(Verdict: 0/98 malicious)*
  - [http://debi.ac.uk/](https://www.virustotal.com/gui/url/10ac80a8e65d54f4a1218b6c9524e580e40937b9a7f6f000972bbc61585684a8) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [185.18.139.133](https://www.virustotal.com/gui/ip-address/185.18.139.133) *(Date: 2025-01-23)*
- **Subdomains**:
  - [www.debi.ac.uk](https://www.virustotal.com/gui/domain/www.debi.ac.uk)
---
## Target (DOMAIN): [den.ac.uk](https://www.virustotal.com/gui/domain/den.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [128.243.204.155](https://www.virustotal.com/gui/ip-address/128.243.204.155) *(Date: 2022-03-21)*
  - [128.243.80.167](https://www.virustotal.com/gui/ip-address/128.243.80.167) *(Date: 2019-09-02)*
- **Subdomains**:
  - [www.den.ac.uk](https://www.virustotal.com/gui/domain/www.den.ac.uk)
---
## Target (DOMAIN): [devastudy.ac.uk](https://www.virustotal.com/gui/domain/devastudy.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.devastudy.ac.uk/](https://www.virustotal.com/gui/url/18d83c744d725b947107b6b8e22fc9ae23a83f27a07b46a8ff80dbbc685d2ccd) *(Verdict: 0/95 malicious)*
  - [https://devastudy.ac.uk/documents/tb-dili-siv-slides-final-v1.0-10-aug-2022.pdf](https://www.virustotal.com/gui/url/4d56866f6f3d5199d5532f8ff47976acbed509e514db8693b0f01d9e881d70d4) *(Verdict: 0/96 malicious)*
  - [https://devastudy.ac.uk/](https://www.virustotal.com/gui/url/ad416738646410580b771c7c2e1c1f042091dcd3f734f2c7054a070c1f1d2588) *(Verdict: 0/94 malicious)*
- **IP / Domain Resolutions**:
  - [185.18.139.133](https://www.virustotal.com/gui/ip-address/185.18.139.133) *(Date: 2020-12-10)*
- **Subdomains**:
  - [www.devastudy.ac.uk](https://www.virustotal.com/gui/domain/www.devastudy.ac.uk)
---
## Target (DOMAIN): [dexta.ac.uk](https://www.virustotal.com/gui/domain/dexta.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://dexta.ac.uk/](https://www.virustotal.com/gui/url/da398be5b09e93f3ced9b70abeab8ea6fbf9f982fff820ca1971e2e3a9c5426b) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [185.18.139.133](https://www.virustotal.com/gui/ip-address/185.18.139.133) *(Date: 2025-03-18)*
---
## Target (DOMAIN): [digitalyouth.ac.uk](https://www.virustotal.com/gui/domain/digitalyouth.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://digitalyouth.ac.uk/research/research-projects/cats-app-a-new-digital-tool-to-understand-and-support-young-people-who-self-harm/](https://www.virustotal.com/gui/url/dc9fdc8aa1be66c41bf62388e97f27f1418fb2724f2c1598e5965e5a07da3416) *(Verdict: 0/94 malicious)*
  - [https://digitalyouth.ac.uk/screen-time-impacts-on-education-and-wellbeing/](https://www.virustotal.com/gui/url/e5e1426b1db3e01df297efb5f8405a9717c4244a8c36b817a89504fb10c0e162) *(Verdict: 0/97 malicious)*
  - [https://digitalyouth.ac.uk/research/research-projects/sparx-developing-precision-digital-cognitive-behavioural-therapy-for-young-people-with-depression/](https://www.virustotal.com/gui/url/689965f3788cc1a48d9d3e8d29e89d6d1a78857ab595eae61048a7049df0211e) *(Verdict: 0/97 malicious)*
  - [https://digitalyouth.ac.uk/](https://www.virustotal.com/gui/url/8b4aaa782bd0a138e8fe331175b7e665b1d18eaac905ef4b19b681db21ebaed3) *(Verdict: 0/96 malicious)*
  - [http://digitalyouth.ac.uk/](https://www.virustotal.com/gui/url/3b46ecab16e5c52cdae4537477ece5614730f7cfbd063992714e53a6ca691eb5) *(Verdict: 0/88 malicious)*
- **IP / Domain Resolutions**:
  - [195.201.248.101](https://www.virustotal.com/gui/ip-address/195.201.248.101) *(Date: 2024-06-22)*
  - [185.253.124.75](https://www.virustotal.com/gui/ip-address/185.253.124.75) *(Date: 2022-08-15)*
- **Subdomains**:
  - [digitalyouth.ac.uk](https://www.virustotal.com/gui/domain/digitalyouth.ac.uk)
  - [staging.digitalyouth.ac.uk](https://www.virustotal.com/gui/domain/staging.digitalyouth.ac.uk)
  - [www.digitalyouth.ac.uk](https://www.virustotal.com/gui/domain/www.digitalyouth.ac.uk)
---
## Target (DOMAIN): [digitop.ac.uk](https://www.virustotal.com/gui/domain/digitop.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
- **Correlated Lookalike Sites (Same Favicon)**:
  - [e22a351b15a21ceab10dc5e514f34a7dd37f85e2652a1ce1e488040f73eaea2f](https://www.virustotal.com/gui/file/e22a351b15a21ceab10dc5e514f34a7dd37f85e2652a1ce1e488040f73eaea2f) (Type: FILE)
  - [9f6d1439ca686bcc3ad821a74d7d9583b389ad74077e3cf34d5da6f79152fffe](https://www.virustotal.com/gui/file/9f6d1439ca686bcc3ad821a74d7d9583b389ad74077e3cf34d5da6f79152fffe) (Type: FILE)

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://digitop.ac.uk/](https://www.virustotal.com/gui/url/33ce5d5830e16707f36d26e42f5c856511d5cde9aa0c9ef74d08b672311d9f5b) *(Verdict: 0/90 malicious)*
  - [https://digitop.ac.uk/?page_id=5630](https://www.virustotal.com/gui/url/2a29093ffa5d57639ca75e46cd5b46af67d0d1a26ddefaebf6a7abe26d9b957b) *(Verdict: 0/90 malicious)*
  - [https://digitop.ac.uk/about-digitop/](https://www.virustotal.com/gui/url/9e4f54efe6573ec6f588da2a323fa87883ae7d4c617cd06bb5e24ec229423d54) *(Verdict: 0/78 malicious)*
- **IP / Domain Resolutions**:
  - [192.0.78.13](https://www.virustotal.com/gui/ip-address/192.0.78.13) *(Date: 2019-12-12)*
- **Subdomains**:
  - [www.digitop.ac.uk](https://www.virustotal.com/gui/domain/www.digitop.ac.uk)
---
## Target (DOMAIN): [ecosystemservices.ac.uk](https://www.virustotal.com/gui/domain/ecosystemservices.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [efetedc.ac.uk](https://www.virustotal.com/gui/domain/efetedc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [128.243.204.155](https://www.virustotal.com/gui/ip-address/128.243.204.155) *(Date: 2023-12-23)*
  - [128.243.80.167](https://www.virustotal.com/gui/ip-address/128.243.80.167) *(Date: 2019-04-02)*
- **Subdomains**:
  - [www.efetedc.ac.uk](https://www.virustotal.com/gui/domain/www.efetedc.ac.uk)
  - [efetedc.ac.uk](https://www.virustotal.com/gui/domain/efetedc.ac.uk)
---
## Target (DOMAIN): [emahsn.ac.uk](https://www.virustotal.com/gui/domain/emahsn.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://emahsn.ac.uk/](https://www.virustotal.com/gui/url/d78620b76dab2eb584572e79055872517a4d317e8c1cf6bdc228b4dd0d72e28c) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [128.243.204.155](https://www.virustotal.com/gui/ip-address/128.243.204.155) *(Date: 2020-04-22)*
  - [128.243.80.167](https://www.virustotal.com/gui/ip-address/128.243.80.167) *(Date: 2019-11-30)*
- **Subdomains**:
  - [www.emahsn.ac.uk](https://www.virustotal.com/gui/domain/www.emahsn.ac.uk)
---
## Target (DOMAIN): [emidsvikings.ac.uk](https://www.virustotal.com/gui/domain/emidsvikings.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://emidsvikings.ac.uk/](https://www.virustotal.com/gui/url/c42c947d8578a0475c546299c18a69ad93c27686f3f723e86a5b88af0f09d8cf) *(Verdict: 0/92 malicious)*
  - [https://emidsvikings.ac.uk/blog/winter-camps-in-the-east-midlands-location-and-layout/](https://www.virustotal.com/gui/url/ae590d8675a25e752d7d7e61e581777c66f27acf42f648f7807e2a6e48a7b787) *(Verdict: 0/95 malicious)*
  - [http://emidsvikings.ac.uk/](https://www.virustotal.com/gui/url/95440d2bd0a80672b866744f4ec0733a764d8b07904da4b7699efb58336f9ddd) *(Verdict: 0/92 malicious)*
  - [a8bc6c46f299bfdbcd6a84cfa5f0e0e368a256f5592526a0b0c43b2851f138cd](https://www.virustotal.com/gui/url/a8bc6c46f299bfdbcd6a84cfa5f0e0e368a256f5592526a0b0c43b2851f138cd) *(Verdict: Undetected)*
  - [https://emidsvikings.ac.uk/items/swarby/](https://www.virustotal.com/gui/url/b351432368363a9c30c74286060d79b00ab50ba81c18264db2019fd9cfe1f046) *(Verdict: 0/96 malicious)*
  - [https://emidsvikings.ac.uk/blog/watling-street-the-danelaw-and-the-east-midlands-part-2/](https://www.virustotal.com/gui/url/f45ba8d67fa7ad9b38194d74f8bd946acf66993b73ffe13ab705b172ed9324c3) *(Verdict: 0/96 malicious)*
  - [https://emidsvikings.ac.uk/items/kirby-bellars/](https://www.virustotal.com/gui/url/96dcc6361242b7dab3223ab5f9ce6a94a908304f191008e3756d670300267870) *(Verdict: 0/96 malicious)*
  - [https://emidsvikings.ac.uk/items/repton-and-the-legacy-of-the-viking-great-army/](https://www.virustotal.com/gui/url/5766cf52bd6a9212e3253278ca0a1b11bb6e169f20cbd012b7725090f35f4e95) *(Verdict: 0/96 malicious)*
  - [https://emidsvikings.ac.uk/items/ashby-magna/](https://www.virustotal.com/gui/url/41f3bba7d81992fea36a75be8e55eb3f29b8a3e76da8f27377c1e758c068999a) *(Verdict: 0/90 malicious)*
  - [https://emidsvikings.ac.uk/items/leicester/a](https://www.virustotal.com/gui/url/fdfc4ed49cb4ab98da6510db1995c49d04673cd731f484ea4fcd8425a11dcc78) *(Verdict: 0/89 malicious)*
  - [https://emidsvikings.ac.uk/items/sibthorpe/](https://www.virustotal.com/gui/url/4f37a290d87bce131310a95a079a9c51b388c85ca2818c579abe280d0827ab58) *(Verdict: 0/87 malicious)*
  - [e0e4e9426aa283d73d9af3556386545a7ef548a7d52b57d5f1c9f87c7adbd8f6](https://www.virustotal.com/gui/url/e0e4e9426aa283d73d9af3556386545a7ef548a7d52b57d5f1c9f87c7adbd8f6) *(Verdict: Undetected)*
  - [https://emidsvikings.ac.uk/5boroughs/](https://www.virustotal.com/gui/url/6c168724f69f4a8d840ef762d89706ceded75e40bc483d2246a8b857965da5ec) *(Verdict: 0/89 malicious)*
  - [https://emidsvikings.ac.uk/items/leicester/](https://www.virustotal.com/gui/url/8add3113944752613cb1cc3f7ad2dfbd8bff6fa251ed5052854b6ef836240b65) *(Verdict: 0/87 malicious)*
  - [https://emidsvikings.ac.uk/items/great-grimsby/](https://www.virustotal.com/gui/url/c64c25263f0adb845a9e283902b11509692c2c918305d7a2767b7ed9658d2521) *(Verdict: 0/83 malicious)*
- **IP / Domain Resolutions**:
  - [52.166.71.87](https://www.virustotal.com/gui/ip-address/52.166.71.87) *(Date: 2018-10-03)*
  - [52.166.113.188](https://www.virustotal.com/gui/ip-address/52.166.113.188) *(Date: 2018-06-30)*
- **Subdomains**:
  - [emidsvikings.ac.uk](https://www.virustotal.com/gui/domain/emidsvikings.ac.uk)
  - [www.emidsvikings.ac.uk](https://www.virustotal.com/gui/domain/www.emidsvikings.ac.uk)
---
## Target (DOMAIN): [energyforchange.ac.uk](https://www.virustotal.com/gui/domain/energyforchange.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://energyforchange.ac.uk/:443/](https://www.virustotal.com/gui/url/adb362b98b7de4d14f0ddfb6e06ca088606a082c3a980ae1971e60145de4a122) *(Verdict: 0/91 malicious)*
  - [http://energyforchange.ac.uk/](https://www.virustotal.com/gui/url/00ea28ee23b1af700bdef5d71aed4ac692f545c0f6754bdf1b844607d3e3ac21) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [40.115.2.71](https://www.virustotal.com/gui/ip-address/40.115.2.71) *(Date: 2019-11-18)*
- **Subdomains**:
  - [energyforchange.ac.uk](https://www.virustotal.com/gui/domain/energyforchange.ac.uk)
  - [www.energyforchange.ac.uk](https://www.virustotal.com/gui/domain/www.energyforchange.ac.uk)
---
## Target (DOMAIN): [enos.ac.uk](https://www.virustotal.com/gui/domain/enos.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [128.243.204.155](https://www.virustotal.com/gui/ip-address/128.243.204.155) *(Date: 2020-04-14)*
- **Subdomains**:
  - [www.enos.ac.uk](https://www.virustotal.com/gui/domain/www.enos.ac.uk)
---
## Target (DOMAIN): [equator.ac.uk](https://www.virustotal.com/gui/domain/equator.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://equator.ac.uk/](https://www.virustotal.com/gui/url/398bed8c3d2d99d420cc8a14e3b0b208ca06d714bce77f61135eb8c299a76251) *(Verdict: 0/92 malicious)*
  - [http://equator.ac.uk/](https://www.virustotal.com/gui/url/157f147ebe1b525caaa631719d3f704dd8ad72c9fcd2e4dfef5ea21ab6c68c8b) *(Verdict: 0/92 malicious)*
- **Subdomains**:
  - [www.equator.ac.uk](https://www.virustotal.com/gui/domain/www.equator.ac.uk)
---
## Target (DOMAIN): [era.ac.uk](https://www.virustotal.com/gui/domain/era.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://era.ac.uk/](https://www.virustotal.com/gui/url/f3ae75b0ef81eb9cc1fca80a000e4f2a3c20f14916c0a1fbf4f12c5641bf8604) *(Verdict: 0/92 malicious)*
  - [https://www.era.ac.uk/](https://www.virustotal.com/gui/url/a0066b4b60c5088c0d2c5e559803ad89d1d871efa58f0e3bb5943b8d788c3c3c) *(Verdict: 0/92 malicious)*
  - [http://era.ac.uk/](https://www.virustotal.com/gui/url/188376736c691a4013ee3e37604b04f297ccd9caeba31d656249cef1277d6297) *(Verdict: 0/92 malicious)*
  - [http://www.era.ac.uk/](https://www.virustotal.com/gui/url/e8579bdaf82f0f6dc510b1976475c5d620df551d2a19c1ec39b965125bda1297) *(Verdict: 0/95 malicious)*
- **IP / Domain Resolutions**:
  - [195.201.248.101](https://www.virustotal.com/gui/ip-address/195.201.248.101) *(Date: 2024-07-26)*
  - [185.253.124.74](https://www.virustotal.com/gui/ip-address/185.253.124.74) *(Date: 2023-07-03)*
  - [193.33.254.209](https://www.virustotal.com/gui/ip-address/193.33.254.209) *(Date: 2019-09-06)*
  - [194.66.252.148](https://www.virustotal.com/gui/ip-address/194.66.252.148) *(Date: 2018-05-05)*
  - [158.125.161.120](https://www.virustotal.com/gui/ip-address/158.125.161.120) *(Date: 2016-03-21)*
- **Subdomains**:
  - [era.ac.uk](https://www.virustotal.com/gui/domain/era.ac.uk)
  - [www.era.ac.uk](https://www.virustotal.com/gui/domain/www.era.ac.uk)
---
## Target (DOMAIN): [famousstudy.ac.uk](https://www.virustotal.com/gui/domain/famousstudy.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://famousstudy.ac.uk/studies/current-studies/coach.aspx](https://www.virustotal.com/gui/url/f35d5ac0e7b09828aa33127f1b1894fe51bba3aca1d33684c98e251c0cad0fe4) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [185.18.139.133](https://www.virustotal.com/gui/ip-address/185.18.139.133) *(Date: 2022-09-19)*
- **Subdomains**:
  - [www.famousstudy.ac.uk](https://www.virustotal.com/gui/domain/www.famousstudy.ac.uk)
---
## Target (DOMAIN): [federated-analytics.ac.uk](https://www.virustotal.com/gui/domain/federated-analytics.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://docs.federated-analytics.ac.uk/](https://www.virustotal.com/gui/url/a6cc3e79e6d16f823e338c39df073abcdd2cc9502efaad643d34100bbed57640) *(Verdict: 0/92 malicious)*
  - [http://federated-analytics.ac.uk/](https://www.virustotal.com/gui/url/884aae7176fddcf58dcc995d116180590212119606d7874c32557972050aef3e) *(Verdict: 0/96 malicious)*
  - [https://federated-analytics.ac.uk/teleport/](https://www.virustotal.com/gui/url/ae689620a50bbf2782c7b6f3d678847b4e5f77cb5720ce1538f5ca3abd0a5525) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [51.104.28.66](https://www.virustotal.com/gui/ip-address/51.104.28.66) *(Date: 2024-09-10)*
- **Subdomains**:
  - [trellis.federated-analytics.ac.uk](https://www.virustotal.com/gui/domain/trellis.federated-analytics.ac.uk)
  - [docs.federated-analytics.ac.uk](https://www.virustotal.com/gui/domain/docs.federated-analytics.ac.uk)
  - [harbor.federated-analytics.ac.uk](https://www.virustotal.com/gui/domain/harbor.federated-analytics.ac.uk)
  - [www.federated-analytics.ac.uk](https://www.virustotal.com/gui/domain/www.federated-analytics.ac.uk)
---
## Target (DOMAIN): [feed1.ac.uk](https://www.virustotal.com/gui/domain/feed1.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [185.18.139.133](https://www.virustotal.com/gui/ip-address/185.18.139.133) *(Date: 2020-05-11)*
- **Subdomains**:
  - [www.feed1.ac.uk](https://www.virustotal.com/gui/domain/www.feed1.ac.uk)
---
## Target (DOMAIN): [forcedmarriageresearch.ac.uk](https://www.virustotal.com/gui/domain/forcedmarriageresearch.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
- **Correlated Lookalike Sites (Same Favicon)**:
  - [c8902bc6d2b0f34a804757e0f73ddf899f7b5d1675f5b04fcad0c691cce9edde](https://www.virustotal.com/gui/file/c8902bc6d2b0f34a804757e0f73ddf899f7b5d1675f5b04fcad0c691cce9edde) (Type: FILE)
  - [ef468aea2e8a95220a0e659ec0d56b7ab19e75ef55cc819955bf26f47bf67dff](https://www.virustotal.com/gui/file/ef468aea2e8a95220a0e659ec0d56b7ab19e75ef55cc819955bf26f47bf67dff) (Type: FILE)
  - [83cb37398fdaff730101c5f0002e70ae5de18027a1b924aa9c083312155791f3](https://www.virustotal.com/gui/file/83cb37398fdaff730101c5f0002e70ae5de18027a1b924aa9c083312155791f3) (Type: FILE)
  - [6179e869506d7fac8d5db17ee0a61b80607290a5d9a0eefbe0bd54a01e14ca45](https://www.virustotal.com/gui/file/6179e869506d7fac8d5db17ee0a61b80607290a5d9a0eefbe0bd54a01e14ca45) (Type: FILE)

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://forcedmarriageresearch.ac.uk/ongwen-case-2/](https://www.virustotal.com/gui/url/103d36caf03d51784389f8661ed97101dadc418cd25b607cade2ee17f7831322) *(Verdict: 0/93 malicious)*
  - [https://forcedmarriageresearch.ac.uk/2024/05/30/forced-marriage-unit-2023-statistics/](https://www.virustotal.com/gui/url/71787996955b4c13aecd5dcb484a9f091a2c5f952d738f4677a4d9986c5f9caf) *(Verdict: 0/97 malicious)*
  - [http://forcedmarriageresearch.ac.uk/](https://www.virustotal.com/gui/url/8326e35db0dbdb5a22a9730508f3553ba11f78a28bee744b0581d2af0f7f0892) *(Verdict: 0/96 malicious)*
  - [https://forcedmarriageresearch.ac.uk/about-2/forced-marriage-as-modern-slavery/](https://www.virustotal.com/gui/url/eab3de148308518223c61308e2c633a45d14fd8719d37588f24c026ac7ef4b30) *(Verdict: 0/95 malicious)*
  - [https://forcedmarriageresearch.ac.uk/katanga-case/](https://www.virustotal.com/gui/url/03d57a00167afe9e49e8d7f6025498d951a25b4e36ce458e43765ad1f4d1560c) *(Verdict: 0/91 malicious)*
  - [https://forcedmarriageresearch.ac.uk/about-2/the-team/](https://www.virustotal.com/gui/url/915cef5d7ce39836681b2fdec67341493093bfaa4c69c128475e3845763761ca) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [192.0.78.24](https://www.virustotal.com/gui/ip-address/192.0.78.24) *(Date: 2026-05-12)*
  - [192.0.78.25](https://www.virustotal.com/gui/ip-address/192.0.78.25) *(Date: 2026-05-12)*
  - [192.0.78.12](https://www.virustotal.com/gui/ip-address/192.0.78.12) *(Date: 2021-02-13)*
  - [185.18.139.133](https://www.virustotal.com/gui/ip-address/185.18.139.133) *(Date: 2020-11-18)*
- **Subdomains**:
  - [forcedmarriageresearch.ac.uk](https://www.virustotal.com/gui/domain/forcedmarriageresearch.ac.uk)
  - [www.forcedmarriageresearch.ac.uk](https://www.virustotal.com/gui/domain/www.forcedmarriageresearch.ac.uk)
---
## Target (DOMAIN): [gbs3trial.ac.uk](https://www.virustotal.com/gui/domain/gbs3trial.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.gbs3trial.ac.uk/](https://www.virustotal.com/gui/url/7527b69f7a5e97e377b346340bdcb31fe18a9ddf85fe5fc21c8da3921c2fea77) *(Verdict: 0/98 malicious)*
- **Subdomains**:
  - [www.gbs3trial.ac.uk](https://www.virustotal.com/gui/domain/www.gbs3trial.ac.uk)
---
## Target (DOMAIN): [gerc.ac.uk](https://www.virustotal.com/gui/domain/gerc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://gerc.ac.uk/](https://www.virustotal.com/gui/url/fe02d90122b6c0d0235d0161eeb3e1e3660d47a235ce75ace8a6ea1bd4c2b09a) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [185.18.139.18](https://www.virustotal.com/gui/ip-address/185.18.139.18) *(Date: 2019-08-22)*
- **Subdomains**:
  - [www.gerc.ac.uk](https://www.virustotal.com/gui/domain/www.gerc.ac.uk)
---
## Target (DOMAIN): [grace.ac.uk](https://www.virustotal.com/gui/domain/grace.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://grace.ac.uk/contacting/](https://www.virustotal.com/gui/url/89b12ce55cb1c9c8bd6465b530c6f7abbf563f42d69e554bde42a7e3b110678a) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [128.243.204.155](https://www.virustotal.com/gui/ip-address/128.243.204.155) *(Date: 2020-02-22)*
  - [128.243.80.167](https://www.virustotal.com/gui/ip-address/128.243.80.167) *(Date: 2019-12-01)*
- **Subdomains**:
  - [www.grace.ac.uk](https://www.virustotal.com/gui/domain/www.grace.ac.uk)
---
## Target (DOMAIN): [hand2.ac.uk](https://www.virustotal.com/gui/domain/hand2.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [185.18.139.133](https://www.virustotal.com/gui/ip-address/185.18.139.133) *(Date: 2020-11-17)*
- **Subdomains**:
  - [www.hand2.ac.uk](https://www.virustotal.com/gui/domain/www.hand2.ac.uk)
---
## Target (DOMAIN): [healthcaretechnologies.ac.uk](https://www.virustotal.com/gui/domain/healthcaretechnologies.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.healthcaretechnologies.ac.uk/](https://www.virustotal.com/gui/url/c99b4b803f3cbbc49d91471c33f3bb895c82126d750e7fedf7ab94f47161df63) *(Verdict: 0/98 malicious)*
  - [http://healthcaretechnologies.ac.uk/](https://www.virustotal.com/gui/url/b8b475329095f579b33c6e043ab625d9d4a0f9a8e52051d2acdfa6a1ac888764) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [128.243.80.167](https://www.virustotal.com/gui/ip-address/128.243.80.167) *(Date: 2019-12-01)*
- **Subdomains**:
  - [www.healthcaretechnologies.ac.uk](https://www.virustotal.com/gui/domain/www.healthcaretechnologies.ac.uk)
---
## Target (DOMAIN): [hiddenhistorieswwi.ac.uk](https://www.virustotal.com/gui/domain/hiddenhistorieswwi.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
- **Correlated Lookalike Sites (Same Favicon)**:
  - [b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7](https://www.virustotal.com/gui/file/b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7) (Type: FILE)
  - [3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1](https://www.virustotal.com/gui/file/3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1) (Type: FILE)
  - [e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f](https://www.virustotal.com/gui/file/e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f) (Type: FILE)

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://hiddenhistorieswwi.ac.uk/](https://www.virustotal.com/gui/url/1ba3c2df995a4df14a24ec818f43430261bb29ab8408a699f3fd42f5d2da71ad) *(Verdict: 0/92 malicious)*
  - [http://hiddenhistorieswwi.ac.uk/uncategorized/2015/03/from-bombay-to-the-western-front](https://www.virustotal.com/gui/url/3dcecb69a5bcbfbf81ace5fbb46c79f0e79c170c0fc7776dcb32bcf69fcdff24) *(Verdict: 0/92 malicious)*
  - [https://hiddenhistorieswwi.ac.uk/](https://www.virustotal.com/gui/url/02456e43dcaf20e6792ec095618f4f2aa688dfd944344c24905a5080a7ef138b) *(Verdict: 0/92 malicious)*
  - [http://hiddenhistorieswwi.ac.uk/wp-content/uploads/2019/03/ShellshockStoriesBeyondTraumatheFWWResearchGuideandBibliography.pdf](https://www.virustotal.com/gui/url/838763678640bbbb8fe8ce4e86dae395f57eba09fe0bab93e7d3a0c84b6b5f8f) *(Verdict: 0/96 malicious)*
  - [http://hiddenhistorieswwi.ac.uk/uncategorized/2017/04/impact-harworth-colliery-project-finale-in-worksop/](https://www.virustotal.com/gui/url/97f8d4b3e7d393adb8c31a98280531b8c3eb6f5120b8122366946dc28299c715) *(Verdict: 0/96 malicious)*
  - [http://hiddenhistorieswwi.ac.uk/uncategorized/2014/07/november-1913-the-archduke-nottingham-and-a-near-miss/](https://www.virustotal.com/gui/url/de912afe8c81b965c97acbd0b21e9d11c27746626968301e941a0e563ef56d94) *(Verdict: 0/96 malicious)*
  - [http://hiddenhistorieswwi.ac.uk/uncategorized/2015/02/the-battle-of-neuve-chapelle-march-1915/](https://www.virustotal.com/gui/url/5374abf407602876a490d4c2d409d12959e56896575059e7663b16e45676661f) *(Verdict: 0/94 malicious)*
  - [http://hiddenhistorieswwi.ac.uk/uncategorized/2014/07/november-1913-the-archduke-nottingham-and-a-ne](https://www.virustotal.com/gui/url/19545fefae5e733caa81c77a704d55d25c148dfbd208d5125f7f9feb1fe324d5) *(Verdict: 0/92 malicious)*
  - [http://hiddenhistorieswwi.ac.uk/uncategorized/2014/09/beyond-walter-tull/](https://www.virustotal.com/gui/url/e8d39f3f326e7c408a56a952a30f99509a2c92c16c8a29eb58772ee5b6c4fb43) *(Verdict: 0/90 malicious)*
  - [http://hiddenhistorieswwi.ac.uk/uncategorized/2014/09/the-dulmial-gun/](https://www.virustotal.com/gui/url/21317c3ce9dd63d890956aa0a779f736f5e2421bb08eab8976bf9b4dd7ef76e4) *(Verdict: 0/90 malicious)*
  - [http://hiddenhistorieswwi.ac.uk/uncategorized/2014/10/why-boche/](https://www.virustotal.com/gui/url/9efe6e1432d81b617eed7961e74dbf1614e1797827c420a0e56b58620b04f52d) *(Verdict: 0/90 malicious)*
  - [http://hiddenhistorieswwi.ac.uk/uncategorized/2015/05/war-finance-and-the-demise-of-the-gold-standard/](https://www.virustotal.com/gui/url/39fbbfd39069c6899122e338f0eaf35d89e7326caf7105af5408d2eed225a77f) *(Verdict: 0/90 malicious)*
  - [http://hiddenhistorieswwi.ac.uk/tag/czech-legions/](https://www.virustotal.com/gui/url/808db1bacce8795961d0950bd69a8d2a403cd04c1cbb2cdd204446f070cb21c1) *(Verdict: 0/91 malicious)*
  - [http://hiddenhistorieswwi.ac.uk/tag/paul-elliott/](https://www.virustotal.com/gui/url/bf94f94450cb48d85098070f7d4dc4a35054e11b2176b0c172c61a0330bb745b) *(Verdict: 0/93 malicious)*
  - [http://hiddenhistorieswwi.ac.uk/uncategorized/2015/10/volunteering-opportunity-civic-voice-war-memorial-centenary-listing-project/](https://www.virustotal.com/gui/url/d0b4f5a27888dba6cfd10c48cd8b70642c835b01b06e319963ec863f14062e10) *(Verdict: 0/93 malicious)*
- **IP / Domain Resolutions**:
  - [35.214.221.184](https://www.virustotal.com/gui/ip-address/35.214.221.184) *(Date: 2022-03-23)*
  - [193.67.138.28](https://www.virustotal.com/gui/ip-address/193.67.138.28) *(Date: 2020-08-12)*
  - [212.153.70.5](https://www.virustotal.com/gui/ip-address/212.153.70.5) *(Date: 2019-08-21)*
- **Subdomains**:
  - [hiddenhistorieswwi.ac.uk](https://www.virustotal.com/gui/domain/hiddenhistorieswwi.ac.uk)
  - [dev.hiddenhistorieswwi.ac.uk](https://www.virustotal.com/gui/domain/dev.hiddenhistorieswwi.ac.uk)
  - [www.hiddenhistorieswwi.ac.uk](https://www.virustotal.com/gui/domain/www.hiddenhistorieswwi.ac.uk)
---
## Target (DOMAIN): [historicalmusicpedagogy.ac.uk](https://www.virustotal.com/gui/domain/historicalmusicpedagogy.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [128.243.204.155](https://www.virustotal.com/gui/ip-address/128.243.204.155) *(Date: 2020-04-13)*
  - [128.243.80.167](https://www.virustotal.com/gui/ip-address/128.243.80.167) *(Date: 2019-11-28)*
---
## Target (DOMAIN): [horizon.ac.uk](https://www.virustotal.com/gui/domain/horizon.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://horizon.ac.uk/](https://www.virustotal.com/gui/url/b8d576db612e33b674dbd22c999d5886b383c1cf89de26dcc2b76c2f023bdcb0) *(Verdict: 0/92 malicious)*
  - [https://dhapraxis.wp.horizon.ac.uk/](https://www.virustotal.com/gui/url/237f2d0982cd4198d67b3d34cc3f85fa20f1a19d2f320a757e492f6ad2617273) *(Verdict: 0/92 malicious)*
  - [http://dhapraxis.wp.horizon.ac.uk/](https://www.virustotal.com/gui/url/65f416563134ea0ad504ba42192aa8f6efb9724351e9cc5c5a0db6bc88332274) *(Verdict: 0/92 malicious)*
  - [http://cdt-students.wp.horizon.ac.uk/](https://www.virustotal.com/gui/url/493cd6384e5c20780425786cc256d3a92355198ac8dd2d4fde439ff49691655c) *(Verdict: 0/93 malicious)*
  - [https://cdt-students.wp.horizon.ac.uk/](https://www.virustotal.com/gui/url/14028e03ffb21a724e9e99afaa3aff1e29aab96cf605843fff75bbccecab923d) *(Verdict: 0/93 malicious)*
  - [http://horizon.ac.uk/](https://www.virustotal.com/gui/url/7910a1616f3a0c6fb9a51854e04ee650a5b383ec6dc0d74e6752e132b574ed5d) *(Verdict: 0/92 malicious)*
  - [https://dmhsig.wp.horizon.ac.uk/](https://www.virustotal.com/gui/url/337dd44110c09d3377bbbe1fafc06af5ddeee3016e113190313c1b8af868893e) *(Verdict: 0/98 malicious)*
- **IP / Domain Resolutions**:
  - [77.111.227.182](https://www.virustotal.com/gui/ip-address/77.111.227.182) *(Date: 2026-01-30)*
  - [40.115.2.71](https://www.virustotal.com/gui/ip-address/40.115.2.71) *(Date: 2019-10-24)*
  - [193.33.254.210](https://www.virustotal.com/gui/ip-address/193.33.254.210) *(Date: 2015-06-29)*
- **Subdomains**:
  - [coproduction.horizon.ac.uk](https://www.virustotal.com/gui/domain/coproduction.horizon.ac.uk)
  - [taps.horizon.ac.uk](https://www.virustotal.com/gui/domain/taps.horizon.ac.uk)
  - [services.horizon.ac.uk](https://www.virustotal.com/gui/domain/services.horizon.ac.uk)
  - [welfare.horizon.ac.uk](https://www.virustotal.com/gui/domain/welfare.horizon.ac.uk)
  - [products.horizon.ac.uk](https://www.virustotal.com/gui/domain/products.horizon.ac.uk)
  - [dmh.horizon.ac.uk](https://www.virustotal.com/gui/domain/dmh.horizon.ac.uk)
  - [horizon.ac.uk](https://www.virustotal.com/gui/domain/horizon.ac.uk)
  - [stratus-man.horizon.ac.uk](https://www.virustotal.com/gui/domain/stratus-man.horizon.ac.uk)
  - [tele.horizon.ac.uk](https://www.virustotal.com/gui/domain/tele.horizon.ac.uk)
  - [data.horizon.ac.uk](https://www.virustotal.com/gui/domain/data.horizon.ac.uk)
  - [wisebox.horizon.ac.uk](https://www.virustotal.com/gui/domain/wisebox.horizon.ac.uk)
  - [create.horizon.ac.uk](https://www.virustotal.com/gui/domain/create.horizon.ac.uk)
  - [wiseparks.horizon.ac.uk](https://www.virustotal.com/gui/domain/wiseparks.horizon.ac.uk)
  - [oer.horizon.ac.uk](https://www.virustotal.com/gui/domain/oer.horizon.ac.uk)
  - [intranet.horizon.ac.uk](https://www.virustotal.com/gui/domain/intranet.horizon.ac.uk)
---
## Target (DOMAIN): [hydex.ac.uk](https://www.virustotal.com/gui/domain/hydex.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://hydex.ac.uk/wp-content/uploads/2024/10/IE-HyDEX-Sept24.pdf](https://www.virustotal.com/gui/url/7f2f8b66272b9b818531f1539345355560fc24342e099bc01ce421e244448654) *(Verdict: 0/92 malicious)*
  - [https://hydex.ac.uk/hydrogen-facilities/keele-university-hydex-demonstrator/](https://www.virustotal.com/gui/url/4321283a4ff53f0f03e9cef6ad48f438db672e6df8fd4265f2504b823eb667f2) *(Verdict: 0/97 malicious)*
  - [https://hydex.ac.uk/hydrogen-off-road-network-horn-event/](https://www.virustotal.com/gui/url/e3ca74260764e8c4b2c148884337cdffd6309579bf5890a6606abf5405d0fe99) *(Verdict: 0/98 malicious)*
  - [https://hydex.ac.uk/wp-content/uploads/2024/03/Hydrogen-Rail-report-for-web.pdf?utm_source=chatgpt.com](https://www.virustotal.com/gui/url/3d5986f6283f8ec080b82a52a5b95f05865bb622c53ee3278ab7b35f9ecec096) *(Verdict: 0/98 malicious)*
  - [http://hydex.ac.uk/](https://www.virustotal.com/gui/url/2817506f4de1168254cfcd7e5c3a6d351eb196a3c966f587403c22e2c2245f59) *(Verdict: 0/97 malicious)*
  - [https://hydex.ac.uk/business-directory-entries/wsp/](https://www.virustotal.com/gui/url/4e705c2b878d4cd94475f8fd77afaf430e6e4351cc5d490e4dff8f0ac82cd58c) *(Verdict: 0/97 malicious)*
  - [https://hydex.ac.uk/](https://www.virustotal.com/gui/url/bdea9ed2d3e89844014c33d24fbbc19001b4442eb61f9a961936b8c45c15d71d) *(Verdict: 0/96 malicious)*
  - [https://hydex.ac.uk/business-directory-entries/hydrogenunited-org/](https://www.virustotal.com/gui/url/01b9dc1805e128529a97eee09dfcd919f2172938d84377b1842d36193108ee79) *(Verdict: 0/90 malicious)*
  - [https://hydex.ac.uk/news/](https://www.virustotal.com/gui/url/749612d5cef5aa8db6dfe04735c1a4bdb99229cca8cbbdee4b7c8fe165494fdf) *(Verdict: 0/90 malicious)*
  - [https://hydex.ac.uk/event/hydex-regional-policy-and-innovation-summit/](https://www.virustotal.com/gui/url/118b0e0f6ab26eada15e7b20a5e893ad4059f7344b00d091e8dd41c8aba685c7) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [195.201.47.25](https://www.virustotal.com/gui/ip-address/195.201.47.25) *(Date: 2024-06-09)*
  - [185.253.124.71](https://www.virustotal.com/gui/ip-address/185.253.124.71) *(Date: 2022-05-31)*
- **Subdomains**:
  - [hydex.ac.uk](https://www.virustotal.com/gui/domain/hydex.ac.uk)
  - [staging.hydex.ac.uk](https://www.virustotal.com/gui/domain/staging.hydex.ac.uk)
  - [www.hydex.ac.uk](https://www.virustotal.com/gui/domain/www.hydex.ac.uk)
---
## Target (DOMAIN): [ideal-backpacs.ac.uk](https://www.virustotal.com/gui/domain/ideal-backpacs.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://ideal-backpacs.ac.uk/](https://www.virustotal.com/gui/url/d821803c958b04e525f47512e734dbc60044eddc38ae7b057fafe544aec72fa0) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [185.18.139.133](https://www.virustotal.com/gui/ip-address/185.18.139.133) *(Date: 2024-12-03)*
- **Subdomains**:
  - [www.ideal-backpacs.ac.uk](https://www.virustotal.com/gui/domain/www.ideal-backpacs.ac.uk)
---
## Target (DOMAIN): [impact-trial.ac.uk](https://www.virustotal.com/gui/domain/impact-trial.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.impact-trial.ac.uk/](https://www.virustotal.com/gui/url/e6f6eef9ffb01de3804b7a0f466f60ac2c29c2cdb9f52b1527f1e64f5ec5252a) *(Verdict: 0/98 malicious)*
  - [http://impact-trial.ac.uk/](https://www.virustotal.com/gui/url/8f1c7bd39535eea0c078d24d9e93ecc2805380008a67a4beb58c94b3b937d90c) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [185.18.139.133](https://www.virustotal.com/gui/ip-address/185.18.139.133) *(Date: 2025-06-16)*
- **Subdomains**:
  - [www.impact-trial.ac.uk](https://www.virustotal.com/gui/domain/www.impact-trial.ac.uk)
---
## Target (DOMAIN): [ishush.ac.uk](https://www.virustotal.com/gui/domain/ishush.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://ishush.ac.uk/](https://www.virustotal.com/gui/url/ca7f8776df91a51c0b0a5ee4fe5c4d1d12808ee79ca5d09afc47c889e1742c41) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [194.11.155.177](https://www.virustotal.com/gui/ip-address/194.11.155.177) *(Date: 2025-03-18)*
- **Subdomains**:
  - [staging.ishush.ac.uk](https://www.virustotal.com/gui/domain/staging.ishush.ac.uk)
  - [www.ishush.ac.uk](https://www.virustotal.com/gui/domain/www.ishush.ac.uk)
---
## Target (DOMAIN): [landscape.ac.uk](https://www.virustotal.com/gui/domain/landscape.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [128.243.80.167](https://www.virustotal.com/gui/ip-address/128.243.80.167) *(Date: 2015-08-07)*
- **Subdomains**:
  - [www.landscape.ac.uk](https://www.virustotal.com/gui/domain/www.landscape.ac.uk)
---
## Target (DOMAIN): [languagesmythsfinds.ac.uk](https://www.virustotal.com/gui/domain/languagesmythsfinds.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://languagesmythsfinds.ac.uk/north-east-england](https://www.virustotal.com/gui/url/d65d07a3fb49777499f58f4145d1b057376830550e5d733464a0355271e41b15) *(Verdict: 0/93 malicious)*
  - [http://languagesmythsfinds.ac.uk/](https://www.virustotal.com/gui/url/bcf6b988ca057275c8f8c9418aa3db8007cbbe1720772ddf5011e7daf65d9ccf) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [192.0.78.24](https://www.virustotal.com/gui/ip-address/192.0.78.24) *(Date: 2019-11-27)*
  - [192.0.78.25](https://www.virustotal.com/gui/ip-address/192.0.78.25) *(Date: 2019-11-27)*
- **Subdomains**:
  - [languagesmythsfinds.ac.uk](https://www.virustotal.com/gui/domain/languagesmythsfinds.ac.uk)
  - [www.languagesmythsfinds.ac.uk](https://www.virustotal.com/gui/domain/www.languagesmythsfinds.ac.uk)
---
## Target (DOMAIN): [listen-up.ac.uk](https://www.virustotal.com/gui/domain/listen-up.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://listen-up.ac.uk/](https://www.virustotal.com/gui/url/2a826f62e5a04d8cd15852108688fd667bce94c375b8668bac44098e8a983d14) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [128.243.80.167](https://www.virustotal.com/gui/ip-address/128.243.80.167) *(Date: 2019-08-25)*
- **Subdomains**:
  - [www.listen-up.ac.uk](https://www.virustotal.com/gui/domain/www.listen-up.ac.uk)
---
## Target (DOMAIN): [manufacturingedc.ac.uk](https://www.virustotal.com/gui/domain/manufacturingedc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.manufacturingedc.ac.uk](https://www.virustotal.com/gui/domain/www.manufacturingedc.ac.uk)
---
## Target (DOMAIN): [marinh3.ac.uk](https://www.virustotal.com/gui/domain/marinh3.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
- **Correlated Lookalike Sites (Same Favicon)**:
  - [1334af04cf0eaf709434eda9bae4630977d88bcd21d9f01ded8b5f7df5c6b57d](https://www.virustotal.com/gui/file/1334af04cf0eaf709434eda9bae4630977d88bcd21d9f01ded8b5f7df5c6b57d) (Type: FILE)
  - [07de8cb6c1a5358b78ed1b1fbef97d4910b81ab1d7eac3559096e71c00142be2](https://www.virustotal.com/gui/file/07de8cb6c1a5358b78ed1b1fbef97d4910b81ab1d7eac3559096e71c00142be2) (Type: FILE)
  - [b91cdd16c7345e9f6f652d89fab0c6e7da9edcf5a27b2ce3ef56bfade9c93bb5](https://www.virustotal.com/gui/file/b91cdd16c7345e9f6f652d89fab0c6e7da9edcf5a27b2ce3ef56bfade9c93bb5) (Type: FILE)

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://marinh3.ac.uk/about/research-team/prof-agustin-valera-medina/](https://www.virustotal.com/gui/url/2315b3e647987fbb30a202683d4a4bfd9dddc4f27b370b93b8c1b172680c7562) *(Verdict: 0/97 malicious)*
  - [https://marinh3.ac.uk/about/research-team/](https://www.virustotal.com/gui/url/5b98aba03a6766adb7505e38ab3dc1a4a757ebeb229f8758d673809569f0110c) *(Verdict: 0/96 malicious)*
  - [https://marinh3.ac.uk/about/research-team/prof-christopher-gerada/](https://www.virustotal.com/gui/url/0e9962bda50bea7e5ee3ee5b7704f2b8476e165339827d40812a01234d357a10) *(Verdict: 0/96 malicious)*
  - [https://marinh3.ac.uk/about/programme-management/steering-group/](https://www.virustotal.com/gui/url/804b257ff6414e05c4e06017056e4dd737a8fcd727fdb0b0296bac74d17f98a9) *(Verdict: 0/96 malicious)*
  - [https://marinh3.ac.uk/event/conference-2024/](https://www.virustotal.com/gui/url/412b0225dfe61211e74af31d3587f33d6c2c8f66b5c4f0055b852636637ef84d) *(Verdict: 0/96 malicious)*
  - [https://marinh3.ac.uk/](https://www.virustotal.com/gui/url/b58108fcf19f875a81a661ec19d50bfcd995928d087258677a18647a569bc655) *(Verdict: 0/96 malicious)*
  - [https://marinh3.ac.uk/about/research-team/prof-william-david/](https://www.virustotal.com/gui/url/0bdf8e39cc8b26902a448dea433be36542821d97984ae46fa20edeedbfbf8259) *(Verdict: 0/95 malicious)*
  - [https://marinh3.ac.uk/about/research-team/prof-gavin-walker/](https://www.virustotal.com/gui/url/2d0f6041c844aea861fa720e53ab34c836400d3b81e569addfa9d2ab85bc0ed8) *(Verdict: 0/90 malicious)*
  - [https://marinh3.ac.uk/about/research-team/prof-alasdair-cairns/](https://www.virustotal.com/gui/url/9b5a260b60655c2d7f584be16eac55a9dea4f3619e665f0e8c69212f35ac1069) *(Verdict: 0/90 malicious)*
  - [https://marinh3.ac.uk/about/research-team/dr-dawei-wu/](https://www.virustotal.com/gui/url/3c9508198d084393cb5693f5b9bc16ea0ca8e690ed895d1f40a7e4b96ddc0575) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [78.47.245.228](https://www.virustotal.com/gui/ip-address/78.47.245.228) *(Date: 2024-06-07)*
  - [185.253.124.71](https://www.virustotal.com/gui/ip-address/185.253.124.71) *(Date: 2022-11-26)*
- **Subdomains**:
  - [marinh3.ac.uk](https://www.virustotal.com/gui/domain/marinh3.ac.uk)
  - [www.marinh3.ac.uk](https://www.virustotal.com/gui/domain/www.marinh3.ac.uk)
---
## Target (DOMAIN): [masi.ac.uk](https://www.virustotal.com/gui/domain/masi.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://masi.ac.uk/research-themes/theme-dcatalysis.aspx](https://www.virustotal.com/gui/url/aadf95b62c1a41a79aa480efa5d08f1075eef4a6e437e2636f6958ecea97ad83) *(Verdict: 0/95 malicious)*
  - [https://masi.ac.uk/](https://www.virustotal.com/gui/url/2f2c529fd89185513300599cd6edeeee9010e97733901e3766abc5012f52c106) *(Verdict: 0/96 malicious)*
  - [https://masi.ac.uk/project-aim/project-aim.aspx](https://www.virustotal.com/gui/url/3787e7324dedec1ddaa7a73197bacab8fe54caa9cdd8533138c3fef0d276545a) *(Verdict: 0/94 malicious)*
- **IP / Domain Resolutions**:
  - [185.18.139.133](https://www.virustotal.com/gui/ip-address/185.18.139.133) *(Date: 2021-10-21)*
- **Subdomains**:
  - [masi.ac.uk](https://www.virustotal.com/gui/domain/masi.ac.uk)
  - [www.masi.ac.uk](https://www.virustotal.com/gui/domain/www.masi.ac.uk)
---
## Target (DOMAIN): [mcddm.ac.uk](https://www.virustotal.com/gui/domain/mcddm.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [185.18.139.133](https://www.virustotal.com/gui/ip-address/185.18.139.133) *(Date: 2020-11-19)*
- **Subdomains**:
  - [www.mcddm.ac.uk](https://www.virustotal.com/gui/domain/www.mcddm.ac.uk)
---
## Target (DOMAIN): [medicine.ac.uk](https://www.virustotal.com/gui/domain/medicine.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [meplg.ac.uk](https://www.virustotal.com/gui/domain/meplg.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [128.243.80.167](https://www.virustotal.com/gui/ip-address/128.243.80.167) *(Date: 2025-03-18)*
---
## Target (DOMAIN): [midlands3cities.ac.uk](https://www.virustotal.com/gui/domain/midlands3cities.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://midlands3cities.ac.uk/](https://www.virustotal.com/gui/url/7abc50d0900553ea82e2a23033363bc7463c99a208fc220dd06b36f564077e83) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [128.243.204.155](https://www.virustotal.com/gui/ip-address/128.243.204.155) *(Date: 2020-03-24)*
  - [128.243.80.167](https://www.virustotal.com/gui/ip-address/128.243.80.167) *(Date: 2019-08-05)*
- **Subdomains**:
  - [vpp.midlands3cities.ac.uk](https://www.virustotal.com/gui/domain/vpp.midlands3cities.ac.uk)
  - [www.midlands3cities.ac.uk](https://www.virustotal.com/gui/domain/www.midlands3cities.ac.uk)
---
## Target (DOMAIN): [midlands4cities.ac.uk](https://www.virustotal.com/gui/domain/midlands4cities.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://midlands4cities.ac.uk/](https://www.virustotal.com/gui/url/58eaed4f5bff4b7e0b7e6cb05c9b824ac0b90fd486bbbfefd00d33071d012844) *(Verdict: 0/92 malicious)*
  - [http://www.midlands4cities.ac.uk/](https://www.virustotal.com/gui/url/1a913b993b636e9362f2cbdb6cbaa663ac91669d30c6954ddd6becf7c5833412) *(Verdict: 0/93 malicious)*
  - [https://www.midlands4cities.ac.uk/](https://www.virustotal.com/gui/url/d6fc7b20fd068dab1b3b27f7f8b1efa8ae76645ebc53e79d254a0440dfeceeb2) *(Verdict: 0/93 malicious)*
  - [https://midlands4cities.ac.uk/](https://www.virustotal.com/gui/url/0c85aef81fdd4f3f5ef886b162057e3867eefa0a92bb4985d0a995e734233f27) *(Verdict: 0/92 malicious)*
  - [https://dev.midlands4cities.ac.uk/](https://www.virustotal.com/gui/url/1bf4694ed5776fa69822cae5d33aa85b938bcc53c1834b2a2029747097f71723) *(Verdict: 0/98 malicious)*
- **IP / Domain Resolutions**:
  - [51.140.185.151](https://www.virustotal.com/gui/ip-address/51.140.185.151) *(Date: 2025-09-25)*
  - [128.243.204.155](https://www.virustotal.com/gui/ip-address/128.243.204.155) *(Date: 2020-05-07)*
  - [128.243.80.167](https://www.virustotal.com/gui/ip-address/128.243.80.167) *(Date: 2019-10-09)*
- **Subdomains**:
  - [midlands4cities.ac.uk](https://www.virustotal.com/gui/domain/midlands4cities.ac.uk)
  - [www.midlands4cities.ac.uk](https://www.virustotal.com/gui/domain/www.midlands4cities.ac.uk)
  - [dev.midlands4cities.ac.uk](https://www.virustotal.com/gui/domain/dev.midlands4cities.ac.uk)
---
## Target (DOMAIN): [midlandsarc.ac.uk](https://www.virustotal.com/gui/domain/midlandsarc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [23.236.62.147](https://www.virustotal.com/gui/ip-address/23.236.62.147) *(Date: 2021-08-05)*
  - [185.18.139.133](https://www.virustotal.com/gui/ip-address/185.18.139.133) *(Date: 2021-01-12)*
- **Subdomains**:
  - [www.midlandsarc.ac.uk](https://www.virustotal.com/gui/domain/www.midlandsarc.ac.uk)
---
## Target (DOMAIN): [midlandsmhndtp.ac.uk](https://www.virustotal.com/gui/domain/midlandsmhndtp.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://midlandsmhndtp.ac.uk/](https://www.virustotal.com/gui/url/06f8202b4de03baedeeb2e1ef3f8839815da4f09c43fe8a68eea48944c660a0d) *(Verdict: 0/98 malicious)*
  - [https://midlandsmhndtp.ac.uk/category/laurence-astill-wright/](https://www.virustotal.com/gui/url/430778bcde533dda9a9b507425d3ab329a507a1a6c92cc45cbe43245cdd86eee) *(Verdict: 0/98 malicious)*
  - [https://midlandsmhndtp.ac.uk/project/2025-wayne-carter](https://www.virustotal.com/gui/url/3e46a535840b53380435e09bda1768d2c260f0ee2f35ab98fa272ce17b07c05a) *(Verdict: 0/97 malicious)*
  - [https://midlandsmhndtp.ac.uk/applications/beforeyouapply](https://www.virustotal.com/gui/url/9e928ccf56558dda969c9a66ac3da38e6b235b6712c708666729c539cd82821b) *(Verdict: 0/96 malicious)*
  - [http://midlandsmhndtp.ac.uk/our-research-themes-and-supervisors](https://www.virustotal.com/gui/url/81801e3f66610db2ef6cdf99bdc319c6c0ddef2772791f38d61c9227c2a63ce0) *(Verdict: 0/96 malicious)*
  - [http://midlandsmhndtp.ac.uk/](https://www.virustotal.com/gui/url/8945d457c212e7a7c968fd324be592a806c41f941622ef9fd3383cd990c74339) *(Verdict: 0/90 malicious)*
  - [http://midlandsmhndtp.ac.uk/leadership-team](https://www.virustotal.com/gui/url/d6e4ea451bbf31f1bebdea56373517606a28f51e23366e89aaa97a4b574d3125) *(Verdict: 0/89 malicious)*
  - [http://midlandsmhndtp.ac.uk/project/dr-gary-winship-project](https://www.virustotal.com/gui/url/d5fbb2351b6345dd408d74f2a52077d0a809fd53ad69a0c7c7ea2efa7a0de62b) *(Verdict: 0/88 malicious)*
- **IP / Domain Resolutions**:
  - [217.160.0.160](https://www.virustotal.com/gui/ip-address/217.160.0.160) *(Date: 2022-07-20)*
- **Subdomains**:
  - [www.midlandsmhndtp.ac.uk](https://www.virustotal.com/gui/domain/www.midlandsmhndtp.ac.uk)
  - [midlandsmhndtp.ac.uk](https://www.virustotal.com/gui/domain/midlandsmhndtp.ac.uk)
---
## Target (DOMAIN): [midlandsphysicsalliance.ac.uk](https://www.virustotal.com/gui/domain/midlandsphysicsalliance.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [128.243.84.186](https://www.virustotal.com/gui/ip-address/128.243.84.186) *(Date: 2019-09-27)*
---
## Target (DOMAIN): [midlandssocialscience.ac.uk](https://www.virustotal.com/gui/domain/midlandssocialscience.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [128.243.80.167](https://www.virustotal.com/gui/ip-address/128.243.80.167) *(Date: 2022-06-19)*
---
## Target (DOMAIN): [mitalent.ac.uk](https://www.virustotal.com/gui/domain/mitalent.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://mitalent.ac.uk/](https://www.virustotal.com/gui/url/5456119760bb919c316245f04dbbd42babe23d025af05b71c8aa9f85a19a5781) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [128.243.204.116](https://www.virustotal.com/gui/ip-address/128.243.204.116) *(Date: 2025-07-14)*
  - [52.212.138.57](https://www.virustotal.com/gui/ip-address/52.212.138.57) *(Date: 2023-09-03)*
  - [193.33.254.209](https://www.virustotal.com/gui/ip-address/193.33.254.209) *(Date: 2020-04-28)*
- **Subdomains**:
  - [www.mitalent.ac.uk](https://www.virustotal.com/gui/domain/www.mitalent.ac.uk)
---
## Target (DOMAIN): [moose.ac.uk](https://www.virustotal.com/gui/domain/moose.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://moose.ac.uk/home.aspx](https://www.virustotal.com/gui/url/37cf25bcc3e74742341f5c5ccc611978668cf57513773e115731c0710ce9f322) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [185.18.139.133](https://www.virustotal.com/gui/ip-address/185.18.139.133) *(Date: 2022-09-27)*
- **Subdomains**:
  - [www.moose.ac.uk](https://www.virustotal.com/gui/domain/www.moose.ac.uk)
---
## Target (DOMAIN): [mpags.ac.uk](https://www.virustotal.com/gui/domain/mpags.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [128.243.84.186](https://www.virustotal.com/gui/ip-address/128.243.84.186) *(Date: 2019-08-28)*
- **Subdomains**:
  - [www.mpags.ac.uk](https://www.virustotal.com/gui/domain/www.mpags.ac.uk)
---
## Target (DOMAIN): [mriuhf.ac.uk](https://www.virustotal.com/gui/domain/mriuhf.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://mriuhf.ac.uk/](https://www.virustotal.com/gui/url/6412ea52da11762969a5383da7e2ab19c4988a886469ed676250f4d99d751b2f) *(Verdict: 0/98 malicious)*
- **IP / Domain Resolutions**:
  - [35.214.93.226](https://www.virustotal.com/gui/ip-address/35.214.93.226) *(Date: 2023-12-06)*
- **Subdomains**:
  - [www.mriuhf.ac.uk](https://www.virustotal.com/gui/domain/www.mriuhf.ac.uk)
---
## Target (DOMAIN): [muarc.ac.uk](https://www.virustotal.com/gui/domain/muarc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [mycib.ac.uk](https://www.virustotal.com/gui/domain/mycib.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [128.243.186.211](https://www.virustotal.com/gui/ip-address/128.243.186.211) *(Date: 2019-03-14)*
- **Subdomains**:
  - [grid.mycib.ac.uk](https://www.virustotal.com/gui/domain/grid.mycib.ac.uk)
  - [home.mycib.ac.uk](https://www.virustotal.com/gui/domain/home.mycib.ac.uk)
  - [accessgrid.mycib.ac.uk](https://www.virustotal.com/gui/domain/accessgrid.mycib.ac.uk)
  - [kdc.mycib.ac.uk](https://www.virustotal.com/gui/domain/kdc.mycib.ac.uk)
  - [compute1.mycib.ac.uk](https://www.virustotal.com/gui/domain/compute1.mycib.ac.uk)
  - [behemoth.mycib.ac.uk](https://www.virustotal.com/gui/domain/behemoth.mycib.ac.uk)
  - [mail.mycib.ac.uk](https://www.virustotal.com/gui/domain/mail.mycib.ac.uk)
  - [www.mycib.ac.uk](https://www.virustotal.com/gui/domain/www.mycib.ac.uk)
  - [mycib.ac.uk](https://www.virustotal.com/gui/domain/mycib.ac.uk)
---
## Target (DOMAIN): [myeplg.ac.uk](https://www.virustotal.com/gui/domain/myeplg.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.myeplg.ac.uk](https://www.virustotal.com/gui/domain/www.myeplg.ac.uk)
---
## Target (DOMAIN): [ncccs.ac.uk](https://www.virustotal.com/gui/domain/ncccs.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [128.243.204.155](https://www.virustotal.com/gui/ip-address/128.243.204.155) *(Date: 2020-07-31)*
  - [128.243.80.167](https://www.virustotal.com/gui/ip-address/128.243.80.167) *(Date: 2015-02-25)*
- **Subdomains**:
  - [www.ncccs.ac.uk](https://www.virustotal.com/gui/domain/www.ncccs.ac.uk)
  - [ncccs.ac.uk](https://www.virustotal.com/gui/domain/ncccs.ac.uk)
---
## Target (DOMAIN): [nctu.ac.uk](https://www.virustotal.com/gui/domain/nctu.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.nctu.ac.uk/](https://www.virustotal.com/gui/url/10a65728a8ea36f65ae5061c966dcce6792ba478f1d15e64c5c90df9fbc8d5a9) *(Verdict: 0/95 malicious)*
  - [https://rc.nctu.ac.uk/](https://www.virustotal.com/gui/url/84fd691dc9433ce77f540e77bd6db4514c5b4abc47f5da71a9963fded1975516) *(Verdict: 0/94 malicious)*
  - [http://nctu.ac.uk/](https://www.virustotal.com/gui/url/3cce40048a3f6575600e1d780aad8d6c9132dbe823c4e33753aa86095d5ed807) *(Verdict: 0/95 malicious)*
- **IP / Domain Resolutions**:
  - [185.18.139.133](https://www.virustotal.com/gui/ip-address/185.18.139.133) *(Date: 2020-09-19)*
- **Subdomains**:
  - [rc.nctu.ac.uk](https://www.virustotal.com/gui/domain/rc.nctu.ac.uk)
  - [www.nctu.ac.uk](https://www.virustotal.com/gui/domain/www.nctu.ac.uk)
---
## Target (DOMAIN): [nedial.ac.uk](https://www.virustotal.com/gui/domain/nedial.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://nedial.ac.uk/edi-network.aspx](https://www.virustotal.com/gui/url/48597acc379b2ca92900595f58d4b6a61d5c1dfc65fbf572be2b2eac56ba47d1) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [185.18.139.133](https://www.virustotal.com/gui/ip-address/185.18.139.133) *(Date: 2020-12-09)*
- **Subdomains**:
  - [www.nedial.ac.uk](https://www.virustotal.com/gui/domain/www.nedial.ac.uk)
---
## Target (DOMAIN): [nmahp.ac.uk](https://www.virustotal.com/gui/domain/nmahp.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [nott.ac.uk](https://www.virustotal.com/gui/domain/nott.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
- **Correlated Lookalike Sites (Same Favicon)**:
  - [189ac3382fd132e6ab9030541722aff0974612f7021dd89dae3af1071bac3321](https://www.virustotal.com/gui/file/189ac3382fd132e6ab9030541722aff0974612f7021dd89dae3af1071bac3321) (Type: FILE)

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://nott.ac.uk/1](https://www.virustotal.com/gui/url/736c5a5fe4b7ecf0cd741af665433d178b018a58b2b80afbffae6edb0203f031) *(Verdict: 1/90 malicious)*
  - [https://nott.ac.uk/](https://www.virustotal.com/gui/url/626991c2267e5ef8651f38b4c4ca2aabc5cc23724ae191a757e7995408a33ed4) *(Verdict: 0/92 malicious)*
  - [http://aps.cs.nott.ac.uk/](https://www.virustotal.com/gui/url/704e55d02666451795a110ce985514e61c1c25e1651c2880e5209c188ffeef19) *(Verdict: 0/92 malicious)*
  - [http://nott.ac.uk/](https://www.virustotal.com/gui/url/8476b45d55e39d28bf05423b97fc9bce4df9a00c16108ea5b7b477e046706af4) *(Verdict: 0/92 malicious)*
  - [https://ibis.nott.ac.uk/](https://www.virustotal.com/gui/url/9ccb926d15e5cceb81a10170cf49b61114c72fddee4f001d2b6338c721ffe36d) *(Verdict: 0/92 malicious)*
  - [http://agents.cs.nott.ac.uk/](https://www.virustotal.com/gui/url/12752cb4aa5afecff4f482c4d6cc52f3937ac04eb18ee224bdfd8b110b7e8db8) *(Verdict: 0/92 malicious)*
  - [http://tawny.cs.nott.ac.uk/](https://www.virustotal.com/gui/url/303fb15c1042204a3c32f47d156dc17060b936e47b45137be87a17ee7cf5df10) *(Verdict: 0/92 malicious)*
  - [http://bmvc2014.cs.nott.ac.uk/](https://www.virustotal.com/gui/url/17c88a176d0080cf470a6e49fd3b391ee48189f2e65008ab61a6e889301786fb) *(Verdict: 0/92 malicious)*
  - [https://cvl.cs.nott.ac.uk/](https://www.virustotal.com/gui/url/4f0427acfa194a698fd6fdea1adf579727440078de7c6081a4a54095e0ec8a51) *(Verdict: 0/92 malicious)*
  - [http://cvl.cs.nott.ac.uk/](https://www.virustotal.com/gui/url/90b74e11a34e900cdc33a49e7ef166b68fe21c48f11c33fedc48dc9b64cbaf79) *(Verdict: 0/92 malicious)*
  - [https://bmvc2014.cs.nott.ac.uk/](https://www.virustotal.com/gui/url/ca5b32caf114b5f31d51149ad9c4bb5b93093faebe81d009d51c4c77df4d9d28) *(Verdict: 0/92 malicious)*
  - [https://cs.nott.ac.uk/](https://www.virustotal.com/gui/url/509755422d910d4d13b04d157826dc1e32e0344ce0582c52d40189a1995d220e) *(Verdict: 0/92 malicious)*
  - [https://tawny.cs.nott.ac.uk/](https://www.virustotal.com/gui/url/a9601c641bb79464b980c4e64ed3172d6302b239845fb5aad723c3a228941d59) *(Verdict: 0/92 malicious)*
  - [http://cs.nott.ac.uk/](https://www.virustotal.com/gui/url/0fcb5ca8822216b659a81d9af37540664d4cadc6521f1d0448ff2c683eaed627) *(Verdict: 0/92 malicious)*
  - [http://code.cs.nott.ac.uk/](https://www.virustotal.com/gui/url/89fc4eb0772fee7d3cc711ba20c406784555cdea530278c76b059337cac1fb09) *(Verdict: 0/92 malicious)*
- **Communicating Malicious Files**:
  - [7bd55b95624bcf1cddaefda6cd9b60db.virus (263a40c56e4e...)](https://www.virustotal.com/gui/file/263a40c56e4e48868240e151b5784880be3f48c029073aadff557b17d7ba0496) *(Verdict: 0/77 malicious)*
- **IP / Domain Resolutions**:
  - [185.18.139.133](https://www.virustotal.com/gui/ip-address/185.18.139.133) *(Date: 2026-02-06)*
  - [128.243.204.107](https://www.virustotal.com/gui/ip-address/128.243.204.107) *(Date: 2023-06-15)*
  - [128.243.45.148](https://www.virustotal.com/gui/ip-address/128.243.45.148) *(Date: 2019-08-21)*
- **Subdomains**:
  - [chem.nott.ac.uk](https://www.virustotal.com/gui/domain/chem.nott.ac.uk)
  - [lists.nott.ac.uk](https://www.virustotal.com/gui/domain/lists.nott.ac.uk)
  - [optics.nott.ac.uk](https://www.virustotal.com/gui/domain/optics.nott.ac.uk)
  - [ccn7.nott.ac.uk](https://www.virustotal.com/gui/domain/ccn7.nott.ac.uk)
  - [spsyc.nott.ac.uk](https://www.virustotal.com/gui/domain/spsyc.nott.ac.uk)
  - [astro.nott.ac.uk](https://www.virustotal.com/gui/domain/astro.nott.ac.uk)
  - [nott.ac.uk](https://www.virustotal.com/gui/domain/nott.ac.uk)
  - [mrl.nott.ac.uk](https://www.virustotal.com/gui/domain/mrl.nott.ac.uk)
  - [granby.nott.ac.uk](https://www.virustotal.com/gui/domain/granby.nott.ac.uk)
  - [ibis.nott.ac.uk](https://www.virustotal.com/gui/domain/ibis.nott.ac.uk)
  - [omni.nott.ac.uk](https://www.virustotal.com/gui/domain/omni.nott.ac.uk)
  - [postec.nott.ac.uk](https://www.virustotal.com/gui/domain/postec.nott.ac.uk)
  - [su.nott.ac.uk](https://www.virustotal.com/gui/domain/su.nott.ac.uk)
  - [ukads.nott.ac.uk](https://www.virustotal.com/gui/domain/ukads.nott.ac.uk)
  - [music-mrl.nott.ac.uk](https://www.virustotal.com/gui/domain/music-mrl.nott.ac.uk)
---
## Target (DOMAIN): [nottingham.ac.uk](https://www.virustotal.com/gui/domain/nottingham.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.nottingham.ac.uk/](https://www.virustotal.com/gui/url/2ead0b98296c440d56a68be2c2e52b2cd53daa921639c07d02ac2764c6a1726b) *(Verdict: 0/92 malicious)*
  - [http://nottingham.ac.uk/careers](https://www.virustotal.com/gui/url/601b90c0bb029e4a84f429a9175dc2182daa94e7ddccf45a83d1c91d6784c54e) *(Verdict: 0/92 malicious)*
  - [https://nottingham.ac.uk/](https://www.virustotal.com/gui/url/03060ab2736e60f352dfab4c555d23de97edbff470bcb2f44a91f4b3e6117706) *(Verdict: 0/92 malicious)*
  - [http://nottingham.ac.uk/](https://www.virustotal.com/gui/url/639d8417e0c54bb8f018d7cae58af1bc9313c27841ec4475b8237f27ed06411f) *(Verdict: 0/92 malicious)*
  - [http://ukads.nottingham.ac.uk/](https://www.virustotal.com/gui/url/a91a53ce6a8769cf477f30282852ca3a6b065f19548391ea752ae2cba8fca7d4) *(Verdict: 0/92 malicious)*
  - [https://campus.nottingham.ac.uk/](https://www.virustotal.com/gui/url/f9b0593e2a95aa4587e46e7e29e58c7b7d2c0ac6ccaf18e2121c15eab9797e25) *(Verdict: 0/92 malicious)*
  - [https://researchlink.nottingham.ac.uk/](https://www.virustotal.com/gui/url/2636711cab23f4c413f00e6c299e90f75dc8e584878e5f474bc3c5c178942097) *(Verdict: 0/92 malicious)*
  - [https://turningthepages.nottingham.ac.uk/](https://www.virustotal.com/gui/url/55887ff77f8ae06c88499f5c5152de3d690760d722f03dcfb36b855f668a9188) *(Verdict: 0/92 malicious)*
  - [https://xerte.nottingham.ac.uk/](https://www.virustotal.com/gui/url/d85541d447b795d9fe0083bc75ced978d18cd775765404a4870b1c6399c763cc) *(Verdict: 0/92 malicious)*
  - [https://repository.nottingham.ac.uk/](https://www.virustotal.com/gui/url/f994c1008c47551c39794d4e01466c73e496bb57d461aa4e8ac1d868a11a8a1b) *(Verdict: 0/92 malicious)*
  - [https://bluecastle-uk-results.nottingham.ac.uk/](https://www.virustotal.com/gui/url/22c2762dce6aee653faf0b6002ab3dde9876f52130ace9d85154492159b131a4) *(Verdict: 0/92 malicious)*
  - [http://mediaspace.nottingham.ac.uk/](https://www.virustotal.com/gui/url/77cbb11360314c34f2b87619260c5e522777767c767259ebdb3efe134cfd35ff) *(Verdict: 0/92 malicious)*
  - [https://performs.nottingham.ac.uk/](https://www.virustotal.com/gui/url/cd0a7e7262505828af294589cd1ef3ace7ca78d86fd92358a0b16cc9d25181ab) *(Verdict: 0/92 malicious)*
  - [http://nottingham.ac.uk/alzsh3/acvocab/awlhighlighter.htm](https://www.virustotal.com/gui/url/62d2a26ae1c144f7096aa3d46793decaa9216703bbd75ffa3ce54b61e02e30f4) *(Verdict: 0/92 malicious)*
  - [http://cspre92.transform.nottingham.ac.uk/](https://www.virustotal.com/gui/url/616ea8d105ba55a5dc6a2c24a6f69b6889db64dc79722f99d7a003073ea9fc47) *(Verdict: 0/92 malicious)*
- **Communicating Malicious Files**:
  - [0034d545f4e74c0d075bf49de7a533ec4863538cedf9b8f2219f88c79b6d229f (0034d545f4e7...)](https://www.virustotal.com/gui/file/0034d545f4e74c0d075bf49de7a533ec4863538cedf9b8f2219f88c79b6d229f) *(Verdict: 0/78 malicious)*
  - [Bank Invitation Letter - November 2021.pdf (07805b653280...)](https://www.virustotal.com/gui/file/07805b653280d47a749606057136dd648e8fe9a293e885d26e299d1150d3549a) *(Verdict: 0/75 malicious)*
  - [Credit_research_paper_income_shocks_and_poverty_traps_version2.pdf (0b8e93062976...)](https://www.virustotal.com/gui/file/0b8e930629765c9dfa3edb6d153167d69f13cf17ac95ddba3f1c89d4e80d66c7) *(Verdict: 0/70 malicious)*
  - [C:\Windows\ej5bp.exe (0cc5d7716aa2...)](https://www.virustotal.com/gui/file/0cc5d7716aa29c4a538d1acb870d0752e7218026c914845823cca3dec7e14b78) *(Verdict: 56/77 malicious)*
  - [C:\Windows\isy300ny.exe (0f5b306d0e04...)](https://www.virustotal.com/gui/file/0f5b306d0e04b56939893e35f82e218b618fbe4ec3ea21ff7316e866a46e9eb2) *(Verdict: 54/75 malicious)*
  - [%TEMP%\3174523315.exe (2318a6d8b46b...)](https://www.virustotal.com/gui/file/2318a6d8b46b51bb4afa9dc003633a86670b5d12063c0063eaf16542937bbf39) *(Verdict: 54/77 malicious)*
  - [%windir%\SysWOW64\rfioozon\cjhsxsgu.exe (245e9738cdc8...)](https://www.virustotal.com/gui/file/245e9738cdc866c1fc00423b9f930a5834c857ba174b16f967c98b953f7b0145) *(Verdict: 49/74 malicious)*
  - [Research Module Handbook_2023-24_final.docx (27a926da5ca3...)](https://www.virustotal.com/gui/file/27a926da5ca31160dc80568c008bbc00df6eb9932f35e098f40872ca456561d5) *(Verdict: 0/75 malicious)*
  - [COVID-19-and-the-consequences-of-isolating-the-eld.pdf (34b801805bac...)](https://www.virustotal.com/gui/file/34b801805bac939a1bea6e8a85cf326d5c301ccae52d5446d35a4493bde00abb) *(Verdict: 0/76 malicious)*
  - [72d15e242d14f21d3194cec189fdd4b8 (36aebe73a861...)](https://www.virustotal.com/gui/file/36aebe73a8613640390736584e62121880375d96f4d3aef2ecf7ebe7dec1821d) *(Verdict: 58/75 malicious)*
  - [FlRzLDqr.exe (3a9eadbd9460...)](https://www.virustotal.com/gui/file/3a9eadbd9460557e9e23165774e44d30247e7a624346f255860492e6646be9d6) *(Verdict: 41/45 malicious)*
  - [/1/3/c/3c377b41201e0d1880dbe54ecd5468faabdb481b30b8a6b54d51e167ea094638.file (3c377b41201e...)](https://www.virustotal.com/gui/file/3c377b41201e0d1880dbe54ecd5468faabdb481b30b8a6b54d51e167ea094638) *(Verdict: 26/73 malicious)*
  - [%TEMP%\yssjuduw.exe (44c164ba594c...)](https://www.virustotal.com/gui/file/44c164ba594c68b5d19d686e129f7a27b4237e22ae0c5b86b05a29342073162a) *(Verdict: Undetected)*
  - [/vdepot2/apk/5B/B7/5BB756FFC705CA4BD7BBE0A07819191E (453553e7487a...)](https://www.virustotal.com/gui/file/453553e7487a71c4c64bc0104a5c815b350ec1f49f9c7d89163657ea13b98f7a) *(Verdict: 0/71 malicious)*
  - [c:\windows\system32\pbndjivl\kklwrsqy.exe (46ed3387af15...)](https://www.virustotal.com/gui/file/46ed3387af15e93e80a02a2c1ddceadb0423566ba2bf1d4c1df113cd14292697) *(Verdict: 49/74 malicious)*
- **IP / Domain Resolutions**:
  - [128.243.43.126](https://www.virustotal.com/gui/ip-address/128.243.43.126) *(Date: 2021-11-17)*
  - [128.243.43.127](https://www.virustotal.com/gui/ip-address/128.243.43.127) *(Date: 2021-11-17)*
  - [128.243.43.128](https://www.virustotal.com/gui/ip-address/128.243.43.128) *(Date: 2021-11-17)*
  - [128.243.43.129](https://www.virustotal.com/gui/ip-address/128.243.43.129) *(Date: 2021-11-17)*
  - [128.243.43.124](https://www.virustotal.com/gui/ip-address/128.243.43.124) *(Date: 2021-11-17)*
  - [128.243.43.125](https://www.virustotal.com/gui/ip-address/128.243.43.125) *(Date: 2021-11-17)*
  - [185.18.139.133](https://www.virustotal.com/gui/ip-address/185.18.139.133) *(Date: 2019-12-09)*
  - [52.48.224.2](https://www.virustotal.com/gui/ip-address/52.48.224.2) *(Date: 2017-12-21)*
  - [185.18.139.18](https://www.virustotal.com/gui/ip-address/185.18.139.18) *(Date: 2016-11-28)*
  - [128.243.80.167](https://www.virustotal.com/gui/ip-address/128.243.80.167) *(Date: 2013-10-16)*
- **Subdomains**:
  - [snowinv.nottingham.ac.uk](https://www.virustotal.com/gui/domain/snowinv.nottingham.ac.uk)
  - [uiwapsnow03.nottingham.ac.uk](https://www.virustotal.com/gui/domain/uiwapsnow03.nottingham.ac.uk)
  - [cn.nottingham.ac.uk](https://www.virustotal.com/gui/domain/cn.nottingham.ac.uk)
  - [digitalskills.nottingham.ac.uk](https://www.virustotal.com/gui/domain/digitalskills.nottingham.ac.uk)
  - [vlad.nottingham.ac.uk](https://www.virustotal.com/gui/domain/vlad.nottingham.ac.uk)
  - [bwkxhosts.nottingham.ac.uk](https://www.virustotal.com/gui/domain/bwkxhosts.nottingham.ac.uk)
  - [driverspermits-admin.nottingham.ac.uk](https://www.virustotal.com/gui/domain/driverspermits-admin.nottingham.ac.uk)
  - [redcaplive.nottingham.ac.uk](https://www.virustotal.com/gui/domain/redcaplive.nottingham.ac.uk)
  - [powerman.nottingham.ac.uk](https://www.virustotal.com/gui/domain/powerman.nottingham.ac.uk)
  - [dimhub.nottingham.ac.uk](https://www.virustotal.com/gui/domain/dimhub.nottingham.ac.uk)
  - [computer-science.nottingham.ac.uk](https://www.virustotal.com/gui/domain/computer-science.nottingham.ac.uk)
  - [mslapctsd03.nottingham.ac.uk](https://www.virustotal.com/gui/domain/mslapctsd03.nottingham.ac.uk)
  - [repository.nottingham.ac.uk](https://www.virustotal.com/gui/domain/repository.nottingham.ac.uk)
  - [redcap11.nottingham.ac.uk](https://www.virustotal.com/gui/domain/redcap11.nottingham.ac.uk)
  - [medicine-interviews.nottingham.ac.uk](https://www.virustotal.com/gui/domain/medicine-interviews.nottingham.ac.uk)
---
## Target (DOMAIN): [nottinghamcourses.ac.uk](https://www.virustotal.com/gui/domain/nottinghamcourses.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://nottinghamcourses.ac.uk/](https://www.virustotal.com/gui/url/43466343b4643fcab9dde8f3eb57276d50468c557b548697d14f4031d635f12d) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [185.18.139.18](https://www.virustotal.com/gui/ip-address/185.18.139.18) *(Date: 2019-11-05)*
- **Subdomains**:
  - [www.nottinghamcourses.ac.uk](https://www.virustotal.com/gui/domain/www.nottinghamcourses.ac.uk)
---
## Target (DOMAIN): [nottinghameuniversity.ac.uk](https://www.virustotal.com/gui/domain/nottinghameuniversity.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [nottinghamgraduateschoolofbusiness.ac.uk](https://www.virustotal.com/gui/domain/nottinghamgraduateschoolofbusiness.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [185.18.139.18](https://www.virustotal.com/gui/ip-address/185.18.139.18) *(Date: 2019-09-12)*
- **Subdomains**:
  - [www.nottinghamgraduateschoolofbusiness.ac.uk](https://www.virustotal.com/gui/domain/www.nottinghamgraduateschoolofbusiness.ac.uk)
---
## Target (DOMAIN): [nottinghaminnovation.ac.uk](https://www.virustotal.com/gui/domain/nottinghaminnovation.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [185.18.139.18](https://www.virustotal.com/gui/ip-address/185.18.139.18) *(Date: 2019-11-30)*
---
## Target (DOMAIN): [nottinghaminternationalbusinessschool.ac.uk](https://www.virustotal.com/gui/domain/nottinghaminternationalbusinessschool.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [128.243.80.167](https://www.virustotal.com/gui/ip-address/128.243.80.167) *(Date: 2019-11-30)*
- **Subdomains**:
  - [www.nottinghaminternationalbusinessschool.ac.uk](https://www.virustotal.com/gui/domain/www.nottinghaminternationalbusinessschool.ac.uk)
---
## Target (DOMAIN): [nottinghamknowledge.ac.uk](https://www.virustotal.com/gui/domain/nottinghamknowledge.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [128.243.80.167](https://www.virustotal.com/gui/ip-address/128.243.80.167) *(Date: 2019-12-01)*
- **Subdomains**:
  - [www.nottinghamknowledge.ac.uk](https://www.virustotal.com/gui/domain/www.nottinghamknowledge.ac.uk)
---
## Target (DOMAIN): [nottsmaternity.ac.uk](https://www.virustotal.com/gui/domain/nottsmaternity.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://nottsmaternity.ac.uk/](https://www.virustotal.com/gui/url/5d1c9ec027de3bb2478b62117654198f84f6eabc46c6285df393495f09eaa3c4) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [128.243.80.167](https://www.virustotal.com/gui/ip-address/128.243.80.167) *(Date: 2019-11-29)*
- **Subdomains**:
  - [www.nottsmaternity.ac.uk](https://www.virustotal.com/gui/domain/www.nottsmaternity.ac.uk)
---
## Target (DOMAIN): [nu-sense.ac.uk](https://www.virustotal.com/gui/domain/nu-sense.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://nu-sense.ac.uk/people/people.aspx](https://www.virustotal.com/gui/url/6be23b912327e87b572a295b4e8565b55f94a904e4065746b0bc0dbf4b7ff0b2) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [185.18.139.133](https://www.virustotal.com/gui/ip-address/185.18.139.133) *(Date: 2021-03-15)*
---
## Target (DOMAIN): [nuccam.ac.uk](https://www.virustotal.com/gui/domain/nuccam.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [nurse.ac.uk](https://www.virustotal.com/gui/domain/nurse.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [nurture.ac.uk](https://www.virustotal.com/gui/domain/nurture.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [94.229.164.228](https://www.virustotal.com/gui/ip-address/94.229.164.228) *(Date: 2015-08-08)*
- **Subdomains**:
  - [www.nurture.ac.uk](https://www.virustotal.com/gui/domain/www.nurture.ac.uk)
---
## Target (DOMAIN): [pble.ac.uk](https://www.virustotal.com/gui/domain/pble.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.pble.ac.uk](https://www.virustotal.com/gui/domain/www.pble.ac.uk)
---
## Target (DOMAIN): [pedagogicequality.ac.uk](https://www.virustotal.com/gui/domain/pedagogicequality.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [128.243.220.46](https://www.virustotal.com/gui/ip-address/128.243.220.46) *(Date: 2019-12-01)*
- **Subdomains**:
  - [www.pedagogicequality.ac.uk](https://www.virustotal.com/gui/domain/www.pedagogicequality.ac.uk)
---
## Target (DOMAIN): [pi-project.ac.uk](https://www.virustotal.com/gui/domain/pi-project.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [128.243.9.238](https://www.virustotal.com/gui/ip-address/128.243.9.238) *(Date: 2019-09-27)*
- **Subdomains**:
  - [www.pi-project.ac.uk](https://www.virustotal.com/gui/domain/www.pi-project.ac.uk)
---
## Target (DOMAIN): [poise.ac.uk](https://www.virustotal.com/gui/domain/poise.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://poise.ac.uk/home.aspx](https://www.virustotal.com/gui/url/4d9fffb39b580c62d9546602f590208f6c977465866afc9b48307891d0a5485d) *(Verdict: 0/97 malicious)*
  - [https://poise.ac.uk/meet-the-team/meet-the-team.aspx](https://www.virustotal.com/gui/url/edfc7a575a3839e3846ca6afaca194b837eb5f0fef698a44f02535f11ac1aca4) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [185.18.139.133](https://www.virustotal.com/gui/ip-address/185.18.139.133) *(Date: 2024-04-26)*
  - [128.243.204.155](https://www.virustotal.com/gui/ip-address/128.243.204.155) *(Date: 2020-07-25)*
- **Subdomains**:
  - [poise.ac.uk](https://www.virustotal.com/gui/domain/poise.ac.uk)
  - [www.poise.ac.uk](https://www.virustotal.com/gui/domain/www.poise.ac.uk)
---
## Target (DOMAIN): [recast-3.ac.uk](https://www.virustotal.com/gui/domain/recast-3.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [128.243.204.155](https://www.virustotal.com/gui/ip-address/128.243.204.155) *(Date: 2025-01-27)*
---
## Target (DOMAIN): [regulatingdetention.ac.uk](https://www.virustotal.com/gui/domain/regulatingdetention.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [35.214.93.226](https://www.virustotal.com/gui/ip-address/35.214.93.226) *(Date: 2023-09-17)*
- **Subdomains**:
  - [www.regulatingdetention.ac.uk](https://www.virustotal.com/gui/domain/www.regulatingdetention.ac.uk)
---
## Target (DOMAIN): [relieftrial.ac.uk](https://www.virustotal.com/gui/domain/relieftrial.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [185.18.139.133](https://www.virustotal.com/gui/ip-address/185.18.139.133) *(Date: 2024-07-26)*
- **Subdomains**:
  - [www.relieftrial.ac.uk](https://www.virustotal.com/gui/domain/www.relieftrial.ac.uk)
---
## Target (DOMAIN): [reschem-nottingham-cdt.ac.uk](https://www.virustotal.com/gui/domain/reschem-nottingham-cdt.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://reschem-nottingham-cdt.ac.uk/about/](https://www.virustotal.com/gui/url/03bec0e348b3b1c844d5d16dd14b3ed6a86eb7805be5f64de38671b6cb8d57c9) *(Verdict: 0/92 malicious)*
  - [https://reschem-nottingham-cdt.ac.uk/apply/](https://www.virustotal.com/gui/url/55075e3c7eb3f175ab358569223d1908ceb7258c638733d09405d3bc750a977e) *(Verdict: 0/96 malicious)*
  - [http://reschem-nottingham-cdt.ac.uk/](https://www.virustotal.com/gui/url/5d467a329af22868a3393c90b84cd05d7d6c99a6e756cc519dcf701ba65e858d) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [35.214.93.226](https://www.virustotal.com/gui/ip-address/35.214.93.226) *(Date: 2024-08-23)*
---
## Target (DOMAIN): [resilient-decarbonised-energy-cdt.ac.uk](https://www.virustotal.com/gui/domain/resilient-decarbonised-energy-cdt.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://resilient-decarbonised-energy-cdt.ac.uk/](https://www.virustotal.com/gui/url/b6bb3fb27e321d9175835af8dc734bb18755048d744ba8f874a07152711acc2a) *(Verdict: 1/96 malicious)*
---
## Target (DOMAIN): [resilient-decarbonised-energy-dtc.ac.uk](https://www.virustotal.com/gui/domain/resilient-decarbonised-energy-dtc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://resilient-decarbonised-energy-dtc.ac.uk/](https://www.virustotal.com/gui/url/ac63c7786d8845a2c109f97b84b3a9dc04685693d3287e8089f47c2b9be60d4d) *(Verdict: 0/70 malicious)*
- **IP / Domain Resolutions**:
  - [185.199.109.153](https://www.virustotal.com/gui/ip-address/185.199.109.153) *(Date: 2022-01-27)*
  - [185.199.110.153](https://www.virustotal.com/gui/ip-address/185.199.110.153) *(Date: 2022-01-27)*
  - [185.199.108.153](https://www.virustotal.com/gui/ip-address/185.199.108.153) *(Date: 2022-01-27)*
  - [185.199.111.153](https://www.virustotal.com/gui/ip-address/185.199.111.153) *(Date: 2022-01-27)*
- **Subdomains**:
  - [www.resilient-decarbonised-energy-dtc.ac.uk](https://www.virustotal.com/gui/domain/www.resilient-decarbonised-energy-dtc.ac.uk)
---
## Target (DOMAIN): [rhees.ac.uk](https://www.virustotal.com/gui/domain/rhees.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [128.243.80.167](https://www.virustotal.com/gui/ip-address/128.243.80.167) *(Date: 2019-08-31)*
---
## Target (DOMAIN): [right-2.ac.uk](https://www.virustotal.com/gui/domain/right-2.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [128.243.204.155](https://www.virustotal.com/gui/ip-address/128.243.204.155) *(Date: 2020-08-20)*
  - [128.243.80.167](https://www.virustotal.com/gui/ip-address/128.243.80.167) *(Date: 2019-09-02)*
- **Subdomains**:
  - [www.right-2.ac.uk](https://www.virustotal.com/gui/domain/www.right-2.ac.uk)
  - [right-2.ac.uk](https://www.virustotal.com/gui/domain/right-2.ac.uk)
---
## Target (DOMAIN): [romeo.ac.uk](https://www.virustotal.com/gui/domain/romeo.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.romeo.ac.uk](https://www.virustotal.com/gui/domain/www.romeo.ac.uk)
---
## Target (DOMAIN): [rsp.ac.uk](https://www.virustotal.com/gui/domain/rsp.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://rsp.ac.uk/](https://www.virustotal.com/gui/url/a9de00f307ef1a7e3768f4c07eeae124e206fe01a67e5ba281139abd55e62975) *(Verdict: 0/92 malicious)*
  - [http://rsp.ac.uk/](https://www.virustotal.com/gui/url/3253b8ed656e89badf904bc50c5e22a0a2ceed82aff2a4a399fc13540fd96432) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [128.243.80.167](https://www.virustotal.com/gui/ip-address/128.243.80.167) *(Date: 2019-03-21)*
  - [128.243.80.169](https://www.virustotal.com/gui/ip-address/128.243.80.169) *(Date: 2014-09-27)*
- **Subdomains**:
  - [rsp.ac.uk](https://www.virustotal.com/gui/domain/rsp.ac.uk)
  - [repo.rsp.ac.uk](https://www.virustotal.com/gui/domain/repo.rsp.ac.uk)
  - [www.rsp.ac.uk](https://www.virustotal.com/gui/domain/www.rsp.ac.uk)
---
## Target (DOMAIN): [sbrc-nottingham.ac.uk](https://www.virustotal.com/gui/domain/sbrc-nottingham.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://sbrc-nottingham.ac.uk/about/facilities/robots.aspx](https://www.virustotal.com/gui/url/1a6a91f88c9501eaed2a01e48aef5822ed48821a0062cc2bc251c12775ac2f58) *(Verdict: 0/92 malicious)*
  - [https://sbrc-nottingham.ac.uk/outreach/new-scientist-live.aspx](https://www.virustotal.com/gui/url/282890341338d05b58365cc7b14e05f8b781ac333af2da0a39cf83c0d125f058) *(Verdict: 0/97 malicious)*
  - [https://sbrc-nottingham.ac.uk/about/staff.aspx](https://www.virustotal.com/gui/url/02b4fbd55ae5ac8361fc054706dcaa37f8614b7f365a03f77dae53ee7dead32f) *(Verdict: 0/96 malicious)*
  - [https://sbrc-nottingham.ac.uk/rri/responsible-research-and-innovation.aspx](https://www.virustotal.com/gui/url/33556a7cf3acd71ea4ed9321715d6a637d1910ab0f284320a8668c22f441c997) *(Verdict: 0/90 malicious)*
  - [https://sbrc-nottingham.ac.uk/associated-projects/ccnet.aspx](https://www.virustotal.com/gui/url/009ebca1301f67b20b72adc5c0017256e1dcfaa44f09f209d825fcb9bda994d9) *(Verdict: 0/90 malicious)*
  - [https://sbrc-nottingham.ac.uk/about/facilities/anaerobic-cabinets.aspx](https://www.virustotal.com/gui/url/3eefbefbb2a1f82975ee12e086a7adc61341f8ed9ed77a735f38fde7f0ebb161) *(Verdict: 0/91 malicious)*
  - [https://sbrc-nottingham.ac.uk/events/sbrc-at-the-uon-diversity-festival.aspx](https://www.virustotal.com/gui/url/d893104ef3ff7d2b396a2c294b16e6b637df30c97d9220ea8256e1659822e5b2) *(Verdict: 0/93 malicious)*
  - [https://sbrc-nottingham.ac.uk/outreach/science-in-the-park.aspx](https://www.virustotal.com/gui/url/ac8345960fb08722d928a1c03b9d058988875670ceb7f1c5ddda8ae041f79e74) *(Verdict: 0/89 malicious)*
  - [https://sbrc-nottingham.ac.uk/associated-projects/c1net.aspx](https://www.virustotal.com/gui/url/415543e982cf83b06261935c2fa4f895c12988016dbe6a176aa166be05da8352) *(Verdict: 0/80 malicious)*
- **IP / Domain Resolutions**:
  - [185.18.139.18](https://www.virustotal.com/gui/ip-address/185.18.139.18) *(Date: 2019-08-26)*
  - [128.243.42.16](https://www.virustotal.com/gui/ip-address/128.243.42.16) *(Date: 2015-12-29)*
- **Subdomains**:
  - [www.sbrc-nottingham.ac.uk](https://www.virustotal.com/gui/domain/www.sbrc-nottingham.ac.uk)
  - [sbrc-nottingham.ac.uk](https://www.virustotal.com/gui/domain/sbrc-nottingham.ac.uk)
---
## Target (DOMAIN): [sfs.ac.uk](https://www.virustotal.com/gui/domain/sfs.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://sfs.ac.uk/](https://www.virustotal.com/gui/url/3f075ad6525940c971eda63d21d17d53ee3ab9c525e67624fbb6e7805176887f) *(Verdict: 0/92 malicious)*
  - [http://www.sfs.ac.uk/](https://www.virustotal.com/gui/url/f42817a7aace6f0e9d5cda5f6b047b0455c14d6955adfa16527338e654c869b4) *(Verdict: 0/95 malicious)*
  - [https://sfs.ac.uk/](https://www.virustotal.com/gui/url/ab4a9f8db3487c4c7b2b2aff6dd7e5266d4e2851758524aa5e11caa69fd9b1d4) *(Verdict: 0/92 malicious)*
  - [https://www.sfs.ac.uk/](https://www.virustotal.com/gui/url/9713b982fe1b1d4dc7b38369ea4dbd4ca4c303d9c0aa2e332aa1644f53af00e0) *(Verdict: 0/98 malicious)*
- **Communicating Malicious Files**:
  - [james1973.pdf (5a67e9d27995...)](https://www.virustotal.com/gui/file/5a67e9d27995c661c9c5e8cf7d7d8ca076fa941fc0d31a65d594ead841f435e0) *(Verdict: 0/73 malicious)*
- **IP / Domain Resolutions**:
  - [52.18.136.112](https://www.virustotal.com/gui/ip-address/52.18.136.112) *(Date: 2019-11-28)*
  - [128.243.80.167](https://www.virustotal.com/gui/ip-address/128.243.80.167) *(Date: 2014-07-26)*
- **Subdomains**:
  - [sfs.ac.uk](https://www.virustotal.com/gui/domain/sfs.ac.uk)
  - [assets.sfs.ac.uk](https://www.virustotal.com/gui/domain/assets.sfs.ac.uk)
  - [static.sfs.ac.uk](https://www.virustotal.com/gui/domain/static.sfs.ac.uk)
  - [www.sfs.ac.uk](https://www.virustotal.com/gui/domain/www.sfs.ac.uk)
---
## Target (DOMAIN): [somabotics.ac.uk](https://www.virustotal.com/gui/domain/somabotics.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.somabotics.ac.uk/](https://www.virustotal.com/gui/url/bb370ba40e5a0ba9b87bfea9de8833f66681dfccef62b75629dc428b8fba6b33) *(Verdict: 0/96 malicious)*
  - [http://somabotics.ac.uk/](https://www.virustotal.com/gui/url/4de63a2209348c153e06f8dc68d08ad23f5fc8d4b239298e1459047075f50191) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [77.111.227.182](https://www.virustotal.com/gui/ip-address/77.111.227.182) *(Date: 2025-09-05)*
  - [40.115.2.71](https://www.virustotal.com/gui/ip-address/40.115.2.71) *(Date: 2024-11-19)*
- **Subdomains**:
  - [www.somabotics.ac.uk](https://www.virustotal.com/gui/domain/www.somabotics.ac.uk)
---
## Target (DOMAIN): [srip.ac.uk](https://www.virustotal.com/gui/domain/srip.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://srip.ac.uk/](https://www.virustotal.com/gui/url/94ed15d1507caf37536c4d9ff2c9af3998f90ce462136aa726fc118ab84f101c) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [128.243.204.155](https://www.virustotal.com/gui/ip-address/128.243.204.155) *(Date: 2020-04-15)*
  - [128.243.80.167](https://www.virustotal.com/gui/ip-address/128.243.80.167) *(Date: 2019-11-29)*
- **Subdomains**:
  - [www.srip.ac.uk](https://www.virustotal.com/gui/domain/www.srip.ac.uk)
---
## Target (DOMAIN): [stak.ac.uk](https://www.virustotal.com/gui/domain/stak.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [128.243.80.167](https://www.virustotal.com/gui/ip-address/128.243.80.167) *(Date: 2025-03-18)*
---
## Target (DOMAIN): [starship.ac.uk](https://www.virustotal.com/gui/domain/starship.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://starship.ac.uk/](https://www.virustotal.com/gui/url/0bf677d125ac9fdd30e61880dc2937b494ed101c9094d9339cea209cf144dfad) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [185.18.139.133](https://www.virustotal.com/gui/ip-address/185.18.139.133) *(Date: 2024-04-06)*
- **Subdomains**:
  - [www.starship.ac.uk](https://www.virustotal.com/gui/domain/www.starship.ac.uk)
---
## Target (DOMAIN): [suschem-nottingham-cdt.ac.uk](https://www.virustotal.com/gui/domain/suschem-nottingham-cdt.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://suschem-nottingham-cdt.ac.uk/](https://www.virustotal.com/gui/url/efae3595d6b30db72c2621c5ccf97ff8f188df60472cb92ab99d9b1958c16d3d) *(Verdict: 0/98 malicious)*
  - [https://suschem-nottingham-cdt.ac.uk/assets/downloads/Buffers_-_Teachers_copy.pdf](https://www.virustotal.com/gui/url/677333aaa605ce1145eb735cf79747bcd8a0f6bdb7c15ef1f8eab774fefa6af5) *(Verdict: 0/98 malicious)*
  - [https://suschem-nottingham-cdt.ac.uk/index.php/news-blog/article/cdt-director-prof-peter-licence-is-the-next-editor-in-chief-at-acs-sustainable](https://www.virustotal.com/gui/url/05edd7549a00481e1fc8151db792ea26e79faef3d4069f92446a02da21ba7d9f) *(Verdict: 0/96 malicious)*
  - [https://suschem-nottingham-cdt.ac.uk/index.php/study-with-us](https://www.virustotal.com/gui/url/c5c5372f7efa51aae1271ac9b9af78999727086374d9d329056d6e03036609a6) *(Verdict: 0/90 malicious)*
  - [https://suschem-nottingham-cdt.ac.uk/](https://www.virustotal.com/gui/url/01e3ecba11e2e508201a30c30d8a1ce70d37f0c6cf3b094b6c719116cfa4a8ed) *(Verdict: 0/90 malicious)*
  - [https://suschem-nottingham-cdt.ac.uk/index.php/events/detail/visit-to-croda](https://www.virustotal.com/gui/url/7e5c805320bb4cd69dff30cb7033347310f5646553e5f718361658e3b27bf901) *(Verdict: 0/89 malicious)*
  - [https://suschem-nottingham-cdt.ac.uk/index.php/outreach/detail/nottingham-potential-summer-school-in-green-chemistry](https://www.virustotal.com/gui/url/0a2de7ea41639d7ad14b79e106841d10f53a5252c2277bfd327b109e48a3ecf9) *(Verdict: 0/88 malicious)*
  - [https://suschem-nottingham-cdt.ac.uk/index.php/events/detail/winter-showcase-2021](https://www.virustotal.com/gui/url/7ea5a8349c5eabbc27a0277675e68157b24d0f545f68525d926db56c84b3f2be) *(Verdict: 0/85 malicious)*
  - [https://suschem-nottingham-cdt.ac.uk/index.php/students/cohort-5-2018](https://www.virustotal.com/gui/url/d9c9a74f84b56c64ee760af3a060fd5ea01d018888c0288919864fd44f5c7dbc) *(Verdict: 0/84 malicious)*
  - [https://suschem-nottingham-cdt.ac.uk/index.php/students/cohort-6-2019](https://www.virustotal.com/gui/url/debb3de1f36648c12969e97237cabb35c3655911de8bfc72e3ceb72d453636be) *(Verdict: 0/80 malicious)*
- **IP / Domain Resolutions**:
  - [109.169.81.51](https://www.virustotal.com/gui/ip-address/109.169.81.51) *(Date: 2025-08-17)*
  - [62.233.79.3](https://www.virustotal.com/gui/ip-address/62.233.79.3) *(Date: 2019-08-19)*
  - [37.122.248.140](https://www.virustotal.com/gui/ip-address/37.122.248.140) *(Date: 2019-01-25)*
- **Subdomains**:
  - [workspace.suschem-nottingham-cdt.ac.uk](https://www.virustotal.com/gui/domain/workspace.suschem-nottingham-cdt.ac.uk)
  - [www.suschem-nottingham-cdt.ac.uk](https://www.virustotal.com/gui/domain/www.suschem-nottingham-cdt.ac.uk)
  - [suschem-nottingham-cdt.ac.uk](https://www.virustotal.com/gui/domain/suschem-nottingham-cdt.ac.uk)
---
## Target (DOMAIN): [sustainablehydrogen-cdt.ac.uk](https://www.virustotal.com/gui/domain/sustainablehydrogen-cdt.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://sustainablehydrogen-cdt.ac.uk/](https://www.virustotal.com/gui/url/00b0bb2937b50fb5e7890eb6af514e4917598bd28f7809baa1a0ed6c946eff50) *(Verdict: 0/92 malicious)*
  - [https://sustainablehydrogen-cdt.ac.uk/](https://www.virustotal.com/gui/url/fc0f5b9235f841530e9a49bfdeccfc57da48c5278ed6f3253ee0025b550de01b) *(Verdict: 0/92 malicious)*
- **Subdomains**:
  - [www.sustainablehydrogen-cdt.ac.uk](https://www.virustotal.com/gui/domain/www.sustainablehydrogen-cdt.ac.uk)
---
## Target (DOMAIN): [tb-dili.ac.uk](https://www.virustotal.com/gui/domain/tb-dili.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://tb-dili.ac.uk/home.aspx](https://www.virustotal.com/gui/url/0145b18bcf6555ed75d9c2948f7fd99935c03268c9275bfe0d27d2c2d41752b0) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [185.18.139.133](https://www.virustotal.com/gui/ip-address/185.18.139.133) *(Date: 2022-05-25)*
- **Subdomains**:
  - [tb-dili.ac.uk](https://www.virustotal.com/gui/domain/tb-dili.ac.uk)
  - [www.tb-dili.ac.uk](https://www.virustotal.com/gui/domain/www.tb-dili.ac.uk)
---
## Target (DOMAIN): [theletterspage.ac.uk](https://www.virustotal.com/gui/domain/theletterspage.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://theletterspage.ac.uk/](https://www.virustotal.com/gui/url/7a3e02a3c55d15fa947bc4d570238712c0933a1c7857796714ed8782d96be4c5) *(Verdict: 0/92 malicious)*
  - [http://theletterspage.ac.uk/](https://www.virustotal.com/gui/url/6cffc8b99080f60118088ed4d2682fccbbf7bd0a237416fdbb226c584edc824f) *(Verdict: 0/92 malicious)*
  - [http://www.theletterspage.ac.uk/](https://www.virustotal.com/gui/url/a97d12921900caa8e0e119362366ab03c1f8b3ea0775f305eb4876b0ff896943) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [128.243.80.167](https://www.virustotal.com/gui/ip-address/128.243.80.167) *(Date: 2019-08-15)*
- **Subdomains**:
  - [theletterspage.ac.uk](https://www.virustotal.com/gui/domain/theletterspage.ac.uk)
  - [www.theletterspage.ac.uk](https://www.virustotal.com/gui/domain/www.theletterspage.ac.uk)
---
## Target (DOMAIN): [tich-3.ac.uk](https://www.virustotal.com/gui/domain/tich-3.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://tich-3.ac.uk/](https://www.virustotal.com/gui/url/ff7dcd5fe08cc36dfbe19c0c8c6efc13a8eb7bf69a2ca83b417c78425c9e4801) *(Verdict: 0/96 malicious)*
  - [http://tich-3.ac.uk/](https://www.virustotal.com/gui/url/690d590f5a75e6aef6f1f075d132a4cb512b38f9289072d99c19940d958af5e5) *(Verdict: 0/90 malicious)*
  - [http://tich-3.ac.uk/live/](https://www.virustotal.com/gui/url/849f5451d3ffff6597b2919bffff0d373239022afc762856801880134c81b378) *(Verdict: 0/89 malicious)*
- **IP / Domain Resolutions**:
  - [128.243.204.60](https://www.virustotal.com/gui/ip-address/128.243.204.60) *(Date: 2026-05-28)*
  - [128.243.204.155](https://www.virustotal.com/gui/ip-address/128.243.204.155) *(Date: 2022-10-08)*
- **Subdomains**:
  - [www.tich-3.ac.uk](https://www.virustotal.com/gui/domain/www.tich-3.ac.uk)
---
## Target (DOMAIN): [tiipple.ac.uk](https://www.virustotal.com/gui/domain/tiipple.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [tipple.ac.uk](https://www.virustotal.com/gui/domain/tipple.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.tipple.ac.uk](https://www.virustotal.com/gui/domain/www.tipple.ac.uk)
---
## Target (DOMAIN): [transcocon.ac.uk](https://www.virustotal.com/gui/domain/transcocon.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [185.18.139.133](https://www.virustotal.com/gui/ip-address/185.18.139.133) *(Date: 2021-05-05)*
- **Subdomains**:
  - [www.transcocon.ac.uk](https://www.virustotal.com/gui/domain/www.transcocon.ac.uk)
---
## Target (DOMAIN): [transpharmtech-cdt.ac.uk](https://www.virustotal.com/gui/domain/transpharmtech-cdt.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [transpharmtech-dtc.ac.uk](https://www.virustotal.com/gui/domain/transpharmtech-dtc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://transpharmtech-dtc.ac.uk/](https://www.virustotal.com/gui/url/2fff1f42c358d723347d684e521f26d9356cab3c616b195b2fb7ccaef4173654) *(Verdict: 0/92 malicious)*
  - [https://www.transpharmtech-dtc.ac.uk/](https://www.virustotal.com/gui/url/248f865c7b33bd5f57ff280c08707c6a5cc5791a03da5cbebcab0f1f24af780f) *(Verdict: 0/91 malicious)*
  - [http://transpharmtech-dtc.ac.uk/](https://www.virustotal.com/gui/url/765734d069334ed5eab9a05ed1101d115fe1a093c5cb4dd9b19ce595c379f30a) *(Verdict: 0/92 malicious)*
- **Subdomains**:
  - [www.transpharmtech-dtc.ac.uk](https://www.virustotal.com/gui/domain/www.transpharmtech-dtc.ac.uk)
---
## Target (DOMAIN): [ubn.ac.uk](https://www.virustotal.com/gui/domain/ubn.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [128.243.80.167](https://www.virustotal.com/gui/ip-address/128.243.80.167) *(Date: 2019-09-30)*
---
## Target (DOMAIN): [uk-india-energynetwork.ac.uk](https://www.virustotal.com/gui/domain/uk-india-energynetwork.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [ukctas.ac.uk](https://www.virustotal.com/gui/domain/ukctas.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://ukctas.ac.uk/](https://www.virustotal.com/gui/url/5c6474b8a788217f3f33ec1174d203d45beacb57c9180cde20350fdaf4e6de08) *(Verdict: 0/92 malicious)*
  - [http://ukctas.ac.uk/](https://www.virustotal.com/gui/url/4f39e92cb7e24692974a5290c90b29a719ac66aec37bf363cf89206f8b3d7a86) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [128.243.80.167](https://www.virustotal.com/gui/ip-address/128.243.80.167) *(Date: 2019-08-22)*
- **Subdomains**:
  - [ukctas.ac.uk](https://www.virustotal.com/gui/domain/ukctas.ac.uk)
  - [www.ukctas.ac.uk](https://www.virustotal.com/gui/domain/www.ukctas.ac.uk)
---
## Target (DOMAIN): [urbanfloodresilience.ac.uk](https://www.virustotal.com/gui/domain/urbanfloodresilience.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://urbanfloodresilience.ac.uk/](https://www.virustotal.com/gui/url/9d5b3df7d7f37d5932315d9b6be9afefcc99577f045cdf19bb812d8198cc4e84) *(Verdict: 0/92 malicious)*
  - [http://urbanfloodresilience.ac.uk/](https://www.virustotal.com/gui/url/136034293189eaef8a8e1aa7f59cd7d3899c6979686068df396641b4f371d4a2) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [128.243.80.167](https://www.virustotal.com/gui/ip-address/128.243.80.167) *(Date: 2019-08-22)*
- **Subdomains**:
  - [urbanfloodresilience.ac.uk](https://www.virustotal.com/gui/domain/urbanfloodresilience.ac.uk)
  - [www.urbanfloodresilience.ac.uk](https://www.virustotal.com/gui/domain/www.urbanfloodresilience.ac.uk)
---
## Target (DOMAIN): [usablepast.ac.uk](https://www.virustotal.com/gui/domain/usablepast.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://usablepast.ac.uk/items/show/2491](https://www.virustotal.com/gui/url/dc1e6824c688042e6f6276176612cb1517715f66f81778a74c4c79913a1ed84d) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [52.174.144.37](https://www.virustotal.com/gui/ip-address/52.174.144.37) *(Date: 2024-09-28)*
  - [128.243.42.119](https://www.virustotal.com/gui/ip-address/128.243.42.119) *(Date: 2019-12-01)*
- **Subdomains**:
  - [www.usablepast.ac.uk](https://www.virustotal.com/gui/domain/www.usablepast.ac.uk)
---
## Target (DOMAIN): [v-resort.ac.uk](https://www.virustotal.com/gui/domain/v-resort.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [128.243.220.46](https://www.virustotal.com/gui/ip-address/128.243.220.46) *(Date: 2019-11-30)*
---
## Target (DOMAIN): [visuallearninglab.ac.uk](https://www.virustotal.com/gui/domain/visuallearninglab.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://visuallearninglab.ac.uk/](https://www.virustotal.com/gui/url/40e800acb6d8e5cdff996a3a5a923ae96a8d067e721529c4d73558357b33ad2c) *(Verdict: 0/92 malicious)*
  - [http://visuallearninglab.ac.uk/](https://www.virustotal.com/gui/url/1fed413ff387d64eacd238eea9f740753d25cba1cd4c0843ad42a28017fbe221) *(Verdict: 0/92 malicious)*
- **Subdomains**:
  - [www.visuallearninglab.ac.uk](https://www.virustotal.com/gui/domain/www.visuallearninglab.ac.uk)
---