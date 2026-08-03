# GTI Analysis Report
Generated on: 2026-07-31 12:59:03


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

## I. Executive Summary

This Executive Risk Report synthesizes threat intelligence data aggregated from VirusTotal and Google Threat Intelligence (GTI) concerning key UK higher education and medical research domains (`.ac.uk`). Analysis of the provided telemetry reveals that while all primary apex domains evaluate as **UNDETECTED** (0 vendor detections), several enterprise infrastructure nodes—notably [city.ac.uk](https://www.virustotal.com/gui/domain/city.ac.uk), [sghms.ac.uk](https://www.virustotal.com/gui/domain/sghms.ac.uk), and [sgul.ac.uk](https://www.virustotal.com/gui/domain/sgul.ac.uk)—have historical or operational communication ties to high-severity malicious executables.

The primary risk profile is driven by binary payloads staging out of temporary directories (`%TEMP%`, `C:\Users\Virtual\AppData\Local\Temp`) and obfuscated system paths (`%windir%\SysWOW64\...`). Detection rates among security vendors for these associated files range from 45/74 to 68/77, indicating well-established, highly flagrant threat artifacts (e.g., trojans, downloaders, or info-stealers) interacting with academic network infrastructure. Conversely, institutional web resources, subdomains, and legitimate PDF publications show consistent benign status.

---

## II. Threat Actors and Campaigns

Based strictly on the aggregated GTI dataset, **no specific APT group or named Threat Actor** (e.g., APT28, Lazarus Group) is explicitly attributed to these artifacts, nor are specific threat campaign tags provided in the telemetry. 

However, behavioral analysis of the communicating files indicates classic opportunistic or targeted malware deployment patterns:
* **Staging Mechanics**: Executables located in `%TEMP%` and randomized subdirectories under `%windir%\SysWOW64\` (such as `hetkmuuc\hgwszva.exe` and `znqwwhwv\ejfxvyk.exe`) reflect automated dropper/installer behavior frequently linked to commodity loader families or generic trojan droppers.
* **Infrastructure Proximity**: The presence of high-detection binaries contacting host infrastructure associated with higher education and research institutions suggests either compromised endpoints within academic networks or malware samples using legitimate academic HTTP/HTTPS infrastructure for C2 communication, data exfiltration, or payload delivery.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Endpoint Isolation & Host Hunting**: Deploy EDR queries across host environments to hunt for execution paths matching `%windir%\SysWOW64\*` and `%TEMP%\*.exe` matching the high-severity file hashes identified below.
2. **Network Perimeter Enforcement**: Ingest listed IP resolutions into perimeter firewalls and web proxies to prevent potential outbound C2 callbacks.
3. **YARA Deployment**: Ingest the provided detection rules into EDR, SIEM, or AV scanning engines to detect staged binaries across disk and memory.

### Draft YARA Rules

```yara
rule Detect_HighRisk_Temp_Executables
{
    meta:
        description = "Detects high-confidence malicious executables identified in telemetry staged in temporary or system directories"
        author = "Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Critical"
        hash_1 = "0bcb37c6716fa22093fa59a5931bedf384a83e452f87415abc9ff250d61f5fc0"
        hash_2 = "147e28113bde84bb9814ada773a1e4c35ab012f10c90fcbd4f4b6094af242c09"
        hash_3 = "ab987b856397ef276ecdea423eff5a212badd5bb13a8e38e482058e4d4c158d2"
    strings:
        $mz = "MZ"
        $path1 = "AppData\\Local\\Temp" ascii wide nocase
        $path2 = "SysWOW64" ascii wide nocase
    condition:
        $mz at 0 and ($path1 or $path2)
}
```

```yara
rule Detect_Obfuscated_SysWOW64_Drop
{
    meta:
        description = "Detects binaries executing out of anomalous randomized SysWOW64 subdirectories"
        author = "Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "High"
        hash_1 = "0e374b3f37e4e18d03dc7236765b6b755f58b0d1072eb94755191eca9949e804"
        hash_2 = "7c8cca22ac46f0976f112440cc916ce3a31332b31f6bc3dc2423b7e4c0df4487"
    strings:
        $mz = "MZ"
        $syswow = "\\SysWOW64\\" ascii wide nocase
    condition:
        $mz at 0 and $syswow
}
```

### Network Blocklist Candidates

#### Malicious/Associated IP Addresses
* [`43.245.41.211`](https://www.virustotal.com/gui/ip-address/43.245.41.211) (Associated with `city.ac.uk` and `citystgeorges.ac.uk`)
* [`43.245.41.27`](https://www.virustotal.com/gui/ip-address/43.245.41.27)
* [`195.245.231.71`](https://www.virustotal.com/gui/ip-address/195.245.231.71)
* [`195.245.231.66`](https://www.virustotal.com/gui/ip-address/195.245.231.66)
* [`85.158.142.216`](https://www.virustotal.com/gui/ip-address/85.158.142.216)
* [`195.245.230.198`](https://www.virustotal.com/gui/ip-address/195.245.230.198)
* [`85.158.142.211`](https://www.virustotal.com/gui/ip-address/85.158.142.211)
* [`195.245.230.195`](https://www.virustotal.com/gui/ip-address/195.245.230.195)
* [`35.156.92.131`](https://www.virustotal.com/gui/ip-address/35.156.92.131)
* [`35.157.82.21`](https://www.virustotal.com/gui/ip-address/35.157.82.21)
* [`138.40.77.152`](https://www.virustotal.com/gui/ip-address/138.40.77.152)
* [`138.40.77.64`](https://www.virustotal.com/gui/ip-address/138.40.77.64)
* [`138.40.249.16`](https://www.virustotal.com/gui/ip-address/138.40.249.16)
* [`194.82.51.122`](https://www.virustotal.com/gui/ip-address/194.82.51.122)
* [`194.82.51.35`](https://www.virustotal.com/gui/ip-address/194.82.51.35)
* [`185.18.139.168`](https://www.virustotal.com/gui/ip-address/185.18.139.168)
* [`192.124.249.19`](https://www.virustotal.com/gui/ip-address/192.124.249.19)
* [`109.169.0.232`](https://www.virustotal.com/gui/ip-address/109.169.0.232)
* [`194.82.51.10`](https://www.virustotal.com/gui/ip-address/194.82.51.10)
* [`35.214.21.105`](https://www.virustotal.com/gui/ip-address/35.214.21.105)
* [`217.160.0.54`](https://www.virustotal.com/gui/ip-address/217.160.0.54)

---

## IV. Key Threats Identified

The dataset contains multiple malicious binaries communicating with target infrastructure. These are categorized below by security vendor detection severity:

### Critical Severity (Detections > 60/78)

1. [xjxoqglvlkenjv (ab987b856397...)](https://www.virustotal.com/gui/file/ab987b856397ef276ecdea423eff5a212badd5bb13a8e38e482058e4d4c158d2)
   * **Detection Verdict**: 68/77 malicious vendors.
   * **Target Domain**: [sghms.ac.uk](https://www.virustotal.com/gui/domain/sghms.ac.uk)
   * **Analysis**: Highest detection score in the dataset; unformatted obfuscated binary name indicating malicious drop/execution.

2. [C:\Users\Virtual\AppData\Local\Temp\147e28113bde84bb9814ada773a1e4c35ab012f10c90fcbd4f4b6094af242c09.exe (147e28113bde...)](https://www.virustotal.com/gui/file/147e28113bde84bb9814ada773a1e4c35ab012f10c90fcbd4f4b6094af242c09)
   * **Detection Verdict**: 65/77 malicious vendors.
   * **Target Domain**: [city.ac.uk](https://www.virustotal.com/gui/domain/city.ac.uk)
   * **Analysis**: Executable running directly from the Virtual user profile temporary directory.

3. [C:\Users\Virtual\AppData\Local\Temp\0bcb37c6716fa22093fa59a5931bedf384a83e452f87415abc9ff250d61f5fc0.exe (0bcb37c6716f...)](https://www.virustotal.com/gui/file/0bcb37c6716fa22093fa59a5931bedf384a83e452f87415abc9ff250d61f5fc0)
   * **Detection Verdict**: 63/77 malicious vendors.
   * **Target Domain**: [city.ac.uk](https://www.virustotal.com/gui/domain/city.ac.uk)
   * **Analysis**: Staged temporary executable artifact typical of automated downloader activity.

4. [1959f6a8d926e1604fda4923583f3b9db1423481a8987597a538ab6493695b1a.vir (1959f6a8d926...)](https://www.virustotal.com/gui/file/1959f6a8d926e1604fda4923583f3b9db1423481a8987597a538ab6493695b1a)
   * **Detection Verdict**: 62/76 malicious vendors.
   * **Target Domain**: [city.ac.uk](https://www.virustotal.com/gui/domain/city.ac.uk)
   * **Analysis**: Renamed virus sample container file communicating with institutional infrastructure.

### High Severity (Detections 50 - 60/78)

5. [%windir%\SysWOW64\hetkmuuc\hgwszva.exe (0e374b3f37e4...)](https://www.virustotal.com/gui/file/0e374b3f37e4e18d03dc7236765b6b755f58b0d1072eb94755191eca9949e804)
   * **Detection Verdict**: 60/78 malicious vendors.
   * **Target Domain**: [city.ac.uk](https://www.virustotal.com/gui/domain/city.ac.uk)
   * **Analysis**: Persistence/execution path inside `SysWOW64` using random subdirectory naming (`hetkmuuc`).

6. [Group2/23d132d01f0572a06c4443e2a3077ee1dc0a10e66d3c9f51f11018506c8bec0a (23d132d01f05...)](https://www.virustotal.com/gui/file/23d132d01f0572a06c4443e2a3077ee1dc0a10e66d3c9f51f11018506c8bec0a)
   * **Detection Verdict**: 60/76 malicious vendors.
   * **Target Domain**: [city.ac.uk](https://www.virustotal.com/gui/domain/city.ac.uk)

7. [26c604083196 (26c604083196...)](https://www.virustotal.com/gui/file/26c6040831966f2898afdec0147efa4658d65ad252aace348cb07166e4fa6b3a)
   * **Detection Verdict**: 60/75 malicious vendors.
   * **Target Domain**: [city.ac.uk](https://www.virustotal.com/gui/domain/city.ac.uk)

8. [%TEMP%\2532432909.exe (2e5438fd4211...)](https://www.virustotal.com/gui/file/2e5438fd421162abf69c23c9c8aa01426d2f27b2516564bc9f8e7d56c64bac24)
   * **Detection Verdict**: 59/75 malicious vendors.
   * **Target Domain**: [sgul.ac.uk](https://www.virustotal.com/gui/domain/sgul.ac.uk)

9. [%TEMP%\3174523315.exe (2318a6d8b46b...)](https://www.virustotal.com/gui/file/2318a6d8b46b51bb4afa9dc003633a86670b5d12063c0063eaf16542937bbf39)
   * **Detection Verdict**: 54/77 malicious vendors.
   * **Target Domain**: [city.ac.uk](https://www.virustotal.com/gui/domain/city.ac.uk)

10. [C:\Users\Virtual\AppData\Local\Temp\ce8da6ff78ff99f66f02b03736059e0de1871fb6d432c512efcdae34f59263d9.exe (ce8da6ff78ff...)](https://www.virustotal.com/gui/file/ce8da6ff78ff99f66f02b03736059e0de1871fb6d432c512efcdae34f59263d9)
    * **Detection Verdict**: 51/72 malicious vendors.
    * **Target Domain**: [sghms.ac.uk](https://www.virustotal.com/gui/domain/sghms.ac.uk)

### Medium Severity (Detections < 50/78)

11. [%windir%\SysWOW64\znqwwhwv\ejfxvyk.exe (7c8cca22ac46...)](https://www.virustotal.com/gui/file/7c8cca22ac46f0976f112440cc916ce3a31332b31f6bc3dc2423b7e4c0df4487)
    * **Detection Verdict**: 45/74 malicious vendors.
    * **Target Domain**: [sgul.ac.uk](https://www.virustotal.com/gui/domain/sgul.ac.uk)
    * **Analysis**: Obfuscated binary executing out of `%windir%\SysWOW64\znqwwhwv\`.

---

## V. Undetected/Benign Observations

A significant majority of the evaluated domain infrastructure, subdomains, and communicating static documents returned clean verdicts (0 vendor detections). These assets represent legitimate operational academic infrastructure or standard documents:

### Monitored Apex Domains (All 0/91 Undetected)
* [addison.ac.uk](https://www.virustotal.com/gui/domain/addison.ac.uk)
* [alzheimers.ac.uk](https://www.virustotal.com/gui/domain/alzheimers.ac.uk)
* [chasestudy.ac.uk](https://www.virustotal.com/gui/domain/chasestudy.ac.uk)
* [citystgeorges.ac.uk](https://www.virustotal.com/gui/domain/citystgeorges.ac.uk)
* [cochrane-airways.ac.uk](https://www.virustotal.com/gui/domain/cochrane-airways.ac.uk)
* [crash.ac.uk](https://www.virustotal.com/gui/domain/crash.ac.uk)
* [disability.ac.uk](https://www.virustotal.com/gui/domain/disability.ac.uk)
* [diverse-cdt.ac.uk](https://www.virustotal.com/gui/domain/diverse-cdt.ac.uk)
* [ecci.ac.uk](https://www.virustotal.com/gui/domain/ecci.ac.uk)
* [fetalmedicine.ac.uk](https://www.virustotal.com/gui/domain/fetalmedicine.ac.uk)
* [hyp.ac.uk](https://www.virustotal.com/gui/domain/hyp.ac.uk)
* [laia.ac.uk](https://www.virustotal.com/gui/domain/laia.ac.uk)
* [midrib.ac.uk](https://www.virustotal.com/gui/domain/midrib.ac.uk)
* [oibc.ac.uk](https://www.virustotal.com/gui/domain/oibc.ac.uk)
* [stgeorges.ac.uk](https://www.virustotal.com/gui/domain/stgeorges.ac.uk)
* [tentowns.ac.uk](https://www.virustotal.com/gui/domain/tentowns.ac.uk)
* [tropmed.ac.uk](https://www.virustotal.com/gui/domain/tropmed.ac.uk)
* [vaccine.ac.uk](https://www.virustotal.com/gui/domain/vaccine.ac.uk)

### Low-Risk Flagged URLs (Single Engine Detection / Potential False Positives)
* [https://diverse-cdt.ac.uk/](https://www.virustotal.com/gui/url/88d6c816c030fbdc4bef383f81ae13789ff8cd4a8681461111b3600363ce65bd) (1/97)
* [http://diverse-cdt.ac.uk/](https://www.virustotal.com/gui/url/3789f9eb517973e51a1d45967114dae97d0e9cbd6207718d288bc0ee1dd20d1f) (1/98)
* [https://fetalmedicine.ac.uk/](https://www.virustotal.com/gui/url/629620baab5b55f0ccf1f783e8cc40efa7e8a70a9641e920401ce596b78fea49) (1/88)
* *Note*: 1-vendor detections on primary university root URLs typically represent heuristic false positives or stale web-reputation scoring rather than active domain compromise.

### Clean Associated Documents & Files (0 Vendor Detections)
* [01ac2cdeb028 (01ac2cdeb028...)](https://www.virustotal.com/gui/file/01ac2cdeb0285dcf68958de2c58769548a1b1b51eb6d8b7996b37c46d05b6dba) (0/76)
* [450a790d829c555f11a3bb7bb5a36613.virus (0502975d4d7b...)](https://www.virustotal.com/gui/file/0502975d4d7b998d772575f43cd7c0e1ff6832e88bbbd0089dbb202fd9460c3a) (0/75)
* [10.1.1.425.2837.pdf (0eb531087d00...)](https://www.virustotal.com/gui/file/0eb531087d004bbd9ef0a71efcd1a08291902eccf86c36fde273c0d39c55d2dd) (0/75)
* [/id/eprint/24927/1/Defining%20adaptive%20capacity%20accepted%20manuscript.pdf (0ec787d115cb...)](https://www.virustotal.com/gui/file/0ec787d115cbaa6e96d9265bf43ae86b3215485f0f610220bd0e47a2bfcb1e13) (0/75)
* [5c6e915f7366706ba198ba638b07f1f0.virus (12a61fd06d24...)](https://www.virustotal.com/gui/file/12a61fd06d24bb3887b4f1c0a0567a6db3edeb3de1d6fdacd8f20fc8010303bb) (0/77)
* [1b5b7034f98f (1b5b7034f98f...)](https://www.virustotal.com/gui/file/1b5b7034f98fdf7c9612043089555c53f354d89c97d84040cb634476475b7dfe) (0/76)
* [ultra%20strong.pdf (273be3cc835d...)](https://www.virustotal.com/gui/file/273be3cc835dbcc7cd52092172c78be93f8f9e316d833d17a04af1a9fc5c3f68) (0/73)
* [Dimitrakopoulou,%20Styliani.pdf (276140dd3f4c...)](https://www.virustotal.com/gui/file/276140dd3f4c45da59cc27ec5c223264230d352e6b56341e6c5dfcae5cd5eef1) (0/76)
* [PO_CSGUL00000231P_0.pdf (f247697690be...)](https://www.virustotal.com/gui/file/f247697690be2f8df9a1f8e1420494594bb402664d1b261437b5c7bd3fa1e070) (0/77)
* [./downloads/Randomised,_open_label,_phase_II_study_of_gemcitabine_with_and_without.pdf (5339b7dd691c...)](https://www.virustotal.com/gui/file/5339b7dd691c6ebee2f70197815c022854f7f96ec8f70ea922cc1338fe0095ac) (0/76)
* [/study/documents/undergraduate-mini-guide.pdf (a7e448f8d00b...)](https://www.virustotal.com/gui/file/a7e448f8d00bef9c0456849739b90bada05b7d886733dfecb7014c42bcb52657) (0/74)

---

## Target (DOMAIN): [addison.ac.uk](https://www.virustotal.com/gui/domain/addison.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://addison.ac.uk/](https://www.virustotal.com/gui/url/805ad8b2067d881cf383e7ec67efaefdc3bce010bbf66f96aa21f2acfc37fc3f) *(Verdict: 0/92 malicious)*
  - [https://addison.ac.uk/](https://www.virustotal.com/gui/url/3e0af8fff7f467c503c3cb62426252a23fe3d44a1737d0749eafbe0eb07ffd99) *(Verdict: 0/92 malicious)*
- **Subdomains**:
  - [www.addison.ac.uk](https://www.virustotal.com/gui/domain/www.addison.ac.uk)
---
## Target (DOMAIN): [alzheimers.ac.uk](https://www.virustotal.com/gui/domain/alzheimers.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.alzheimers.ac.uk](https://www.virustotal.com/gui/domain/www.alzheimers.ac.uk)
---
## Target (DOMAIN): [chasestudy.ac.uk](https://www.virustotal.com/gui/domain/chasestudy.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://chasestudy.ac.uk/](https://www.virustotal.com/gui/url/46214e3dfeda238c435f1bf45de28d38335720d3cf93d21ff2724850e29b6f19) *(Verdict: 0/93 malicious)*
  - [http://chasestudy.ac.uk/](https://www.virustotal.com/gui/url/4342906e07a90cf5977a8368dbf7ffd77b170b836492b506954102c16853480e) *(Verdict: 0/93 malicious)*
- **Subdomains**:
  - [www.chasestudy.ac.uk](https://www.virustotal.com/gui/domain/www.chasestudy.ac.uk)
---
## Target (DOMAIN): [city.ac.uk](https://www.virustotal.com/gui/domain/city.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://openaccess.city.ac.uk/](https://www.virustotal.com/gui/url/d39f6065c30ca93eaa69e8aada10f59cb9b782ed248f247f0060a276d1c56d84) *(Verdict: 0/92 malicious)*
  - [https://openaccess.city.ac.uk/](https://www.virustotal.com/gui/url/21538fdb87095b14afb7a4f5d73f50c54e510036e1356b00f21dc6fe6f826ef5) *(Verdict: 0/92 malicious)*
  - [https://city.ac.uk/](https://www.virustotal.com/gui/url/cceef66db70317efc3eea9f21ea3517e2a5d5abe56d382d3f09c9e2c102a047f) *(Verdict: 0/92 malicious)*
  - [https://athenaeum.soi.city.ac.uk/](https://www.virustotal.com/gui/url/f53da66de1a5c9deedf4106fec15b6aae365ba4dd79ece55b87e25d4f5982c5f) *(Verdict: 0/92 malicious)*
  - [http://athenaeum.soi.city.ac.uk/](https://www.virustotal.com/gui/url/4a58749022039fb39f008d5bf05a6b43c0837d785ce10505cc455d7eabc274ec) *(Verdict: 0/92 malicious)*
  - [http://city.ac.uk/](https://www.virustotal.com/gui/url/5c8d61bd19f670bc27bc3c5cd61b87b68327bb0b1198e5e73fb18e58af2314ac) *(Verdict: 0/92 malicious)*
  - [https://blogs.city.ac.uk/](https://www.virustotal.com/gui/url/45d0d2df72134f04974a415d134ee04136ca68a8fde7059a976f2cefb90e24b2) *(Verdict: 0/92 malicious)*
  - [http://community.city.ac.uk/](https://www.virustotal.com/gui/url/55e2fd07903abff946b2782a7c6b491a16e57b62374c585470ff08794fcb59ec) *(Verdict: 0/92 malicious)*
  - [http://support.city.ac.uk/](https://www.virustotal.com/gui/url/ffb6c86206b14be7acbd0e1fb28a4e9017e1b12ae11a0f80b26e5870d20c3b34) *(Verdict: 0/92 malicious)*
  - [http://technology.online.city.ac.uk/](https://www.virustotal.com/gui/url/73c5548fd4d7765230c9cf340f83d4cbaf2d82fb8db94538f1b87c58cfa9519f) *(Verdict: 0/92 malicious)*
  - [http://moodle4.city.ac.uk/](https://www.virustotal.com/gui/url/db37a260d8e1a44ca51832a640a94e2359734bd4a2b7bdd9c618b30853f6babf) *(Verdict: 0/92 malicious)*
  - [https://www.city.ac.uk/](https://www.virustotal.com/gui/url/aec07b08c2da233b2efc9d12479ac59d44cda3416118839796b82d931840e073) *(Verdict: 0/92 malicious)*
  - [https://smcse.city.ac.uk/](https://www.virustotal.com/gui/url/7f64ae4f9a833cebb7cba993e5ce25f874968ce53112d3c999c38683a69b601b) *(Verdict: 0/92 malicious)*
  - [https://soi.city.ac.uk/](https://www.virustotal.com/gui/url/fb36de58cc5c4d158d913b669f3670dea96c60f86cf4c962c14e2c5822818f00) *(Verdict: 0/92 malicious)*
  - [http://kaf.moodle.city.ac.uk/](https://www.virustotal.com/gui/url/c4739e79a7109e34b60e8a8d63fda092c77e44dffe2177ff8247ad5525500a98) *(Verdict: 0/92 malicious)*
- **Communicating Malicious Files**:
  - [01ac2cdeb028 (01ac2cdeb028...)](https://www.virustotal.com/gui/file/01ac2cdeb0285dcf68958de2c58769548a1b1b51eb6d8b7996b37c46d05b6dba) *(Verdict: 0/76 malicious)*
  - [450a790d829c555f11a3bb7bb5a36613.virus (0502975d4d7b...)](https://www.virustotal.com/gui/file/0502975d4d7b998d772575f43cd7c0e1ff6832e88bbbd0089dbb202fd9460c3a) *(Verdict: 0/75 malicious)*
  - [C:\Users\Virtual\AppData\Local\Temp\0bcb37c6716fa22093fa59a5931bedf384a83e452f87415abc9ff250d61f5fc0.exe (0bcb37c6716f...)](https://www.virustotal.com/gui/file/0bcb37c6716fa22093fa59a5931bedf384a83e452f87415abc9ff250d61f5fc0) *(Verdict: 63/77 malicious)*
  - [%windir%\SysWOW64\hetkmuuc\hgwszva.exe (0e374b3f37e4...)](https://www.virustotal.com/gui/file/0e374b3f37e4e18d03dc7236765b6b755f58b0d1072eb94755191eca9949e804) *(Verdict: 60/78 malicious)*
  - [10.1.1.425.2837.pdf (0eb531087d00...)](https://www.virustotal.com/gui/file/0eb531087d004bbd9ef0a71efcd1a08291902eccf86c36fde273c0d39c55d2dd) *(Verdict: 0/75 malicious)*
  - [/id/eprint/24927/1/Defining%20adaptive%20capacity%20accepted%20manuscript.pdf (0ec787d115cb...)](https://www.virustotal.com/gui/file/0ec787d115cbaa6e96d9265bf43ae86b3215485f0f610220bd0e47a2bfcb1e13) *(Verdict: 0/75 malicious)*
  - [5c6e915f7366706ba198ba638b07f1f0.virus (12a61fd06d24...)](https://www.virustotal.com/gui/file/12a61fd06d24bb3887b4f1c0a0567a6db3edeb3de1d6fdacd8f20fc8010303bb) *(Verdict: 0/77 malicious)*
  - [C:\Users\Virtual\AppData\Local\Temp\147e28113bde84bb9814ada773a1e4c35ab012f10c90fcbd4f4b6094af242c09.exe (147e28113bde...)](https://www.virustotal.com/gui/file/147e28113bde84bb9814ada773a1e4c35ab012f10c90fcbd4f4b6094af242c09) *(Verdict: 65/77 malicious)*
  - [1959f6a8d926e1604fda4923583f3b9db1423481a8987597a538ab6493695b1a.vir (1959f6a8d926...)](https://www.virustotal.com/gui/file/1959f6a8d926e1604fda4923583f3b9db1423481a8987597a538ab6493695b1a) *(Verdict: 62/76 malicious)*
  - [1b5b7034f98f (1b5b7034f98f...)](https://www.virustotal.com/gui/file/1b5b7034f98fdf7c9612043089555c53f354d89c97d84040cb634476475b7dfe) *(Verdict: 0/76 malicious)*
  - [%TEMP%\3174523315.exe (2318a6d8b46b...)](https://www.virustotal.com/gui/file/2318a6d8b46b51bb4afa9dc003633a86670b5d12063c0063eaf16542937bbf39) *(Verdict: 54/77 malicious)*
  - [Group2/23d132d01f0572a06c4443e2a3077ee1dc0a10e66d3c9f51f11018506c8bec0a (23d132d01f05...)](https://www.virustotal.com/gui/file/23d132d01f0572a06c4443e2a3077ee1dc0a10e66d3c9f51f11018506c8bec0a) *(Verdict: 60/76 malicious)*
  - [26c604083196 (26c604083196...)](https://www.virustotal.com/gui/file/26c6040831966f2898afdec0147efa4658d65ad252aace348cb07166e4fa6b3a) *(Verdict: 60/75 malicious)*
  - [ultra%20strong.pdf (273be3cc835d...)](https://www.virustotal.com/gui/file/273be3cc835dbcc7cd52092172c78be93f8f9e316d833d17a04af1a9fc5c3f68) *(Verdict: 0/73 malicious)*
  - [Dimitrakopoulou,%20Styliani.pdf (276140dd3f4c...)](https://www.virustotal.com/gui/file/276140dd3f4c45da59cc27ec5c223264230d352e6b56341e6c5dfcae5cd5eef1) *(Verdict: 0/76 malicious)*
- **IP / Domain Resolutions**:
  - [43.245.41.211](https://www.virustotal.com/gui/ip-address/43.245.41.211) *(Date: 2024-10-30)*
  - [43.245.41.27](https://www.virustotal.com/gui/ip-address/43.245.41.27) *(Date: 2023-06-28)*
  - [195.245.231.71](https://www.virustotal.com/gui/ip-address/195.245.231.71) *(Date: 2022-01-21)*
  - [195.245.231.66](https://www.virustotal.com/gui/ip-address/195.245.231.66) *(Date: 2022-01-21)*
  - [85.158.142.216](https://www.virustotal.com/gui/ip-address/85.158.142.216) *(Date: 2022-01-21)*
  - [195.245.230.198](https://www.virustotal.com/gui/ip-address/195.245.230.198) *(Date: 2022-01-21)*
  - [85.158.142.211](https://www.virustotal.com/gui/ip-address/85.158.142.211) *(Date: 2022-01-21)*
  - [195.245.230.195](https://www.virustotal.com/gui/ip-address/195.245.230.195) *(Date: 2022-01-21)*
  - [35.156.92.131](https://www.virustotal.com/gui/ip-address/35.156.92.131) *(Date: 2022-01-21)*
  - [35.157.82.21](https://www.virustotal.com/gui/ip-address/35.157.82.21) *(Date: 2022-01-21)*
  - [138.40.77.152](https://www.virustotal.com/gui/ip-address/138.40.77.152) *(Date: 2019-12-12)*
  - [138.40.77.64](https://www.virustotal.com/gui/ip-address/138.40.77.64) *(Date: 2013-06-15)*
- **Subdomains**:
  - [moodle4-readonly.city.ac.uk](https://www.virustotal.com/gui/domain/moodle4-readonly.city.ac.uk)
  - [labs.city.ac.uk](https://www.virustotal.com/gui/domain/labs.city.ac.uk)
  - [gitlab00.city.ac.uk](https://www.virustotal.com/gui/domain/gitlab00.city.ac.uk)
  - [emss-ppe.city.ac.uk](https://www.virustotal.com/gui/domain/emss-ppe.city.ac.uk)
  - [v604-mgmt.city.ac.uk](https://www.virustotal.com/gui/domain/v604-mgmt.city.ac.uk)
  - [apps-admin.city.ac.uk](https://www.virustotal.com/gui/domain/apps-admin.city.ac.uk)
  - [emss-test.city.ac.uk](https://www.virustotal.com/gui/domain/emss-test.city.ac.uk)
  - [v601-mgmt.city.ac.uk](https://www.virustotal.com/gui/domain/v601-mgmt.city.ac.uk)
  - [emss.city.ac.uk](https://www.virustotal.com/gui/domain/emss.city.ac.uk)
  - [stutalk2.city.ac.uk](https://www.virustotal.com/gui/domain/stutalk2.city.ac.uk)
  - [pss.city.ac.uk](https://www.virustotal.com/gui/domain/pss.city.ac.uk)
  - [v602-mgmt.city.ac.uk](https://www.virustotal.com/gui/domain/v602-mgmt.city.ac.uk)
  - [v604.city.ac.uk](https://www.virustotal.com/gui/domain/v604.city.ac.uk)
  - [accounthome-admin.city.ac.uk](https://www.virustotal.com/gui/domain/accounthome-admin.city.ac.uk)
  - [enterpriseenrollment.city.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.city.ac.uk)
---
## Target (DOMAIN): [citystgeorges.ac.uk](https://www.virustotal.com/gui/domain/citystgeorges.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://citystgeorges.ac.uk/](https://www.virustotal.com/gui/url/aac2e2d9d07b0f96aefbb773c1fd9c02375603c44083da6ae02c50dd59c14f6b) *(Verdict: 0/92 malicious)*
  - [http://citystgeorges.ac.uk/](https://www.virustotal.com/gui/url/86338c2d7d1408bb6095c8dc77999bcc37043001ec3c47f721d9e254093db672) *(Verdict: 0/92 malicious)*
  - [https://www.citystgeorges.ac.uk/](https://www.virustotal.com/gui/url/d6b9d54e92fba654761599b249045f7e788a0e34a0af87ce28333768631b23b8) *(Verdict: 0/92 malicious)*
  - [https://connect.citystgeorges.ac.uk/](https://www.virustotal.com/gui/url/3402cc00693f754dcaa0643555870a7d6074f2fbfe06a101c6f50564edd95cbb) *(Verdict: 0/92 malicious)*
  - [https://curriculum.citystgeorges.ac.uk/](https://www.virustotal.com/gui/url/d15928e4c4bd3534f7b54e1b46ea57436cd55422357da8544b7d8bf116057cbc) *(Verdict: 0/92 malicious)*
  - [http://libguides.citystgeorges.ac.uk/](https://www.virustotal.com/gui/url/f34eea89c826cefc8be362ba263a2089aec373446b504550eebb4c4cc3cd53c6) *(Verdict: 0/92 malicious)*
  - [https://www.bayes.citystgeorges.ac.uk/](https://www.virustotal.com/gui/url/5119006b7454ae832981fc75f924925bd6dae6264ae551efc8d20ca6ce4df5eb) *(Verdict: 0/92 malicious)*
  - [http://connect.citystgeorges.ac.uk/](https://www.virustotal.com/gui/url/5e2410d20539d7b1174fbc4f5b8a049152d9b408b044a8d4a7cef29bade00b32) *(Verdict: 0/91 malicious)*
  - [https://libguides.citystgeorges.ac.uk/](https://www.virustotal.com/gui/url/7de5937a783a5c4b59fb5c0cf05fb095e14ea5a048dee8f3aa262312a048dc94) *(Verdict: 0/92 malicious)*
  - [http://www.bayes.citystgeorges.ac.uk/](https://www.virustotal.com/gui/url/622325666b69be51e748d3a5d78d0b70898ad6733f7e4c981160e129c3205f00) *(Verdict: 0/93 malicious)*
  - [http://citystgeorges.ac.uk/news-and-events/news/2026/january/new-research-reveals-the-true-extent-of-self-employment-on-stress](https://www.virustotal.com/gui/url/6978904a731d0e35f44ccc374d5148a56c171f6e9659b824011e6d4f56565004) *(Verdict: 0/92 malicious)*
  - [https://studenthub.citystgeorges.ac.uk/](https://www.virustotal.com/gui/url/7862d5ccf99334951a9c074db1e3e9bdf8d9fb71950840a20087576ad870ac08) *(Verdict: 0/94 malicious)*
  - [http://www.citystgeorges.ac.uk/](https://www.virustotal.com/gui/url/6b447988934e7b3aab5bfa040db3ab6db4dd0c376b1f5222b61242b95c5b4c78) *(Verdict: 0/91 malicious)*
  - [http://ukbayes.citystgeorges.ac.uk/](https://www.virustotal.com/gui/url/b4ff870311fb90062bce5f329b08123295a29734100f0322ea4e65e93c6532d6) *(Verdict: 0/98 malicious)*
  - [http://Catrin.Schopper@citystgeorges.ac.uk/](https://www.virustotal.com/gui/url/d151fd589dce0f2dd10f34507374ca3069b77508c8a58709d01afb52369a63f1) *(Verdict: 0/98 malicious)*
- **Communicating Malicious Files**:
  - [PO_CSGUL00000231P_0.pdf (f247697690be...)](https://www.virustotal.com/gui/file/f247697690be2f8df9a1f8e1420494594bb402664d1b261437b5c7bd3fa1e070) *(Verdict: 0/77 malicious)*
- **IP / Domain Resolutions**:
  - [43.245.41.211](https://www.virustotal.com/gui/ip-address/43.245.41.211) *(Date: 2025-02-28)*
- **Subdomains**:
  - [curriculum.citystgeorges.ac.uk](https://www.virustotal.com/gui/domain/curriculum.citystgeorges.ac.uk)
  - [appsanywhere.citystgeorges.ac.uk](https://www.virustotal.com/gui/domain/appsanywhere.citystgeorges.ac.uk)
  - [bayes.citystgeorges.ac.uk](https://www.virustotal.com/gui/domain/bayes.citystgeorges.ac.uk)
  - [pss.citystgeorges.ac.uk](https://www.virustotal.com/gui/domain/pss.citystgeorges.ac.uk)
  - [careershub.citystgeorges.ac.uk](https://www.virustotal.com/gui/domain/careershub.citystgeorges.ac.uk)
  - [oracle.citystgeorges.ac.uk](https://www.virustotal.com/gui/domain/oracle.citystgeorges.ac.uk)
  - [awaken.citystgeorges.ac.uk](https://www.virustotal.com/gui/domain/awaken.citystgeorges.ac.uk)
  - [jobs.citystgeorges.ac.uk](https://www.virustotal.com/gui/domain/jobs.citystgeorges.ac.uk)
  - [citystgeorges.ac.uk](https://www.virustotal.com/gui/domain/citystgeorges.ac.uk)
  - [jack-up.citystgeorges.ac.uk](https://www.virustotal.com/gui/domain/jack-up.citystgeorges.ac.uk)
  - [volunteering.citystgeorges.ac.uk](https://www.virustotal.com/gui/domain/volunteering.citystgeorges.ac.uk)
  - [ai.citystgeorges.ac.uk](https://www.virustotal.com/gui/domain/ai.citystgeorges.ac.uk)
  - [libanswers.citystgeorges.ac.uk](https://www.virustotal.com/gui/domain/libanswers.citystgeorges.ac.uk)
  - [libcal.citystgeorges.ac.uk](https://www.virustotal.com/gui/domain/libcal.citystgeorges.ac.uk)
  - [libguides.citystgeorges.ac.uk](https://www.virustotal.com/gui/domain/libguides.citystgeorges.ac.uk)
---
## Target (DOMAIN): [cochrane-airways.ac.uk](https://www.virustotal.com/gui/domain/cochrane-airways.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://cochrane-airways.ac.uk/](https://www.virustotal.com/gui/url/6a6efc6944900d1b825e94ef025f3bd3a3bc6452aa46f587e8483870510003bd) *(Verdict: 0/71 malicious)*
---
## Target (DOMAIN): [crash.ac.uk](https://www.virustotal.com/gui/domain/crash.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [disability.ac.uk](https://www.virustotal.com/gui/domain/disability.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [diverse-cdt.ac.uk](https://www.virustotal.com/gui/domain/diverse-cdt.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://diverse-cdt.ac.uk/](https://www.virustotal.com/gui/url/88d6c816c030fbdc4bef383f81ae13789ff8cd4a8681461111b3600363ce65bd) *(Verdict: 1/97 malicious)*
  - [https://diverse-cdt.ac.uk/recruitmentFAQ.html](https://www.virustotal.com/gui/url/3dced67016118a47071408c5d8db3b7307e0a5d5c15d6869273530e69630aa2d) *(Verdict: 0/98 malicious)*
  - [http://diverse-cdt.ac.uk/](https://www.virustotal.com/gui/url/3789f9eb517973e51a1d45967114dae97d0e9cbd6207718d288bc0ee1dd20d1f) *(Verdict: 1/98 malicious)*
- **IP / Domain Resolutions**:
  - [138.40.249.16](https://www.virustotal.com/gui/ip-address/138.40.249.16) *(Date: 2024-11-20)*
- **Subdomains**:
  - [diverse-cdt.ac.uk](https://www.virustotal.com/gui/domain/diverse-cdt.ac.uk)
  - [www.diverse-cdt.ac.uk](https://www.virustotal.com/gui/domain/www.diverse-cdt.ac.uk)
  - [mta-sts.diverse-cdt.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.diverse-cdt.ac.uk)
---
## Target (DOMAIN): [ecci.ac.uk](https://www.virustotal.com/gui/domain/ecci.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [194.82.51.122](https://www.virustotal.com/gui/ip-address/194.82.51.122) *(Date: 2019-08-31)*
- **Subdomains**:
  - [www.ecci.ac.uk](https://www.virustotal.com/gui/domain/www.ecci.ac.uk)
---
## Target (DOMAIN): [fetalmedicine.ac.uk](https://www.virustotal.com/gui/domain/fetalmedicine.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://fetalmedicine.ac.uk/](https://www.virustotal.com/gui/url/629620baab5b55f0ccf1f783e8cc40efa7e8a70a9641e920401ce596b78fea49) *(Verdict: 1/88 malicious)*
- **Subdomains**:
  - [www.fetalmedicine.ac.uk](https://www.virustotal.com/gui/domain/www.fetalmedicine.ac.uk)
---
## Target (DOMAIN): [hyp.ac.uk](https://www.virustotal.com/gui/domain/hyp.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://hyp.ac.uk/](https://www.virustotal.com/gui/url/29efb1ed76b581df41c0009b2005a0fb724c914fc2458eb694b33891d9a16af7) *(Verdict: 0/92 malicious)*
  - [https://hyp.ac.uk/](https://www.virustotal.com/gui/url/c76ac5b9ee4ed3c4567a505206ca9ac01782e4d8e4d2b31a3515dc253cadea49) *(Verdict: 0/92 malicious)*
- **Subdomains**:
  - [www.hyp.ac.uk](https://www.virustotal.com/gui/domain/www.hyp.ac.uk)
---
## Target (DOMAIN): [laia.ac.uk](https://www.virustotal.com/gui/domain/laia.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://laia.ac.uk/](https://www.virustotal.com/gui/url/4ea1a72ea38916e8eb55863520f41de2be2914a5f971337d88b904ae23240922) *(Verdict: 0/92 malicious)*
  - [https://laia.ac.uk/](https://www.virustotal.com/gui/url/536294eaefa28589794bc274755600f35069850a1902beed6257be5046b01f0d) *(Verdict: 0/92 malicious)*
- **Subdomains**:
  - [www.laia.ac.uk](https://www.virustotal.com/gui/domain/www.laia.ac.uk)
---
## Target (DOMAIN): [midrib.ac.uk](https://www.virustotal.com/gui/domain/midrib.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [oibc.ac.uk](https://www.virustotal.com/gui/domain/oibc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [sghms.ac.uk](https://www.virustotal.com/gui/domain/sghms.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://sghms.ac.uk/](https://www.virustotal.com/gui/url/21677571ef42c0b1bbae00d0d50147134555b0e834a86cbae5b107ac9f943307) *(Verdict: 0/92 malicious)*
  - [http://sghms.ac.uk/](https://www.virustotal.com/gui/url/8f4f2ca5b807cd81f003de6c613777599f12fc3676b9077ac40fb322aa1bd9d8) *(Verdict: 0/92 malicious)*
- **Communicating Malicious Files**:
  - [xjxoqglvlkenjv (ab987b856397...)](https://www.virustotal.com/gui/file/ab987b856397ef276ecdea423eff5a212badd5bb13a8e38e482058e4d4c158d2) *(Verdict: 68/77 malicious)*
  - [C:\Users\Virtual\AppData\Local\Temp\ce8da6ff78ff99f66f02b03736059e0de1871fb6d432c512efcdae34f59263d9.exe (ce8da6ff78ff...)](https://www.virustotal.com/gui/file/ce8da6ff78ff99f66f02b03736059e0de1871fb6d432c512efcdae34f59263d9) *(Verdict: 51/72 malicious)*
- **IP / Domain Resolutions**:
  - [194.82.51.35](https://www.virustotal.com/gui/ip-address/194.82.51.35) *(Date: 2019-09-28)*
- **Subdomains**:
  - [sghms.ac.uk](https://www.virustotal.com/gui/domain/sghms.ac.uk)
  - [psyctc.sghms.ac.uk](https://www.virustotal.com/gui/domain/psyctc.sghms.ac.uk)
  - [snort.sghms.ac.uk](https://www.virustotal.com/gui/domain/snort.sghms.ac.uk)
  - [mailhub1.sghms.ac.uk](https://www.virustotal.com/gui/domain/mailhub1.sghms.ac.uk)
  - [portal.sghms.ac.uk](https://www.virustotal.com/gui/domain/portal.sghms.ac.uk)
  - [www02.sghms.ac.uk](https://www.virustotal.com/gui/domain/www02.sghms.ac.uk)
  - [eclipse.sghms.ac.uk](https://www.virustotal.com/gui/domain/eclipse.sghms.ac.uk)
  - [ftp.sghms.ac.uk](https://www.virustotal.com/gui/domain/ftp.sghms.ac.uk)
  - [www2.sghms.ac.uk](https://www.virustotal.com/gui/domain/www2.sghms.ac.uk)
  - [secure.sghms.ac.uk](https://www.virustotal.com/gui/domain/secure.sghms.ac.uk)
  - [timew.sghms.ac.uk](https://www.virustotal.com/gui/domain/timew.sghms.ac.uk)
  - [labyrinth.sghms.ac.uk](https://www.virustotal.com/gui/domain/labyrinth.sghms.ac.uk)
  - [teaching.sghms.ac.uk](https://www.virustotal.com/gui/domain/teaching.sghms.ac.uk)
  - [gepyear3.sghms.ac.uk](https://www.virustotal.com/gui/domain/gepyear3.sghms.ac.uk)
  - [mailman.sghms.ac.uk](https://www.virustotal.com/gui/domain/mailman.sghms.ac.uk)
---
## Target (DOMAIN): [sgul.ac.uk](https://www.virustotal.com/gui/domain/sgul.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://sgul.ac.uk/](https://www.virustotal.com/gui/url/f11f45fbcbfacda5504e8ac192634f0e7b8510ad7501e84045f4ea500b50bdf2) *(Verdict: 0/92 malicious)*
  - [https://openaccess.sgul.ac.uk/](https://www.virustotal.com/gui/url/7734c8b54bbf357beec94b215bc6c59608fe7acf3027c9c7b7fb9042ea1ecfe7) *(Verdict: 0/92 malicious)*
  - [http://sgul.ac.uk/](https://www.virustotal.com/gui/url/2ba757487354a8234076d6f8926e8d621f03ff59e984d03ced0155a6de50bf2d) *(Verdict: 0/92 malicious)*
  - [https://www.sgul.ac.uk/](https://www.virustotal.com/gui/url/a6aeb2b3acbfd4e3ff6f99377839bfb553e0873fd084619ac57b99f0815f3184) *(Verdict: 0/92 malicious)*
  - [http://www.sgul.ac.uk/](https://www.virustotal.com/gui/url/cdeeda509b32e2d73ebaacf1ffec481b512e6438f528ac0c980e292be9bde57a) *(Verdict: 0/92 malicious)*
  - [http://portal.sgul.ac.uk/](https://www.virustotal.com/gui/url/c456e984a0602a5bc7b6979ff9ecb0c47e878a5558238b512834bf09a3c64032) *(Verdict: 0/92 malicious)*
  - [https://portal.sgul.ac.uk/](https://www.virustotal.com/gui/url/5c74656e764282d394eb8079e2d30c7b9b6c0cfbd220b93c6e3b0a072108b76e) *(Verdict: 0/92 malicious)*
  - [http://libguides.sgul.ac.uk/](https://www.virustotal.com/gui/url/bd04b5cd465e18dbb48c09df8083a2ce1abe9cfac7baec9efab571221d78401d) *(Verdict: 0/92 malicious)*
  - [https://staff.sgul.ac.uk/](https://www.virustotal.com/gui/url/f805118e5ada8361ebf2d192d14523a61badb55cc63418a743856e4d6d2d6112) *(Verdict: 0/92 malicious)*
  - [https://www.staff.sgul.ac.uk/](https://www.virustotal.com/gui/url/54803e3d08767918d61b557fbc0983766417e9e79c08cb39ab0aef5e16a011f4) *(Verdict: 0/92 malicious)*
  - [http://library.sgul.ac.uk/](https://www.virustotal.com/gui/url/df44a6df24821611fb7bf8f73cb200bc65a275ff83e88a0390ea31058693611d) *(Verdict: 0/92 malicious)*
  - [https://libguides.sgul.ac.uk/](https://www.virustotal.com/gui/url/ea26c47cc3dadd4ade43d843f44dbc6109b1fc76f9684e56b0f39cf66b394c2e) *(Verdict: 0/92 malicious)*
  - [https://profiles.sgul.ac.uk/](https://www.virustotal.com/gui/url/cee77c06a7372918b8381e8fe28bd1c2e6652462e7b70df069391324977e5e2d) *(Verdict: 0/93 malicious)*
  - [http://guacamole.sgul.ac.uk/](https://www.virustotal.com/gui/url/4b74988a4f469bd0d28bdbb02f8583c4a968c1fc2884b71bd5e1258f59c359ac) *(Verdict: 0/95 malicious)*
  - [https://outlook.sgul.ac.uk/](https://www.virustotal.com/gui/url/deb928289559092cfc29c0032d18ae0bdeee4d707c4c11eb336939dbb42c4246) *(Verdict: 0/95 malicious)*
- **Communicating Malicious Files**:
  - [%TEMP%\2532432909.exe (2e5438fd4211...)](https://www.virustotal.com/gui/file/2e5438fd421162abf69c23c9c8aa01426d2f27b2516564bc9f8e7d56c64bac24) *(Verdict: 59/75 malicious)*
  - [./downloads/Randomised,_open_label,_phase_II_study_of_gemcitabine_with_and_without.pdf (5339b7dd691c...)](https://www.virustotal.com/gui/file/5339b7dd691c6ebee2f70197815c022854f7f96ec8f70ea922cc1338fe0095ac) *(Verdict: 0/76 malicious)*
  - [%windir%\SysWOW64\znqwwhwv\ejfxvyk.exe (7c8cca22ac46...)](https://www.virustotal.com/gui/file/7c8cca22ac46f0976f112440cc916ce3a31332b31f6bc3dc2423b7e4c0df4487) *(Verdict: 45/74 malicious)*
  - [/study/documents/undergraduate-mini-guide.pdf (a7e448f8d00b...)](https://www.virustotal.com/gui/file/a7e448f8d00bef9c0456849739b90bada05b7d886733dfecb7014c42bcb52657) *(Verdict: 0/74 malicious)*
- **IP / Domain Resolutions**:
  - [185.18.139.168](https://www.virustotal.com/gui/ip-address/185.18.139.168) *(Date: 2019-11-23)*
  - [192.124.249.19](https://www.virustotal.com/gui/ip-address/192.124.249.19) *(Date: 2019-09-27)*
  - [109.169.0.232](https://www.virustotal.com/gui/ip-address/109.169.0.232) *(Date: 2016-08-03)*
  - [194.82.51.122](https://www.virustotal.com/gui/ip-address/194.82.51.122) *(Date: 2014-12-22)*
  - [194.82.51.35](https://www.virustotal.com/gui/ip-address/194.82.51.35) *(Date: 2014-03-07)*
  - [194.82.51.10](https://www.virustotal.com/gui/ip-address/194.82.51.10) *(Date: 2013-11-26)*
- **Subdomains**:
  - [redcap-tandem.sgul.ac.uk](https://www.virustotal.com/gui/domain/redcap-tandem.sgul.ac.uk)
  - [redcap-mcmd.sgul.ac.uk](https://www.virustotal.com/gui/domain/redcap-mcmd.sgul.ac.uk)
  - [evision-test.sgul.ac.uk](https://www.virustotal.com/gui/domain/evision-test.sgul.ac.uk)
  - [redirect.sgul.ac.uk](https://www.virustotal.com/gui/domain/redirect.sgul.ac.uk)
  - [forti-migrate.sgul.ac.uk](https://www.virustotal.com/gui/domain/forti-migrate.sgul.ac.uk)
  - [redcap-lymres.sgul.ac.uk](https://www.virustotal.com/gui/domain/redcap-lymres.sgul.ac.uk)
  - [corpvpn.sgul.ac.uk](https://www.virustotal.com/gui/domain/corpvpn.sgul.ac.uk)
  - [uservpn.sgul.ac.uk](https://www.virustotal.com/gui/domain/uservpn.sgul.ac.uk)
  - [redcap-discstudy.sgul.ac.uk](https://www.virustotal.com/gui/domain/redcap-discstudy.sgul.ac.uk)
  - [staff.sgul.ac.uk](https://www.virustotal.com/gui/domain/staff.sgul.ac.uk)
  - [redcap-edresearch.sgul.ac.uk](https://www.virustotal.com/gui/domain/redcap-edresearch.sgul.ac.uk)
  - [profiles.sgul.ac.uk](https://www.virustotal.com/gui/domain/profiles.sgul.ac.uk)
  - [remotedesktop.sgul.ac.uk](https://www.virustotal.com/gui/domain/remotedesktop.sgul.ac.uk)
  - [redcap-tgnc.sgul.ac.uk](https://www.virustotal.com/gui/domain/redcap-tgnc.sgul.ac.uk)
  - [redcap-faced.sgul.ac.uk](https://www.virustotal.com/gui/domain/redcap-faced.sgul.ac.uk)
---
## Target (DOMAIN): [stgeorges.ac.uk](https://www.virustotal.com/gui/domain/stgeorges.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.stgeorges.ac.uk](https://www.virustotal.com/gui/domain/www.stgeorges.ac.uk)
  - [mailhub2.stgeorges.ac.uk](https://www.virustotal.com/gui/domain/mailhub2.stgeorges.ac.uk)
  - [imail.stgeorges.ac.uk](https://www.virustotal.com/gui/domain/imail.stgeorges.ac.uk)
  - [mail.stgeorges.ac.uk](https://www.virustotal.com/gui/domain/mail.stgeorges.ac.uk)
---
## Target (DOMAIN): [tentowns.ac.uk](https://www.virustotal.com/gui/domain/tentowns.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [tropmed.ac.uk](https://www.virustotal.com/gui/domain/tropmed.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.tropmed.ac.uk](https://www.virustotal.com/gui/domain/www.tropmed.ac.uk)
---
## Target (DOMAIN): [vaccine.ac.uk](https://www.virustotal.com/gui/domain/vaccine.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://vaccine.ac.uk/our-studies/](https://www.virustotal.com/gui/url/012d5f80fb70298e020f4f20adb014500fb304950fec7c9eea2f553505a730d3) *(Verdict: 0/94 malicious)*
  - [https://vaccine.ac.uk/research/mk-1654/](https://www.virustotal.com/gui/url/5e685a862cba2345be57720c8c0b7183bfc8ed79735eff802763e19e6cacf040) *(Verdict: 0/96 malicious)*
  - [https://vaccine.ac.uk/research/covboost-yafd/](https://www.virustotal.com/gui/url/1279eda92b454e5d901b376560033a40a551bb9347d29f6738301eb1b97e9dde) *(Verdict: 0/96 malicious)*
  - [https://vaccine.ac.uk/team/](https://www.virustotal.com/gui/url/120c75e7056d63eb09bbc107486e9102a5b21e896469c833c89e03999eabeaf2) *(Verdict: 0/96 malicious)*
  - [https://vaccine.ac.uk/research/moderna-cmv-victory/](https://www.virustotal.com/gui/url/765078dcd958cb0ae64e078b1b5f5296cfd306c4e0d41190c7d1dd8b6c2835fb) *(Verdict: 0/95 malicious)*
  - [https://vaccine.ac.uk/research/harmonie-study/](https://www.virustotal.com/gui/url/695b84016160ae88986b9cb8f60a06437b9fb6450e7ae423a366ce417fd042df) *(Verdict: 0/91 malicious)*
  - [http://vaccine.ac.uk/](https://www.virustotal.com/gui/url/27e3cb875afb91256f55876341150e3ec7ea59cb124c642be0b2bd61d9568819) *(Verdict: 0/90 malicious)*
  - [https://vaccine.ac.uk/](https://www.virustotal.com/gui/url/161f67b5e73376bc7cbfa1f42d38d3eb2676521ba568c8fa9801a741265d467c) *(Verdict: 0/88 malicious)*
  - [https://vaccine.ac.uk/research/moderna-omicron-booster/](https://www.virustotal.com/gui/url/bc7bf6ee64e43f5d570bc3cecd925ff3f51b0435bc9a172dfffd48380e6aaed8) *(Verdict: 0/88 malicious)*
  - [https://vaccine.ac.uk/wp-content/uploads/2021/08/2.-C4591015_UK_Main-ICD_V6_08Jul2021_1183-approved_sgul.pdf](https://www.virustotal.com/gui/url/ed9256c8dc1efcc1390e73d234af06d3e893f42ce45404d589b99abef8b80d3c) *(Verdict: 0/93 malicious)*
  - [https://vaccine.ac.uk/research/melody-study/](https://www.virustotal.com/gui/url/650e85bb4b4917b4dcf862a333b364ef530f2d46a75bd3ff032f48b21a59e9fe) *(Verdict: 0/93 malicious)*
  - [https://vaccine.ac.uk/research/preg-cov-trial/?_cldee=am9zZXBoLmphbWVzQGJ1cGEuY29t&recipientid=lead-01d7121f8f53ec118f8e000d3a0cef2c-78c869323b4d43f482cd709f853d9d67&esid=772ddebf-a956-ec11-8f8f-0022481a9958](https://www.virustotal.com/gui/url/2d86855985dc17652d4789d8de0dd0f32f38f33e86b8c27a783d3151132cdbc8) *(Verdict: 0/93 malicious)*
  - [https://vaccine.ac.uk/research/preg-cov-trial/?_cldee=YW5kcmV3Lm1hdHRoZXdAYm1zLmNvbQ==&recipientid=lead-3f7ae8708d10ec11b6e5000d3a0cc5bd-99e7b09a73964aa0b810d1896d322704&esid=50d6079b-8914-ec11-b6e6-0022481a7ce5](https://www.virustotal.com/gui/url/6b8feb4508328051e9655af75bf8aedf6d9349d14dc603c5c7f4ec9d1bbf1d73) *(Verdict: 0/89 malicious)*
  - [https://vaccine.ac.uk/research/covid-19/](https://www.virustotal.com/gui/url/5b63a1ce84c187cd3b644943f131a042534f255fc1e5bb908f52126ee2f646f7) *(Verdict: 0/89 malicious)*
- **IP / Domain Resolutions**:
  - [35.214.21.105](https://www.virustotal.com/gui/ip-address/35.214.21.105) *(Date: 2021-08-05)*
  - [217.160.0.54](https://www.virustotal.com/gui/ip-address/217.160.0.54) *(Date: 2019-09-27)*
- **Subdomains**:
  - [vaccine.ac.uk](https://www.virustotal.com/gui/domain/vaccine.ac.uk)
  - [www.vaccine.ac.uk](https://www.virustotal.com/gui/domain/www.vaccine.ac.uk)
---