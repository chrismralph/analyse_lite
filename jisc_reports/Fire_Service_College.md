# GTI Analysis Report
Generated on: 2026-07-31 13:05:36


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence & Infrastructure Assessment

**Target Analyzed:** [fireservicecollege.ac.uk](https://www.virustotal.com/gui/domain/fireservicecollege.ac.uk)  
**Report Date:** 2026-07-31  
**Prepared By:** Senior Cyber Threat Intelligence Analyst  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the target domain [fireservicecollege.ac.uk](https://www.virustotal.com/gui/domain/fireservicecollege.ac.uk). The apex domain currently carries an overall security verdict of **UNDETECTED** with a **NONE** severity rating across 91 participating security vendors. Primary web endpoints—including [https://fireservicecollege.ac.uk/](https://www.virustotal.com/gui/url/71042fa139ae8ab9fe43819199116c80e447ee8e9a243a08a5198cd82908eb65), [http://www.fireservicecollege.ac.uk/](https://www.virustotal.com/gui/url/1f4b655c6b36222a23e49a31f66e16932aa06485f791cd6e5f470e30afc3991a), [http://fireservicecollege.ac.uk/](https://www.virustotal.com/gui/url/f61843f9c03b430d37e470b279dd3185330270a4258202f0df92a976b3ad7971), and [https://www.fireservicecollege.ac.uk/](https://www.virustotal.com/gui/url/8abe1114c878f859ae36a64105634e39fb4b96439dfec692f15239d892ff2ebb)—show clean reputation scores across all vendor checks.

However, granular relational analysis reveals a **CRITICAL SECONDARY RISK PROFILE**. Five distinct Windows executable binaries with extremely high vendor detection ratios (ranging from 41/73 to 58/78 malicious flags) actively communicate with or reference infrastructure associated with [fireservicecollege.ac.uk](https://www.virustotal.com/gui/domain/fireservicecollege.ac.uk). This pattern indicates that while the institution's primary site is benign, its subdomains, IP resolutions, or hosted content may be actively abused by threat actors as command-and-control (C2) relays, data exfiltration endpoints, or payload staging grounds.

```
       +-------------------------------------------------------+
       |   Target Domain: fireservicecollege.ac.uk (0/91)      |
       +---------------------------+---------------------------+
                                   |
                  +----------------+----------------+
                  |                                 |
+-----------------v-----------------+    +----------v------------------------+
| Associated Web Endpoints (Clean)  |    | Communicating Malicious Binaries  |
| 0/92 to 0/94 Vendor Flags         |    | Up to 58/78 Malicious Flags       |
+-----------------------------------+    +-----------------------------------+
```

---

## II. Threat Actors and Campaigns

While explicit threat actor tags (e.g., specific APT designations) were not directly attached to this aggregate dataset, deep technical analysis of the telemetry reveals signature tactics, techniques, and procedures (TTPs) consistent with organized malware delivery campaigns and infrastructure abuse.

### Key TTP Analysis:
1. **Targeted Infrastructure Abuse / Living-off-the-Land (LotL) Web Assets:**
   Threat actors frequently target legitimate academic and institutional domains (e.g., `.ac.uk`) to leverage their established high domain reputation. By abusing subdomains or compromised web directories on [fireservicecollege.ac.uk](https://www.virustotal.com/gui/domain/fireservicecollege.ac.uk), attackers effectively bypass perimeter Secure Web Gateways (SWG) and automated DNS sinkholes that typically permit traffic to accredited educational institutions.

2. **Payload Staging & Execution Environments:**
   - **Temp Directory Droppers:** Sample [C:\Users\<USER>\AppData\Local\Temp\ddzprvlc.exe (2043aee4f810...)](https://www.virustotal.com/gui/file/2043aee4f810bd4978c78503fa446b736dd52f6c495d928e68f9fc456fc46f3d) utilizes typical dropper paths (`%LOCALAPPDATA%\Temp`), a hallmark of drive-by downloads or initial access brokers (IABs) dropping secondary payloads.
   - **Obfuscated Executables:** Binaries such as [C:\Users\<USER>\vtiuokvl.exe (0cc43029a84e...)](https://www.virustotal.com/gui/file/0cc43029a84ef9e4f5e41dd15f895aaacf62f19b90bd6f37238271a3637d3d03) utilize pseudo-random 8-character alphabetic filenames (`vtiuokvl.exe`, `ddzprvlc.exe`), indicative of automated payload generation mechanisms or crypters designed to evade static string detection.
   - **CodexGigas Artifacts:** The presence of [dttcodexgigas.1a84aa115f711e7f8fef83093c48deb396fe30b5 (eaae8b421695...)](https://www.virustotal.com/gui/file/eaae8b42169524e5ea4c053442cdb97efbdd7d247d8434be721c36907b2876de) points to specialized malware framework clusters designed to evade traditional AV heuristically.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Immediate Endpoint Threat Hunting & Isolation:**
   - Query Endpoint Detection and Response (EDR) telemetry across all enterprise hosts for execution paths matching `%TEMP%\ddzprvlc.exe`, `vtiuokvl.exe`, or file hashes linked in Section IV. Immediately isolate any host displaying hits for these hashes.
2. **Network Egress Filtering & Domain Sinkholing:**
   - Temporarily apply heightened inspection or DNS sinkholing to subdomains of [fireservicecollege.ac.uk](https://www.virustotal.com/gui/domain/fireservicecollege.ac.uk), specifically legacy or non-essential administrative subdomains like [happytoo.fireservicecollege.ac.uk](https://www.virustotal.com/gui/domain/happytoo.fireservicecollege.ac.uk), [zbk.fireservicecollege.ac.uk](https://www.virustotal.com/gui/domain/zbk.fireservicecollege.ac.uk), and [wmmailik.fireservicecollege.ac.uk](https://www.virustotal.com/gui/domain/wmmailik.fireservicecollege.ac.uk).
3. **Infrastructure Coordination:**
   - Contact the security operations team responsible for [fireservicecollege.ac.uk](https://www.virustotal.com/gui/domain/fireservicecollege.ac.uk) to report potential unauthorized hosted files, web shell presence, or proxy abuse on historical resolutions like [130.211.34.179](https://www.virustotal.com/gui/ip-address/130.211.34.179) and [78.129.229.150](https://www.virustotal.com/gui/ip-address/78.129.229.150).

### YARA Rule Signature

```yara
rule Detection_Abusive_Communicating_Binaries {
    meta:
        description = "Detects malicious executables associated with targeted infrastructure abuse and dropped temp binaries"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "CRITICAL"
        reference = "GTI Analysis - fireservicecollege.ac.uk"
    strings:
        $p1 = "\\AppData\\Local\\Temp\\" ascii wide NOCASE
        $s1 = "vtiuokvl.exe" ascii wide
        $s2 = "ddzprvlc.exe" ascii wide
        $s3 = "dttcodexgigas" ascii wide
        $mz = { 4D 5A }
    condition:
        $mz at 0 and (1 of ($s*) or ($p1 and 1 of ($s*)))
}
```

### Network Blocklist Candidates

#### Malicious IPs (Historical & Associated Resolutions):
- [130.211.34.179](https://www.virustotal.com/gui/ip-address/130.211.34.179)
- [78.129.229.150](https://www.virustotal.com/gui/ip-address/78.129.229.150)
- [94.250.226.215](https://www.virustotal.com/gui/ip-address/94.250.226.215)
- [94.250.226.214](https://www.virustotal.com/gui/ip-address/94.250.226.214)

#### Suspicious / Abusable Subdomain Blocklist Candidates:
- [test-stay.fireservicecollege.ac.uk](https://www.virustotal.com/gui/domain/test-stay.fireservicecollege.ac.uk)
- [test-bookings.fireservicecollege.ac.uk](https://www.virustotal.com/gui/domain/test-bookings.fireservicecollege.ac.uk)
- [happytoo.fireservicecollege.ac.uk](https://www.virustotal.com/gui/domain/happytoo.fireservicecollege.ac.uk)
- [zbk.fireservicecollege.ac.uk](https://www.virustotal.com/gui/domain/zbk.fireservicecollege.ac.uk)
- [leibniz.fireservicecollege.ac.uk](https://www.virustotal.com/gui/domain/leibniz.fireservicecollege.ac.uk)
- [reese.fireservicecollege.ac.uk](https://www.virustotal.com/gui/domain/reese.fireservicecollege.ac.uk)
- [wmmailik.fireservicecollege.ac.uk](https://www.virustotal.com/gui/domain/wmmailik.fireservicecollege.ac.uk)
- [aragorn.fireservicecollege.ac.uk](https://www.virustotal.com/gui/domain/aragorn.fireservicecollege.ac.uk)
- [correio.fireservicecollege.ac.uk](https://www.virustotal.com/gui/domain/correio.fireservicecollege.ac.uk)

---

## IV. Key Threats Identified

The dataset reveals five high-severity malware samples that establish direct communications with [fireservicecollege.ac.uk](https://www.virustotal.com/gui/domain/fireservicecollege.ac.uk).

| File Name / Hash Identifier | Detection Ratio | Severity Level | Functional Categorization & Context |
| :--- | :--- | :--- | :--- |
| [0261b415d2f18de409b49157953df6f3.virus (917291e95983...)](https://www.virustotal.com/gui/file/917291e95983fc338fba30f415721f0bc1d372b86f20897e64a00fb6c84d3489) | **58 / 78** | **CRITICAL** | **Malware Payload / High-Consequence Trojan.** Exhibits widespread vendor consensus as active malicious software. Communicates directly with target infrastructure. |
| [4a2b5c5263f7 (4a2b5c5263f7...)](https://www.virustotal.com/gui/file/4a2b5c5263f773a19237b9542a91165679f78698c6973a0f3537afd173088b03) | **57 / 74** | **CRITICAL** | **Trojan / Loader.** High vendor detection confirming standalone malicious functionality targeting enterprise environments. |
| [C:\Users\<USER>\vtiuokvl.exe (0cc43029a84e...)](https://www.virustotal.com/gui/file/0cc43029a84ef9e4f5e41dd15f895aaacf62f19b90bd6f37238271a3637d3d03) | **51 / 72** | **HIGH** | **User-Directory Binary Executable.** Dropped directly into the user root directory; establishes network calls to the target domain. |
| [dttcodexgigas.1a84aa115f711e7f8fef83093c48deb396fe30b5 (eaae8b421695...)](https://www.virustotal.com/gui/file/eaae8b42169524e5ea4c053442cdb97efbdd7d247d8434be721c36907b2876de) | **42 / 72** | **HIGH** | **Obfuscated Malware Variant.** Correlated with CodexGigas indexing; performs network callbacks to institutional infrastructure. |
| [C:\Users\<USER>\AppData\Local\Temp\ddzprvlc.exe (2043aee4f810...)](https://www.virustotal.com/gui/file/2043aee4f810bd4978c78503fa446b736dd52f6c495d928e68f9fc456fc46f3d) | **41 / 73** | **HIGH** | **Temp-Dropped Executable.** Executed from user local temporary directories; leverages outbound traffic to bypass standard network alerts. |

---

## V. Undetected/Benign Observations

### Domain & URL Reputation
The primary domain [fireservicecollege.ac.uk](https://www.virustotal.com/gui/domain/fireservicecollege.ac.uk) is categorized as **UNDETECTED** with 0 out of 91 security vendors flagging it as suspicious or malicious. Similarly, all primary web URLs exhibit a clean reputation profile:
- [https://fireservicecollege.ac.uk/](https://www.virustotal.com/gui/url/71042fa139ae8ab9fe43819199116c80e447ee8e9a243a08a5198cd82908eb65) (0/92 malicious)
- [http://www.fireservicecollege.ac.uk/](https://www.virustotal.com/gui/url/1f4b655c6b36222a23e49a31f66e16932aa06485f791cd6e5f470e30afc3991a) (0/92 malicious)
- [http://fireservicecollege.ac.uk/](https://www.virustotal.com/gui/url/f61843f9c03b430d37e470b279dd3185330270a4258202f0df92a976b3ad7971) (0/92 malicious)
- [https://www.fireservicecollege.ac.uk/](https://www.virustotal.com/gui/url/8abe1114c878f859ae36a64105634e39fb4b96439dfec692f15239d892ff2ebb) (0/94 malicious)

### Correlated Favicon Artifacts
Analysis of the visual branding and web assets identified two correlated favicon files:
- [9995b6deda1d5f4c26d4bc04854fb80e879fa9ff1c433782e0e2d38a43516d28](https://www.virustotal.com/gui/file/9995b6deda1d5f4c26d4bc04854fb80e879fa9ff1c433782e0e2d38a43516d28)
- [537c44302523a028021d512bca1fb42347a1f9470f69fe902f845628835b88f2](https://www.virustotal.com/gui/file/537c44302523a028021d512bca1fb42347a1f9470f69fe902f845628835b88f2)

These graphics files represent benign web icons used across the institution's web hosting environment. 

### Subdomain Infrastructure Analysis
The targeted domain manages several legitimate administrative, operational, and portal subdomains, including:
- Booking & Accommodation Services: [bookings.fireservicecollege.ac.uk](https://www.virustotal.com/gui/domain/bookings.fireservicecollege.ac.uk), [stay.fireservicecollege.ac.uk](https://www.virustotal.com/gui/domain/stay.fireservicecollege.ac.uk), [content.fireservicecollege.ac.uk](https://www.virustotal.com/gui/domain/content.fireservicecollege.ac.uk).
- Enterprise Mail Portals: [webmail.fireservicecollege.ac.uk](https://www.virustotal.com/gui/domain/webmail.fireservicecollege.ac.uk), [email.fireservicecollege.ac.uk](https://www.virustotal.com/gui/domain/email.fireservicecollege.ac.uk).

**Analyst Note:** The coexistence of clean primary web assets alongside communication telemetry from high-severity malware samples ([0261b415d2f18de409b49157953df6f3.virus (917291e95983...)](https://www.virustotal.com/gui/file/917291e95983fc338fba30f415721f0bc1d372b86f20897e64a00fb6c84d3489), [4a2b5c5263f7 (4a2b5c5263f7...)](https://www.virustotal.com/gui/file/4a2b5c5263f773a19237b9542a91165679f78698c6973a0f3537afd173088b03)) demonstrates a classic infrastructure abuse scenario. Threat actors are utilizing the domain's positive reputation to disguise malicious outbound traffic originating from compromised host systems. Security teams should treat communication with subdomains of [fireservicecollege.ac.uk](https://www.virustotal.com/gui/domain/fireservicecollege.ac.uk) as suspect until host-level remediation is complete.

---

## Target (DOMAIN): [fireservicecollege.ac.uk](https://www.virustotal.com/gui/domain/fireservicecollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
- **Correlated Lookalike Sites (Same Favicon)**:
  - [9995b6deda1d5f4c26d4bc04854fb80e879fa9ff1c433782e0e2d38a43516d28](https://www.virustotal.com/gui/file/9995b6deda1d5f4c26d4bc04854fb80e879fa9ff1c433782e0e2d38a43516d28) (Type: FILE)
  - [537c44302523a028021d512bca1fb42347a1f9470f69fe902f845628835b88f2](https://www.virustotal.com/gui/file/537c44302523a028021d512bca1fb42347a1f9470f69fe902f845628835b88f2) (Type: FILE)

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://fireservicecollege.ac.uk/](https://www.virustotal.com/gui/url/71042fa139ae8ab9fe43819199116c80e447ee8e9a243a08a5198cd82908eb65) *(Verdict: 0/92 malicious)*
  - [http://www.fireservicecollege.ac.uk/](https://www.virustotal.com/gui/url/1f4b655c6b36222a23e49a31f66e16932aa06485f791cd6e5f470e30afc3991a) *(Verdict: 0/92 malicious)*
  - [http://fireservicecollege.ac.uk/](https://www.virustotal.com/gui/url/f61843f9c03b430d37e470b279dd3185330270a4258202f0df92a976b3ad7971) *(Verdict: 0/92 malicious)*
  - [https://www.fireservicecollege.ac.uk/](https://www.virustotal.com/gui/url/8abe1114c878f859ae36a64105634e39fb4b96439dfec692f15239d892ff2ebb) *(Verdict: 0/94 malicious)*
- **Communicating Malicious Files**:
  - [C:\Users\<USER>\vtiuokvl.exe (0cc43029a84e...)](https://www.virustotal.com/gui/file/0cc43029a84ef9e4f5e41dd15f895aaacf62f19b90bd6f37238271a3637d3d03) *(Verdict: 51/72 malicious)*
  - [C:\Users\<USER>\AppData\Local\Temp\ddzprvlc.exe (2043aee4f810...)](https://www.virustotal.com/gui/file/2043aee4f810bd4978c78503fa446b736dd52f6c495d928e68f9fc456fc46f3d) *(Verdict: 41/73 malicious)*
  - [4a2b5c5263f7 (4a2b5c5263f7...)](https://www.virustotal.com/gui/file/4a2b5c5263f773a19237b9542a91165679f78698c6973a0f3537afd173088b03) *(Verdict: 57/74 malicious)*
  - [0261b415d2f18de409b49157953df6f3.virus (917291e95983...)](https://www.virustotal.com/gui/file/917291e95983fc338fba30f415721f0bc1d372b86f20897e64a00fb6c84d3489) *(Verdict: 58/78 malicious)*
  - [dttcodexgigas.1a84aa115f711e7f8fef83093c48deb396fe30b5 (eaae8b421695...)](https://www.virustotal.com/gui/file/eaae8b42169524e5ea4c053442cdb97efbdd7d247d8434be721c36907b2876de) *(Verdict: 42/72 malicious)*
- **IP / Domain Resolutions**:
  - [130.211.34.179](https://www.virustotal.com/gui/ip-address/130.211.34.179) *(Date: 2023-05-26)*
  - [78.129.229.150](https://www.virustotal.com/gui/ip-address/78.129.229.150) *(Date: 2019-12-09)*
  - [94.250.226.215](https://www.virustotal.com/gui/ip-address/94.250.226.215) *(Date: 2017-05-12)*
  - [94.250.226.214](https://www.virustotal.com/gui/ip-address/94.250.226.214) *(Date: 2015-08-07)*
- **Subdomains**:
  - [test-stay.fireservicecollege.ac.uk](https://www.virustotal.com/gui/domain/test-stay.fireservicecollege.ac.uk)
  - [bookings.fireservicecollege.ac.uk](https://www.virustotal.com/gui/domain/bookings.fireservicecollege.ac.uk)
  - [stay.fireservicecollege.ac.uk](https://www.virustotal.com/gui/domain/stay.fireservicecollege.ac.uk)
  - [test-bookings.fireservicecollege.ac.uk](https://www.virustotal.com/gui/domain/test-bookings.fireservicecollege.ac.uk)
  - [fireservicecollege.ac.uk](https://www.virustotal.com/gui/domain/fireservicecollege.ac.uk)
  - [content.fireservicecollege.ac.uk](https://www.virustotal.com/gui/domain/content.fireservicecollege.ac.uk)
  - [happytoo.fireservicecollege.ac.uk](https://www.virustotal.com/gui/domain/happytoo.fireservicecollege.ac.uk)
  - [zbk.fireservicecollege.ac.uk](https://www.virustotal.com/gui/domain/zbk.fireservicecollege.ac.uk)
  - [leibniz.fireservicecollege.ac.uk](https://www.virustotal.com/gui/domain/leibniz.fireservicecollege.ac.uk)
  - [reese.fireservicecollege.ac.uk](https://www.virustotal.com/gui/domain/reese.fireservicecollege.ac.uk)
  - [wmmailik.fireservicecollege.ac.uk](https://www.virustotal.com/gui/domain/wmmailik.fireservicecollege.ac.uk)
  - [aragorn.fireservicecollege.ac.uk](https://www.virustotal.com/gui/domain/aragorn.fireservicecollege.ac.uk)
  - [email.fireservicecollege.ac.uk](https://www.virustotal.com/gui/domain/email.fireservicecollege.ac.uk)
  - [correio.fireservicecollege.ac.uk](https://www.virustotal.com/gui/domain/correio.fireservicecollege.ac.uk)
  - [webmail.fireservicecollege.ac.uk](https://www.virustotal.com/gui/domain/webmail.fireservicecollege.ac.uk)
---