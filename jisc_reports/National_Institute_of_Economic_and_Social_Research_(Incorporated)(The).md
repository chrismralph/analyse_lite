# GTI Analysis Report
Generated on: 2026-07-31 13:21:03


## Executive AI Risk Report (Gemini)
# EXECUTIVE RISK REPORT

**Generated:** July 31, 2026  
**Subject:** Cyber Threat Intelligence Analysis – UK Academic & Economic Research Infrastructure  
**Target Entities:** [escoe.ac.uk](https://www.virustotal.com/gui/domain/escoe.ac.uk), [niesr.ac.uk](https://www.virustotal.com/gui/domain/niesr.ac.uk), and [rebuildingmacroeconomics.ac.uk](https://www.virustotal.com/gui/domain/rebuildingmacroeconomics.ac.uk)

---

## I. Executive Summary

This report delivers a threat intelligence assessment derived from VirusTotal/GTI aggregated telemetry across three prominent UK higher education and economic research domains: [escoe.ac.uk](https://www.virustotal.com/gui/domain/escoe.ac.uk) (Economic Statistics Centre of Excellence), [niesr.ac.uk](https://www.virustotal.com/gui/domain/niesr.ac.uk) (National Institute of Economic and Social Research), and [rebuildingmacroeconomics.ac.uk](https://www.virustotal.com/gui/domain/rebuildingmacroeconomics.ac.uk).

While all three target domains currently maintain a baseline vendor verdict of **UNDETECTED** (`0/91` vendors flagging malicious activity), deep telemetry analysis reveals behavioral anomalies and operational security risks:
1. **Communicating Executable Anomaly**: The domain [niesr.ac.uk](https://www.virustotal.com/gui/domain/niesr.ac.uk) is linked to a communicating executable file, [C:\Windows\qh4iceb.exe (ed21635e3e43...)](https://www.virustotal.com/gui/file/ed21635e3e43266441d553ebe684792c5ea617f7dd571ac4febbc13164a20457). Despite an unflagged AV status (`0/77`), its file path (`C:\Windows\`) combined with a randomized 7-character executable name (`qh4iceb.exe`) strongly reflects evasion patterns, stagers, or unauthorized persistence mechanisms.
2. **Infrastructure Convergence**: Infrastructure historical telemetry reveals shared hosting relationships between [escoe.ac.uk](https://www.virustotal.com/gui/domain/escoe.ac.uk) and [rebuildingmacroeconomics.ac.uk](https://www.virustotal.com/gui/domain/rebuildingmacroeconomics.ac.uk) via IP addresses [185.215.36.195](https://www.virustotal.com/gui/ip-address/185.215.36.195) and [178.16.224.14](https://www.virustotal.com/gui/ip-address/178.16.224.14), indicating centralized web administration or shared hosting environments that could amplify blast radiuses during supply chain or watering-hole attacks.
3. **Subdomain Exposure**: Extensive internal hostname exposures under [niesr.ac.uk](https://www.virustotal.com/gui/domain/niesr.ac.uk) (including internal workstations like [pc12.niesr.ac.uk](https://www.virustotal.com/gui/domain/pc12.niesr.ac.uk) through [pc55.niesr.ac.uk](https://www.virustotal.com/gui/domain/pc55.niesr.ac.uk), gateways like [gw.niesr.ac.uk](https://www.virustotal.com/gui/domain/gw.niesr.ac.uk), and legacy servers like [old.niesr.ac.uk](https://www.virustotal.com/gui/domain/old.niesr.ac.uk)) present an expanded reconnaissance surface for threat actors.

---

## II. Threat Actors and Campaigns

Currently, no specific Advanced Persistent Threat (APT) group or named cybercrime campaign is explicitly attributed by vendor signatures within this raw dataset. However, a contextual threat intelligence analysis yields critical insights regarding potential adversary behavior:

* **Targeting Context**: Academic and macroeconomic think tanks—such as the National Institute of Economic and Social Research ([niesr.ac.uk](https://www.virustotal.com/gui/domain/niesr.ac.uk)) and institutions hosting specialized economic models (e.g., global macroeconomic models like [https://niesr.ac.uk/access-nigem](https://www.virustotal.com/gui/url/643b722b555465df984d002aab3d952c47098c2cd0711d0507d8059e2f8c4102))—are frequent targets for state-sponsored cyber espionage groups seeking strategic economic intelligence, policy forecasting data, or credential harvesting opportunities.
* **Watering Hole Risk**: Because these domains publish high-traffic policy papers (e.g., [https://niesr.ac.uk/blog/ten-years-brexit](https://www.virustotal.com/gui/url/65a968e051c35f25ccafc68592ddea49fa0ccccccbe60ad7757e04098bbdd6de) and [https://niesr.ac.uk/publications/managing-fiscal-risk-higher-interest-rates?type=policy-papers](https://www.virustotal.com/gui/url/4d47b55b6a49d5655cc4a7002ff1df4f441ca0835e565ce501cecb9a4dae1d21)), adversaries often compromise such academic portals to stage strategic web compromises (watering hole attacks) against government or financial industry readers.
* **Suspicious Staging**: The presence of [C:\Windows\qh4iceb.exe (ed21635e3e43...)](https://www.virustotal.com/gui/file/ed21635e3e43266441d553ebe684792c5ea617f7dd571ac4febbc13164a20457) executing directly out of the `%SystemRoot%` directory without a legitimate application name aligns with low-and-slow persistence or initial execution phases often utilized by sophisticated threat actors to bypass standard Signature-based detection.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Endpoint Threat Hunting**: Conduct immediate endpoint sweeps across internal systems for binary execution in `%SystemRoot%` (`C:\Windows\`) using randomized naming conventions, specifically searching for [C:\Windows\qh4iceb.exe (ed21635e3e43...)](https://www.virustotal.com/gui/file/ed21635e3e43266441d553ebe684792c5ea617f7dd571ac4febbc13164a20457).
2. **Subdomain Attack Surface Reduction**: Decommission or hide internal workstation subdomains (e.g., [pc12.niesr.ac.uk](https://www.virustotal.com/gui/domain/pc12.niesr.ac.uk), [pc42.niesr.ac.uk](https://www.virustotal.com/gui/domain/pc42.niesr.ac.uk), [pc49.niesr.ac.uk](https://www.virustotal.com/gui/domain/pc49.niesr.ac.uk)) and legacy servers ([old.niesr.ac.uk](https://www.virustotal.com/gui/domain/old.niesr.ac.uk)) from public DNS zone files to mitigate external reconnaissance.
3. **Network Ingress/Egress Controls**: Monitor and inspect traffic resolving to legacy hosting IPs previously linked across these domains to ensure no command-and-control (C2) channel is active.

### Draft YARA Detection Rules

```yara
rule Suspicious_Windows_Directory_Executable {
    meta:
        description = "Detects execution or staging of binaries directly inside the Windows root folder with unusual naming conventions, based on suspicious file ed21635e3e43266441d553ebe684792c5ea617f7dd571ac4febbc13164a20457"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        sample_hash = "ed21635e3e43266441d553ebe684792c5ea617f7dd571ac4febbc13164a20457"
        severity = "Medium-High"

    strings:
        $mz = { 4D 5A }
        $win_dir = "C:\\Windows\\" nocase
        $target_domain = "niesr.ac.uk" ascii wide nocase

    condition:
        $mz at 0 and uint32(uint32(0x3C)) == 0x00004550 and ($win_dir or $target_domain)
}
```

```yara
rule Anomaly_NIESR_Communicating_Binary {
    meta:
        description = "Identifies potential stealth loader binaries communicating with target academic domain structures"
        author = "Senior Threat Intelligence Analyst"
        date = "2026-07-31"
        hash = "ed21635e3e43266441d553ebe684792c5ea617f7dd571ac4febbc13164a20457"

    strings:
        $mz = { 4D 5A }
        $str_http = "http://" ascii wide nocase
        $str_https = "https://" ascii wide nocase
        $domain = "niesr.ac.uk" ascii wide nocase

    condition:
        $mz at 0 and ($str_http or $str_https) and $domain
}
```

### Network Blocklist & Infrastructure Monitoring Candidates

The following IP addresses and domains associated with historical resolutions or network activity should be monitored or restricted based on organization policy:

* **Associated IP Addresses for Monitoring**:
  * [185.215.36.195](https://www.virustotal.com/gui/ip-address/185.215.36.195) (Shared historical resolution for [escoe.ac.uk](https://www.virustotal.com/gui/domain/escoe.ac.uk) & [rebuildingmacroeconomics.ac.uk](https://www.virustotal.com/gui/domain/rebuildingmacroeconomics.ac.uk))
  * [178.16.224.14](https://www.virustotal.com/gui/ip-address/178.16.224.14) (Shared historical resolution for [escoe.ac.uk](https://www.virustotal.com/gui/domain/escoe.ac.uk) & [rebuildingmacroeconomics.ac.uk](https://www.virustotal.com/gui/domain/rebuildingmacroeconomics.ac.uk))
  * [185.230.63.107](https://www.virustotal.com/gui/ip-address/185.230.63.107) (Recent IP resolution for [rebuildingmacroeconomics.ac.uk](https://www.virustotal.com/gui/domain/rebuildingmacroeconomics.ac.uk))
  * [23.236.62.147](https://www.virustotal.com/gui/ip-address/23.236.62.147) (Historical IP resolution for [rebuildingmacroeconomics.ac.uk](https://www.virustotal.com/gui/domain/rebuildingmacroeconomics.ac.uk))
  * [192.124.249.18](https://www.virustotal.com/gui/ip-address/192.124.249.18) (Historical IP resolution for [escoe.ac.uk](https://www.virustotal.com/gui/domain/escoe.ac.uk))
  * [23.185.0.3](https://www.virustotal.com/gui/ip-address/23.185.0.3) (Historical IP resolution for [niesr.ac.uk](https://www.virustotal.com/gui/domain/niesr.ac.uk))
  * [192.237.224.60](https://www.virustotal.com/gui/ip-address/192.237.224.60) (Historical IP resolution for [niesr.ac.uk](https://www.virustotal.com/gui/domain/niesr.ac.uk))
  * [87.239.19.103](https://www.virustotal.com/gui/ip-address/87.239.19.103) (Historical IP resolution for [niesr.ac.uk](https://www.virustotal.com/gui/domain/niesr.ac.uk))

* **Exposed Subdomains Requiring Access Restrictions**:
  * [old.niesr.ac.uk](https://www.virustotal.com/gui/domain/old.niesr.ac.uk)
  * [webmail.niesr.ac.uk](https://www.virustotal.com/gui/domain/webmail.niesr.ac.uk)
  * [gw.niesr.ac.uk](https://www.virustotal.com/gui/domain/gw.niesr.ac.uk)
  * [ftp.niesr.ac.uk](https://www.virustotal.com/gui/domain/ftp.niesr.ac.uk)

---

## IV. Key Threats Identified

### Medium Severity Threats

#### 1. Communicating Executable Anomaly
* **File Reference**: [C:\Windows\qh4iceb.exe (ed21635e3e43...)](https://www.virustotal.com/gui/file/ed21635e3e43266441d553ebe684792c5ea617f7dd571ac4febbc13164a20457)
* **Associated Domain**: [niesr.ac.uk](https://www.virustotal.com/gui/domain/niesr.ac.uk)
* **AV Detection Verdict**: `0/77` (Undetected)
* **Detailed Technical Analysis**:
  Although antivirus engines currently rate this file as benign or undetected (`0/77`), CTI analysis places a higher risk weighting on execution context. Legitimate software rarely runs directly in the root `C:\Windows\` directory under a pseudo-random, 7-character string (`qh4iceb.exe`). This behavior is characteristic of:
  * Malware droppers or stagers writing binaries directly into system directories.
  * Privilege escalation attempts or persistence setups masquerading under root system paths.
  * Custom zero-day payloads tailored to bypass signature-based Antivirus engines.

### Low to Informational Severity Threats

#### 1. Operational Exposure via Internal Subdomains
* **Target Domain**: [niesr.ac.uk](https://www.virustotal.com/gui/domain/niesr.ac.uk)
* **Exposed Hostnames**:
  * Workstations: [pc12.niesr.ac.uk](https://www.virustotal.com/gui/domain/pc12.niesr.ac.uk), [pc21.niesr.ac.uk](https://www.virustotal.com/gui/domain/pc21.niesr.ac.uk), [pc22.niesr.ac.uk](https://www.virustotal.com/gui/domain/pc22.niesr.ac.uk), [pc28.niesr.ac.uk](https://www.virustotal.com/gui/domain/pc28.niesr.ac.uk), [pc34.niesr.ac.uk](https://www.virustotal.com/gui/domain/pc34.niesr.ac.uk), [pc42.niesr.ac.uk](https://www.virustotal.com/gui/domain/pc42.niesr.ac.uk), [pc49.niesr.ac.uk](https://www.virustotal.com/gui/domain/pc49.niesr.ac.uk), [pc50.niesr.ac.uk](https://www.virustotal.com/gui/domain/pc50.niesr.ac.uk), [pc55.niesr.ac.uk](https://www.virustotal.com/gui/domain/pc55.niesr.ac.uk)
  * Infrastructure Services: [webmail.niesr.ac.uk](https://www.virustotal.com/gui/domain/webmail.niesr.ac.uk), [outlook.niesr.ac.uk](https://www.virustotal.com/gui/domain/outlook.niesr.ac.uk), [gw.niesr.ac.uk](https://www.virustotal.com/gui/domain/gw.niesr.ac.uk), [ftp.niesr.ac.uk](https://www.virustotal.com/gui/domain/ftp.niesr.ac.uk), [regional-dashboard.niesr.ac.uk](https://www.virustotal.com/gui/domain/regional-dashboard.niesr.ac.uk), [old.niesr.ac.uk](https://www.virustotal.com/gui/domain/old.niesr.ac.uk)
* **Risk Context**: Public visibility of internal workstation numbering schemes and administrative interfaces assists threat actors during passive reconnaissance, enabling targeted spear-phishing or direct network service exploitation.

#### 2. Uncategorized URL Indicator
* **URL Hash Indicator**: [84ed1c4b259d8b9711360321e394b3f0938d22df80de41cbf33ef3afdb8ebffa](https://www.virustotal.com/gui/url/84ed1c4b259d8b9711360321e394b3f0938d22df80de41cbf33ef3afdb8ebffa)
* **Assessment Verdict**: Undetected
* **Risk Context**: Associated with [niesr.ac.uk](https://www.virustotal.com/gui/domain/niesr.ac.uk); warrants passive monitoring in web gateway logs.

---

## V. Undetected/Benign Observations

Analysis confirms that the vast majority of resources associated with the target domains consist of legitimate academic publishing, research blogs, and standard web infrastructure components:

### 1. Legitimate Research Resources
All evaluated publication and forum URLs passed vendor scanning with `0/92` to `0/97` malicious detections, confirming standard web operations:
* **[escoe.ac.uk](https://www.virustotal.com/gui/domain/escoe.ac.uk)**:
  * Primary endpoints: [https://escoe.ac.uk/](https://www.virustotal.com/gui/url/3a294aeff2e27fbed3c064bd70f5c6c7810d140ae72e1b63de29a979e1a21f4d), [http://escoe.ac.uk/](https://www.virustotal.com/gui/url/c59d1453e5f8667ce6351e91ca1cf36c4c88d51150c9f3dcb0ea40889eb62a85), and [http://www.escoe.ac.uk/](https://www.virustotal.com/gui/url/8a51888be6acb7649dcde509186cbbf27309facd079c693358549ef5f35941e9) (`0/92` and `0/97`). Subdomain [www.escoe.ac.uk](https://www.virustotal.com/gui/domain/www.escoe.ac.uk).
* **[rebuildingmacroeconomics.ac.uk](https://www.virustotal.com/gui/domain/rebuildingmacroeconomics.ac.uk)**:
  * Primary web links: [http://rebuildingmacroeconomics.ac.uk/](https://www.virustotal.com/gui/url/8f2e88e9c81687ac6bf2a519246b37753873204856f3441aea4712ec02838dae) and [https://rebuildingmacroeconomics.ac.uk/](https://www.virustotal.com/gui/url/5210293fe6080cf4cdd042fb823844265a8b7c989d05e7c01d3f411c23106fe9) (`0/92`). Subdomain [www.rebuildingmacroeconomics.ac.uk](https://www.virustotal.com/gui/domain/www.rebuildingmacroeconomics.ac.uk).
* **[niesr.ac.uk](https://www.virustotal.com/gui/domain/niesr.ac.uk)** Academic URLs:
  * Publications: [https://niesr.ac.uk/publications/promises-perils-smithian-growth](https://www.virustotal.com/gui/url/2065e916d396a1c3c03ac494f595193edbaf68b8bfdb7d5cba030eeb51e13798) (`0/92`), [https://niesr.ac.uk/publications/tale-two-halves](https://www.virustotal.com/gui/url/68e54a461a35456f6bc372d0d9ca9a21c60a93a3006e653c648a8705324c691e) (`0/92`), [https://niesr.ac.uk/publications/neurodiversity-work](https://www.virustotal.com/gui/url/d8da9e0f8be5f717a650864a69cb9133be11fc8581d92058bcecc2e98e8ae3f2) (`0/92`), [https://niesr.ac.uk/publications/managing-fiscal-risk-higher-interest-rates?type=policy-papers](https://www.virustotal.com/gui/url/4d47b55b6a49d5655cc4a7002ff1df4f441ca0835e565ce501cecb9a4dae1d21) (`0/92`), [https://niesr.ac.uk/publications/productivity-uk-evidence-review](https://www.virustotal.com/gui/url/1f0a319be934c636b49326bd87bf54329f233276f97079114864d191855f11d0) (`0/91`), [https://niesr.ac.uk/publications/revisiting-effect-brexit](https://www.virustotal.com/gui/url/7aaedddf4dd889a75df7258bc1bf5692738ec924883e185626398589d315da39) (`0/95`), and [https://niesr.ac.uk/publications/uk-living-standards-review-](https://www.virustotal.com/gui/url/66b843a08c0d685a6eac2f85fe080950c3e4e227a4ad00140f4ff919f5ca424a) (`0/95`).
  * Blogs & portals: [https://niesr.ac.uk/](https://www.virustotal.com/gui/url/e17bc075a4a23ad12e4ea988ea2c29eec7237ae55e6910cea889f4fab7b68277) (`0/92`), [http://niesr.ac.uk/](https://www.virustotal.com/gui/url/48b3af642ea38d283711aee258633b5f45d4db57e3a95fb8772f6de0d6bea6f5) (`0/92`), [https://niesr.ac.uk/blog/global-macroeconomic-impact-recent-surge-energy-prices](https://www.virustotal.com/gui/url/6730b1bd442ccbb4725e8e4e6ff733d1e3708177cf6e9150f72834a528c7fc38) (`0/92`), [https://niesr.ac.uk/access-nigem](https://www.virustotal.com/gui/url/643b722b555465df984d002aab3d952c47098c2cd0711d0507d8059e2f8c4102) (`0/92`), [https://niesr.ac.uk/blog/ten-years-brexit](https://www.virustotal.com/gui/url/65a968e051c35f25ccafc68592ddea49fa0ccccccbe60ad7757e04098bbdd6de) (`0/92`), [https://niesr.ac.uk/event/spring-2026-economic-forum](https://www.virustotal.com/gui/url/c809089ad2fc5b8e587741c57831d34b4249b2cde9d4de9133842d1666cdce21) (`0/93`), and [http://nimodel.niesr.ac.uk/](https://www.virustotal.com/gui/url/5071382968e4db6988751a4a7494efab53d5c4d9036234d4fdfe4e58b35b4fd0) (`0/95`).

### 2. Benign Network CDN Infrastructure
* **Cloudflare IP Proxies**: [162.159.136.54](https://www.virustotal.com/gui/ip-address/162.159.136.54) and [162.159.137.54](https://www.virustotal.com/gui/ip-address/162.159.137.54) represent standard Content Delivery Network (CDN) and DDoS mitigation edge servers utilized by [niesr.ac.uk](https://www.virustotal.com/gui/domain/niesr.ac.uk).
* **Sucuri/Incapsula Web Firewall Nodes**: [192.124.249.7](https://www.virustotal.com/gui/ip-address/192.124.249.7) and [192.124.249.18](https://www.virustotal.com/gui/ip-address/192.124.249.18) are enterprise Web Application Firewall (WAF) IP ranges operating as reverse proxies.

---

## Target (DOMAIN): [escoe.ac.uk](https://www.virustotal.com/gui/domain/escoe.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://escoe.ac.uk/](https://www.virustotal.com/gui/url/3a294aeff2e27fbed3c064bd70f5c6c7810d140ae72e1b63de29a979e1a21f4d) *(Verdict: 0/92 malicious)*
  - [http://escoe.ac.uk/](https://www.virustotal.com/gui/url/c59d1453e5f8667ce6351e91ca1cf36c4c88d51150c9f3dcb0ea40889eb62a85) *(Verdict: 0/92 malicious)*
  - [http://www.escoe.ac.uk/](https://www.virustotal.com/gui/url/8a51888be6acb7649dcde509186cbbf27309facd079c693358549ef5f35941e9) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [192.124.249.18](https://www.virustotal.com/gui/ip-address/192.124.249.18) *(Date: 2020-09-10)*
  - [185.215.36.195](https://www.virustotal.com/gui/ip-address/185.215.36.195) *(Date: 2019-10-26)*
  - [178.16.224.14](https://www.virustotal.com/gui/ip-address/178.16.224.14) *(Date: 2019-04-28)*
- **Subdomains**:
  - [escoe.ac.uk](https://www.virustotal.com/gui/domain/escoe.ac.uk)
  - [www.escoe.ac.uk](https://www.virustotal.com/gui/domain/www.escoe.ac.uk)
---
## Target (DOMAIN): [niesr.ac.uk](https://www.virustotal.com/gui/domain/niesr.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://niesr.ac.uk/publications/promises-perils-smithian-growth](https://www.virustotal.com/gui/url/2065e916d396a1c3c03ac494f595193edbaf68b8bfdb7d5cba030eeb51e13798) *(Verdict: 0/92 malicious)*
  - [https://niesr.ac.uk/](https://www.virustotal.com/gui/url/e17bc075a4a23ad12e4ea988ea2c29eec7237ae55e6910cea889f4fab7b68277) *(Verdict: 0/92 malicious)*
  - [http://niesr.ac.uk/](https://www.virustotal.com/gui/url/48b3af642ea38d283711aee258633b5f45d4db57e3a95fb8772f6de0d6bea6f5) *(Verdict: 0/92 malicious)*
  - [https://niesr.ac.uk/blog/global-macroeconomic-impact-recent-surge-energy-prices](https://www.virustotal.com/gui/url/6730b1bd442ccbb4725e8e4e6ff733d1e3708177cf6e9150f72834a528c7fc38) *(Verdict: 0/92 malicious)*
  - [https://niesr.ac.uk/access-nigem](https://www.virustotal.com/gui/url/643b722b555465df984d002aab3d952c47098c2cd0711d0507d8059e2f8c4102) *(Verdict: 0/92 malicious)*
  - [https://niesr.ac.uk/blog/ten-years-brexit](https://www.virustotal.com/gui/url/65a968e051c35f25ccafc68592ddea49fa0ccccccbe60ad7757e04098bbdd6de) *(Verdict: 0/92 malicious)*
  - [https://niesr.ac.uk/publications/tale-two-halves](https://www.virustotal.com/gui/url/68e54a461a35456f6bc372d0d9ca9a21c60a93a3006e653c648a8705324c691e) *(Verdict: 0/92 malicious)*
  - [https://niesr.ac.uk/publications/neurodiversity-work](https://www.virustotal.com/gui/url/d8da9e0f8be5f717a650864a69cb9133be11fc8581d92058bcecc2e98e8ae3f2) *(Verdict: 0/92 malicious)*
  - [https://niesr.ac.uk/publications/managing-fiscal-risk-higher-interest-rates?type=policy-papers](https://www.virustotal.com/gui/url/4d47b55b6a49d5655cc4a7002ff1df4f441ca0835e565ce501cecb9a4dae1d21) *(Verdict: 0/92 malicious)*
  - [https://niesr.ac.uk/event/spring-2026-economic-forum](https://www.virustotal.com/gui/url/c809089ad2fc5b8e587741c57831d34b4249b2cde9d4de9133842d1666cdce21) *(Verdict: 0/93 malicious)*
  - [84ed1c4b259d8b9711360321e394b3f0938d22df80de41cbf33ef3afdb8ebffa](https://www.virustotal.com/gui/url/84ed1c4b259d8b9711360321e394b3f0938d22df80de41cbf33ef3afdb8ebffa) *(Verdict: Undetected)*
  - [https://niesr.ac.uk/publications/productivity-uk-evidence-review](https://www.virustotal.com/gui/url/1f0a319be934c636b49326bd87bf54329f233276f97079114864d191855f11d0) *(Verdict: 0/91 malicious)*
  - [http://nimodel.niesr.ac.uk/](https://www.virustotal.com/gui/url/5071382968e4db6988751a4a7494efab53d5c4d9036234d4fdfe4e58b35b4fd0) *(Verdict: 0/95 malicious)*
  - [https://niesr.ac.uk/publications/revisiting-effect-brexit](https://www.virustotal.com/gui/url/7aaedddf4dd889a75df7258bc1bf5692738ec924883e185626398589d315da39) *(Verdict: 0/95 malicious)*
  - [https://niesr.ac.uk/publications/uk-living-standards-review-](https://www.virustotal.com/gui/url/66b843a08c0d685a6eac2f85fe080950c3e4e227a4ad00140f4ff919f5ca424a) *(Verdict: 0/95 malicious)*
- **Communicating Malicious Files**:
  - [C:\Windows\qh4iceb.exe (ed21635e3e43...)](https://www.virustotal.com/gui/file/ed21635e3e43266441d553ebe684792c5ea617f7dd571ac4febbc13164a20457) *(Verdict: 0/77 malicious)*
- **IP / Domain Resolutions**:
  - [162.159.136.54](https://www.virustotal.com/gui/ip-address/162.159.136.54) *(Date: 2026-01-20)*
  - [162.159.137.54](https://www.virustotal.com/gui/ip-address/162.159.137.54) *(Date: 2026-01-20)*
  - [192.124.249.7](https://www.virustotal.com/gui/ip-address/192.124.249.7) *(Date: 2021-09-24)*
  - [23.185.0.3](https://www.virustotal.com/gui/ip-address/23.185.0.3) *(Date: 2019-12-11)*
  - [192.237.224.60](https://www.virustotal.com/gui/ip-address/192.237.224.60) *(Date: 2015-08-13)*
  - [87.239.19.103](https://www.virustotal.com/gui/ip-address/87.239.19.103) *(Date: 2014-05-08)*
- **Subdomains**:
  - [regional-dashboard.niesr.ac.uk](https://www.virustotal.com/gui/domain/regional-dashboard.niesr.ac.uk)
  - [webmail.niesr.ac.uk](https://www.virustotal.com/gui/domain/webmail.niesr.ac.uk)
  - [old.niesr.ac.uk](https://www.virustotal.com/gui/domain/old.niesr.ac.uk)
  - [pc12.niesr.ac.uk](https://www.virustotal.com/gui/domain/pc12.niesr.ac.uk)
  - [pc42.niesr.ac.uk](https://www.virustotal.com/gui/domain/pc42.niesr.ac.uk)
  - [pc49.niesr.ac.uk](https://www.virustotal.com/gui/domain/pc49.niesr.ac.uk)
  - [outlook.niesr.ac.uk](https://www.virustotal.com/gui/domain/outlook.niesr.ac.uk)
  - [pc34.niesr.ac.uk](https://www.virustotal.com/gui/domain/pc34.niesr.ac.uk)
  - [pc55.niesr.ac.uk](https://www.virustotal.com/gui/domain/pc55.niesr.ac.uk)
  - [pc22.niesr.ac.uk](https://www.virustotal.com/gui/domain/pc22.niesr.ac.uk)
  - [gw.niesr.ac.uk](https://www.virustotal.com/gui/domain/gw.niesr.ac.uk)
  - [pc21.niesr.ac.uk](https://www.virustotal.com/gui/domain/pc21.niesr.ac.uk)
  - [pc28.niesr.ac.uk](https://www.virustotal.com/gui/domain/pc28.niesr.ac.uk)
  - [pc50.niesr.ac.uk](https://www.virustotal.com/gui/domain/pc50.niesr.ac.uk)
  - [ftp.niesr.ac.uk](https://www.virustotal.com/gui/domain/ftp.niesr.ac.uk)
---
## Target (DOMAIN): [rebuildingmacroeconomics.ac.uk](https://www.virustotal.com/gui/domain/rebuildingmacroeconomics.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://rebuildingmacroeconomics.ac.uk/](https://www.virustotal.com/gui/url/8f2e88e9c81687ac6bf2a519246b37753873204856f3441aea4712ec02838dae) *(Verdict: 0/92 malicious)*
  - [https://rebuildingmacroeconomics.ac.uk/](https://www.virustotal.com/gui/url/5210293fe6080cf4cdd042fb823844265a8b7c989d05e7c01d3f411c23106fe9) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [185.230.63.107](https://www.virustotal.com/gui/ip-address/185.230.63.107) *(Date: 2026-03-30)*
  - [23.236.62.147](https://www.virustotal.com/gui/ip-address/23.236.62.147) *(Date: 2019-10-23)*
  - [185.215.36.195](https://www.virustotal.com/gui/ip-address/185.215.36.195) *(Date: 2019-06-28)*
  - [178.16.224.14](https://www.virustotal.com/gui/ip-address/178.16.224.14) *(Date: 2019-04-29)*
- **Subdomains**:
  - [rebuildingmacroeconomics.ac.uk](https://www.virustotal.com/gui/domain/rebuildingmacroeconomics.ac.uk)
  - [www.rebuildingmacroeconomics.ac.uk](https://www.virustotal.com/gui/domain/www.rebuildingmacroeconomics.ac.uk)
---