# GTI Analysis Report
Generated on: 2026-07-31 13:30:17


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation of UK Academic Domain Infrastructure

**Report Date:** 2026-07-31  
**Prepared By:** Senior Cyber Threat Intelligence (CTI) Analyst  
**Data Source:** VirusTotal / GTI Aggregated Intelligence Report  

---

## I. Executive Summary

This Executive Risk Report provides a comprehensive cyber threat intelligence assessment of three targeted infrastructure domains associated with United Kingdom academic and scientific research entities: [mist.ac.uk](https://www.virustotal.com/gui/domain/mist.ac.uk), [ras.ac.uk](https://www.virustotal.com/gui/domain/ras.ac.uk), and [rascommunity.ac.uk](https://www.virustotal.com/gui/domain/rascommunity.ac.uk). 

An extensive review of the aggregated global threat telemetry collected as of July 31, 2026, yields an assessment verdict of **UNDETECTED** across all evaluated targets, with an overall Risk Severity rating of **NONE**. Specifically, 0 out of 91 security vendor engines flagged any of the primary domains as malicious or suspicious. Furthermore, all associated communicating URLs (evaluated by up to 98 security engines), hostnames, and IP resolutions maintain clean reputations across security telemetry providers.

While no active malware, command-and-control (C2) communications, or malicious campaign associations were identified during this assessment, academic and research infrastructure remains a frequent target for credential harvesting, spear-phishing, and unauthorized resource access. Consequently, this report details the baseline operational profile of these assets, presents proactive threat-hunting mechanisms, and establishes continuous monitoring controls to maintain network integrity.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
Based on the provided dataset, **no Threat Actors** (e.g., Nation-State APTs, Cybercrime Syndicate Groups, or Ransomware Affiliates) are currently associated with or actively compromising [mist.ac.uk](https://www.virustotal.com/gui/domain/mist.ac.uk), [ras.ac.uk](https://www.virustotal.com/gui/domain/ras.ac.uk), or [rascommunity.ac.uk](https://www.virustotal.com/gui/domain/rascommunity.ac.uk). None of the infrastructure nodes or subdomains exhibit signatures of actor-attributed command-and-control frameworks (such as Cobalt Strike, Sliver, or Brute Ratel).

### Cyber Campaign Analysis
There are **no active or historical threat campaigns** identified within the telemetry data for these assets. The communicating URLs linked to these domains consist exclusively of legitimate educational, research publication, event registration, and administrative web portals.

*Strategic Context Note:* Although no active threat campaigns exist in this dataset, academic domains (`.ac.uk`) are historically targeted in opportunistic campaigns seeking academic IP theft, research data exploitation, or abusing high-reputation domain names to bypass email security gateways via sub-domain spoofing or webmail compromise.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Recommendations
1. **Perimeter Monitoring & Reputation Safeguards**: Continue routine passive DNS (pDNS) and WHOIS monitoring for newly created subdomains across [mist.ac.uk](https://www.virustotal.com/gui/domain/mist.ac.uk), [ras.ac.uk](https://www.virustotal.com/gui/domain/ras.ac.uk), and [rascommunity.ac.uk](https://www.virustotal.com/gui/domain/rascommunity.ac.uk) to prevent subdomain takeover or unauthorized hosting of external services.
2. **Authentication Hardening**: Ensure robust multi-factor authentication (MFA) is strictly enforced on high-risk public endpoints identified in the subdomain inventory, such as `webmail.mist.ac.uk`, `mail.mist.ac.uk`, `webmail.ras.ac.uk`, `clearpassjisc.ras.ac.uk`, and `whm.ras.ac.uk`.
3. **HTTP/HTTPS Service Security**: Ensure legacy HTTP endpoints (such as [http://mist.ac.uk/](https://www.virustotal.com/gui/url/27022f6ed5f9173d1de15a844cce70942b7c9beb2a4f7748cb10449cd7fa94ad), [http://fellows.ras.ac.uk/](https://www.virustotal.com/gui/url/ad3964975dd9489a448ba9182116bba5bd362f12a7228577038c8b6808b6ba27), [http://ras.ac.uk/](https://www.virustotal.com/gui/url/964765cd28927c6fa90a4d2e3782076b0d33de68fa05adf1d2016b68e312cef9), [http://cwcs.ras.ac.uk/](https://www.virustotal.com/gui/url/ba847a2ee58d260cdd42ab5667f4351792ecc3f54a7cf4f5456689f7163053bd), and [http://ewass.ras.ac.uk/](https://www.virustotal.com/gui/url/d7aeb5e45d2978b53f186fa43984e1608560ae2ce74a30452ef345103e298931)) enforce strict HTTPS redirection and modern TLS configurations (HSTS) to mitigate adversary-in-the-middle (AITM) credential theft.

### Proactive Threat Hunting YARA Rule
*Note: Because zero malicious files or payloads were present in the source dataset, the following YARA rule is a draft threat-hunting rule designed to inspect web server deployments on these academic environments for unauthorized credential phishing kits or webshell drop files.*

```yara
rule Hunt_Academic_Credential_Phishing_Webshell
{
    meta:
        description = "Proactive threat hunting rule to detect rogue webmail login templates or unauthorized PHP webshells targeting academic infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "LOW"
        reference = "GTI-Report-20260731"

    strings:
        $webmail1 = "webmail" ascii wide nocase
        $webmail2 = "clearpass" ascii wide nocase
        $phish1 = "type=\"password\"" ascii wide nocase
        $phish2 = "action=\"login.php\"" ascii wide nocase
        $shell1 = "eval(base64_decode(" ascii wide nocase
        $shell2 = "system($_POST[" ascii wide nocase

    condition:
        (any of ($webmail*) and all of ($phish*)) or (any of ($shell*))
}
```

### Network Blocklist Candidates
* **Active Blocking Recommendation:** **NONE.** None of the resolved IP addresses or domains are reported as malicious. Implement **allowlisting** or standard monitoring rather than perimeter blocks to avoid disrupting legitimate academic research traffic.
* **Infrastructure Nodes for Passive SIEM/EDR Monitoring:**
  * **Domains:**
    * [mist.ac.uk](https://www.virustotal.com/gui/domain/mist.ac.uk)
    * [ras.ac.uk](https://www.virustotal.com/gui/domain/ras.ac.uk)
    * [rascommunity.ac.uk](https://www.virustotal.com/gui/domain/rascommunity.ac.uk)
  * **IP Addresses:**
    * [77.68.89.208](https://www.virustotal.com/gui/ip-address/77.68.89.208)
    * [212.227.95.27](https://www.virustotal.com/gui/ip-address/212.227.95.27)
    * [80.84.50.251](https://www.virustotal.com/gui/ip-address/80.84.50.251)
    * [18.175.4.31](https://www.virustotal.com/gui/ip-address/18.175.4.31)
    * [91.192.193.198](https://www.virustotal.com/gui/ip-address/91.192.193.198)
    * [35.214.15.233](https://www.virustotal.com/gui/ip-address/35.214.15.233)
    * [77.104.174.253](https://www.virustotal.com/gui/ip-address/77.104.174.253)
    * [181.224.148.86](https://www.virustotal.com/gui/ip-address/181.224.148.86)
    * [35.214.78.239](https://www.virustotal.com/gui/ip-address/35.214.78.239)
    * [77.104.153.101](https://www.virustotal.com/gui/ip-address/77.104.153.101)

---

## IV. Key Threats Identified

A systematic triage of all submitted telemetry data indicates an absence of confirmed threat artifacts. Categorized by severity, the findings are as follows:

| Severity Level | Threat Count | Status / Details |
| :--- | :--- | :--- |
| **CRITICAL** | **0** | No critical threats, zero-day exploits, or active ransomware nodes observed. |
| **HIGH** | **0** | No C2 infrastructure, Trojan payloads, or malicious execution files detected. |
| **MEDIUM** | **0** | No suspicious low-reputation hosting, greyware, or active phishing pages detected. |
| **LOW / INFORMATIONAL**| **0** | All vendor evaluations across 90–98 engines consistently return clean verdicts. |

All analyzed hostnames, communicating URLs, and resolved IP endpoints present clean operational baselines with zero vendor security detections.

---

## V. Undetected/Benign Observations

Detailed analysis of the benign assets highlights the operational scope and functional relationships of the targets.

### 1. Target Infrastructure: [mist.ac.uk](https://www.virustotal.com/gui/domain/mist.ac.uk)
* **Verdict**: 0/91 Security Vendors Flagged (UNDETECTED | Severity: NONE)
* **Operational Purpose**: Represents the UK Magnetosphere-Ionosphere-Solar-Terrestrial (MIST) scientific group.
* **Communicating URLs Evaluated**:
  * [https://mist.ac.uk/](https://www.virustotal.com/gui/url/ad597fe0f45de874627ab35cfc4925f5bae1170534bb7dc6e113e191854f3fb2) (0/92 Malicious)
  * [http://mist.ac.uk/](https://www.virustotal.com/gui/url/27022f6ed5f9173d1de15a844cce70942b7c9beb2a4f7748cb10449cd7fa94ad) (0/92 Malicious)
  * [https://mist.ac.uk/awards](https://www.virustotal.com/gui/url/4fc150dc6671b6e7794ba0973a5460890ce1765ffe55a7ae73b9109f5627bb52) (0/90 Malicious)
  * [https://mist.ac.uk/meetings/upcoming-meetings/317-autumn-mist-2022](https://www.virustotal.com/gui/url/2bcdd1d752ea2e218e2beab620d179486e9c0b74fb8cd5364b0056e9cd4a987d) (0/90 Malicious)
* **Historical IP Resolutions**:
  * [77.68.89.208](https://www.virustotal.com/gui/ip-address/77.68.89.208) (Resolved on 2020-04-30)
  * [212.227.95.27](https://www.virustotal.com/gui/ip-address/212.227.95.27) (Resolved on 2019-03-14)
  * [80.84.50.251](https://www.virustotal.com/gui/ip-address/80.84.50.251) (Resolved on 2015-06-29)
* **Associated Subdomains**: `mist.ac.uk`, `webmail.mist.ac.uk`, `mail.mist.ac.uk`, `www.mist.ac.uk`, `test.mist.ac.uk`.

### 2. Target Infrastructure: [ras.ac.uk](https://www.virustotal.com/gui/domain/ras.ac.uk)
* **Verdict**: 0/91 Security Vendors Flagged (UNDETECTED | Severity: NONE)
* **Operational Purpose**: Primary web domain for the Royal Astronomical Society (UK), hosting astronomical research press releases, fellow management portals, and educational materials.
* **Communicating URLs Evaluated**:
  * [https://ras.ac.uk/](https://www.virustotal.com/gui/url/c35da62e2a7bd7184dd99d7025621606b3f7e2b14679883fd000cf03d96d1dbd) (0/92 Malicious)
  * [https://ras.ac.uk/news-and-press/research-highlights/dark-energy-doesnt-exist-so-cant-be-pushing-lumpy-universe-apart](https://www.virustotal.com/gui/url/7108e8ce70325bfef8fe7a7b3840112daf5484e3f690563d256a3851e8c05614) (0/92 Malicious)
  * [https://j4.ras.ac.uk/](https://www.virustotal.com/gui/url/37ffc3ac9051cfba0a937f3caf9a3c6e5c7077f1410bccb04a2e5bcf610016f7) (0/92 Malicious)
  * [https://solareclipse.ras.ac.uk/](https://www.virustotal.com/gui/url/5c62531270f5e8b6f9f900239f7e6477f16fa08ce8856542da67c0071b44202d) (0/92 Malicious)
  * [https://ras.ac.uk/events-and-meetings/friends-ras/friends-ras-only-lecture-square-kilometre-array-radio-telescope-xxi](https://www.virustotal.com/gui/url/f9ee9920184e6655d26131c8a9f15ecd0a863578d5499738db6c2b3257dc26c1) (0/92 Malicious)
  * [http://fellows.ras.ac.uk/](https://www.virustotal.com/gui/url/ad3964975dd9489a448ba9182116bba5bd362f12a7228577038c8b6808b6ba27) (0/92 Malicious)
  * [http://ras.ac.uk/](https://www.virustotal.com/gui/url/964765cd28927c6fa90a4d2e3782076b0d33de68fa05adf1d2016b68e312cef9) (0/92 Malicious)
  * [http://cwcs.ras.ac.uk/](https://www.virustotal.com/gui/url/ba847a2ee58d260cdd42ab5667f4351792ecc3f54a7cf4f5456689f7163053bd) (0/92 Malicious)
  * [https://fellows.ras.ac.uk/](https://www.virustotal.com/gui/url/4d07b30fc40e1c6d3cb435e43086894e3e1809401489b8a2f6ea91099bbf0f16) (0/92 Malicious)
  * [https://ras.ac.uk/news-and-press/research-highlights/astronomers-challenge-50-year-old-quasar-law](https://www.virustotal.com/gui/url/102fabf8588fe4ba776354751b1c3b1fa8f8032db26f2996df12469350d43c2d) (0/95 Malicious)
  * [https://www.ras.ac.uk/](https://www.virustotal.com/gui/url/52e58a1f9e2a183df50510571044fe5fe079591d406e65b3f8b3af2c3e5fe7e9) (0/94 Malicious)
  * [https://ras.ac.uk/news-and-press/research-highlights/most-massive-black-hole-ever-discovered-detected](https://www.virustotal.com/gui/url/66d33fef7ccb16490281df8fd937438808e75aaad41e7e0ac66996c776cc5ba9) (0/97 Malicious)
  * [http://ewass.ras.ac.uk/](https://www.virustotal.com/gui/url/d7aeb5e45d2978b53f186fa43984e1608560ae2ce74a30452ef345103e298931) (0/97 Malicious)
  * [https://ras.ac.uk/licence/pixabay-license](https://www.virustotal.com/gui/url/3368d82f9a64f8ba34f26ed203a4dc93f7f8ee7dd0fe5bda03247ebb588a43ac) (0/98 Malicious)
  * [https://ras.ac.uk/news-and-press/research-highlights/newly-discovered-interstellar-object-](https://www.virustotal.com/gui/url/ff2c386f9fb1cc33af55f6bb987880f18a48ec063f475e6b4a30379094c44bea) (0/98 Malicious)
* **Historical IP Resolutions**:
  * [18.175.4.31](https://www.virustotal.com/gui/ip-address/18.175.4.31) (Resolved on 2024-12-19)
  * [91.192.193.198](https://www.virustotal.com/gui/ip-address/91.192.193.198) (Resolved on 2021-08-29)
  * [35.214.15.233](https://www.virustotal.com/gui/ip-address/35.214.15.233) (Resolved on 2020-06-26)
  * [77.104.174.253](https://www.virustotal.com/gui/ip-address/77.104.174.253) (Resolved on 2019-11-22)
  * [181.224.148.86](https://www.virustotal.com/gui/ip-address/181.224.148.86) (Resolved on 2016-05-09)
* **Associated Subdomains**: `rastrophoto.ras.ac.uk`, `photo.ras.ac.uk`, `development.ras.ac.uk`, `eduroam.ras.ac.uk`, `upgrade.ras.ac.uk`, `j4.ras.ac.uk`, `dev3.ras.ac.uk`, `cwcs.ras.ac.uk`, `helpdesk.ras.ac.uk`, `ftp.ras.ac.uk`, `archive.ras.ac.uk`, `clearpassjisc.ras.ac.uk`, `email1.ras.ac.uk`, `webmail.ras.ac.uk`, `whm.ras.ac.uk`.

### 3. Target Infrastructure: [rascommunity.ac.uk](https://www.virustotal.com/gui/domain/rascommunity.ac.uk)
* **Verdict**: 0/91 Security Vendors Flagged (UNDETECTED | Severity: NONE)
* **Operational Purpose**: Community engagement portal auxiliary to the Royal Astronomical Society.
* **Historical IP Resolutions**:
  * [35.214.78.239](https://www.virustotal.com/gui/ip-address/35.214.78.239) (Resolved on 2021-03-27)
  * [77.104.153.101](https://www.virustotal.com/gui/ip-address/77.104.153.101) (Resolved on 2019-08-31)
* **Associated Subdomains**: `www.rascommunity.ac.uk`, `kepler.rascommunity.ac.uk`.

---
*End of Executive Risk Report.*

---

## Target (DOMAIN): [mist.ac.uk](https://www.virustotal.com/gui/domain/mist.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://mist.ac.uk/](https://www.virustotal.com/gui/url/ad597fe0f45de874627ab35cfc4925f5bae1170534bb7dc6e113e191854f3fb2) *(Verdict: 0/92 malicious)*
  - [http://mist.ac.uk/](https://www.virustotal.com/gui/url/27022f6ed5f9173d1de15a844cce70942b7c9beb2a4f7748cb10449cd7fa94ad) *(Verdict: 0/92 malicious)*
  - [https://mist.ac.uk/awards](https://www.virustotal.com/gui/url/4fc150dc6671b6e7794ba0973a5460890ce1765ffe55a7ae73b9109f5627bb52) *(Verdict: 0/90 malicious)*
  - [https://mist.ac.uk/meetings/upcoming-meetings/317-autumn-mist-2022](https://www.virustotal.com/gui/url/2bcdd1d752ea2e218e2beab620d179486e9c0b74fb8cd5364b0056e9cd4a987d) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [77.68.89.208](https://www.virustotal.com/gui/ip-address/77.68.89.208) *(Date: 2020-04-30)*
  - [212.227.95.27](https://www.virustotal.com/gui/ip-address/212.227.95.27) *(Date: 2019-03-14)*
  - [80.84.50.251](https://www.virustotal.com/gui/ip-address/80.84.50.251) *(Date: 2015-06-29)*
- **Subdomains**:
  - [mist.ac.uk](https://www.virustotal.com/gui/domain/mist.ac.uk)
  - [webmail.mist.ac.uk](https://www.virustotal.com/gui/domain/webmail.mist.ac.uk)
  - [mail.mist.ac.uk](https://www.virustotal.com/gui/domain/mail.mist.ac.uk)
  - [www.mist.ac.uk](https://www.virustotal.com/gui/domain/www.mist.ac.uk)
  - [test.mist.ac.uk](https://www.virustotal.com/gui/domain/test.mist.ac.uk)
---
## Target (DOMAIN): [ras.ac.uk](https://www.virustotal.com/gui/domain/ras.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://ras.ac.uk/](https://www.virustotal.com/gui/url/c35da62e2a7bd7184dd99d7025621606b3f7e2b14679883fd000cf03d96d1dbd) *(Verdict: 0/92 malicious)*
  - [https://ras.ac.uk/news-and-press/research-highlights/dark-energy-doesnt-exist-so-cant-be-pushing-lumpy-universe-apart](https://www.virustotal.com/gui/url/7108e8ce70325bfef8fe7a7b3840112daf5484e3f690563d256a3851e8c05614) *(Verdict: 0/92 malicious)*
  - [https://j4.ras.ac.uk/](https://www.virustotal.com/gui/url/37ffc3ac9051cfba0a937f3caf9a3c6e5c7077f1410bccb04a2e5bcf610016f7) *(Verdict: 0/92 malicious)*
  - [https://solareclipse.ras.ac.uk/](https://www.virustotal.com/gui/url/5c62531270f5e8b6f9f900239f7e6477f16fa08ce8856542da67c0071b44202d) *(Verdict: 0/92 malicious)*
  - [https://ras.ac.uk/events-and-meetings/friends-ras/friends-ras-only-lecture-square-kilometre-array-radio-telescope-xxi](https://www.virustotal.com/gui/url/f9ee9920184e6655d26131c8a9f15ecd0a863578d5499738db6c2b3257dc26c1) *(Verdict: 0/92 malicious)*
  - [http://fellows.ras.ac.uk/](https://www.virustotal.com/gui/url/ad3964975dd9489a448ba9182116bba5bd362f12a7228577038c8b6808b6ba27) *(Verdict: 0/92 malicious)*
  - [http://ras.ac.uk/](https://www.virustotal.com/gui/url/964765cd28927c6fa90a4d2e3782076b0d33de68fa05adf1d2016b68e312cef9) *(Verdict: 0/92 malicious)*
  - [http://cwcs.ras.ac.uk/](https://www.virustotal.com/gui/url/ba847a2ee58d260cdd42ab5667f4351792ecc3f54a7cf4f5456689f7163053bd) *(Verdict: 0/92 malicious)*
  - [https://fellows.ras.ac.uk/](https://www.virustotal.com/gui/url/4d07b30fc40e1c6d3cb435e43086894e3e1809401489b8a2f6ea91099bbf0f16) *(Verdict: 0/92 malicious)*
  - [https://ras.ac.uk/news-and-press/research-highlights/astronomers-challenge-50-year-old-quasar-law](https://www.virustotal.com/gui/url/102fabf8588fe4ba776354751b1c3b1fa8f8032db26f2996df12469350d43c2d) *(Verdict: 0/95 malicious)*
  - [https://www.ras.ac.uk/](https://www.virustotal.com/gui/url/52e58a1f9e2a183df50510571044fe5fe079591d406e65b3f8b3af2c3e5fe7e9) *(Verdict: 0/94 malicious)*
  - [https://ras.ac.uk/news-and-press/research-highlights/most-massive-black-hole-ever-discovered-detected](https://www.virustotal.com/gui/url/66d33fef7ccb16490281df8fd937438808e75aaad41e7e0ac66996c776cc5ba9) *(Verdict: 0/97 malicious)*
  - [http://ewass.ras.ac.uk/](https://www.virustotal.com/gui/url/d7aeb5e45d2978b53f186fa43984e1608560ae2ce74a30452ef345103e298931) *(Verdict: 0/97 malicious)*
  - [https://ras.ac.uk/licence/pixabay-license](https://www.virustotal.com/gui/url/3368d82f9a64f8ba34f26ed203a4dc93f7f8ee7dd0fe5bda03247ebb588a43ac) *(Verdict: 0/98 malicious)*
  - [https://ras.ac.uk/news-and-press/research-highlights/newly-discovered-interstellar-object-](https://www.virustotal.com/gui/url/ff2c386f9fb1cc33af55f6bb987880f18a48ec063f475e6b4a30379094c44bea) *(Verdict: 0/98 malicious)*
- **IP / Domain Resolutions**:
  - [18.175.4.31](https://www.virustotal.com/gui/ip-address/18.175.4.31) *(Date: 2024-12-19)*
  - [91.192.193.198](https://www.virustotal.com/gui/ip-address/91.192.193.198) *(Date: 2021-08-29)*
  - [35.214.15.233](https://www.virustotal.com/gui/ip-address/35.214.15.233) *(Date: 2020-06-26)*
  - [77.104.174.253](https://www.virustotal.com/gui/ip-address/77.104.174.253) *(Date: 2019-11-22)*
  - [181.224.148.86](https://www.virustotal.com/gui/ip-address/181.224.148.86) *(Date: 2016-05-09)*
- **Subdomains**:
  - [rastrophoto.ras.ac.uk](https://www.virustotal.com/gui/domain/rastrophoto.ras.ac.uk)
  - [photo.ras.ac.uk](https://www.virustotal.com/gui/domain/photo.ras.ac.uk)
  - [development.ras.ac.uk](https://www.virustotal.com/gui/domain/development.ras.ac.uk)
  - [eduroam.ras.ac.uk](https://www.virustotal.com/gui/domain/eduroam.ras.ac.uk)
  - [upgrade.ras.ac.uk](https://www.virustotal.com/gui/domain/upgrade.ras.ac.uk)
  - [j4.ras.ac.uk](https://www.virustotal.com/gui/domain/j4.ras.ac.uk)
  - [dev3.ras.ac.uk](https://www.virustotal.com/gui/domain/dev3.ras.ac.uk)
  - [cwcs.ras.ac.uk](https://www.virustotal.com/gui/domain/cwcs.ras.ac.uk)
  - [helpdesk.ras.ac.uk](https://www.virustotal.com/gui/domain/helpdesk.ras.ac.uk)
  - [ftp.ras.ac.uk](https://www.virustotal.com/gui/domain/ftp.ras.ac.uk)
  - [archive.ras.ac.uk](https://www.virustotal.com/gui/domain/archive.ras.ac.uk)
  - [clearpassjisc.ras.ac.uk](https://www.virustotal.com/gui/domain/clearpassjisc.ras.ac.uk)
  - [email1.ras.ac.uk](https://www.virustotal.com/gui/domain/email1.ras.ac.uk)
  - [webmail.ras.ac.uk](https://www.virustotal.com/gui/domain/webmail.ras.ac.uk)
  - [whm.ras.ac.uk](https://www.virustotal.com/gui/domain/whm.ras.ac.uk)
---
## Target (DOMAIN): [rascommunity.ac.uk](https://www.virustotal.com/gui/domain/rascommunity.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [35.214.78.239](https://www.virustotal.com/gui/ip-address/35.214.78.239) *(Date: 2021-03-27)*
  - [77.104.153.101](https://www.virustotal.com/gui/ip-address/77.104.153.101) *(Date: 2019-08-31)*
- **Subdomains**:
  - [www.rascommunity.ac.uk](https://www.virustotal.com/gui/domain/www.rascommunity.ac.uk)
  - [kepler.rascommunity.ac.uk](https://www.virustotal.com/gui/domain/kepler.rascommunity.ac.uk)
---