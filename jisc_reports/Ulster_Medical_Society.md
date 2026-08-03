# GTI Analysis Report
Generated on: 2026-07-31 13:39:42


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the domain asset [ums.ac.uk](https://www.virustotal.com/gui/domain/ums.ac.uk). Based on aggregated telemetry from VirusTotal and Google Threat Intelligence (GTI), the target domain currently presents a **NONE / UNDETECTED** severity profile, receiving **0/91 security vendor detections**.

Analysis of associated web endpoints—including [http://ums.ac.uk/](https://www.virustotal.com/gui/url/fce9db61294702cf5dc4a9e41ddf4126455acdcda58e7b79d8dc36b9e73470f6), [https://ums.ac.uk/](https://www.virustotal.com/gui/url/c5cde4dfe1f6fd43d08075e3e874a1b49331c1281126b09c43d45451cbe3f42b), [http://www.ums.ac.uk/](https://www.virustotal.com/gui/url/9a786cec239b758a79228a4ba6c93ff494fe322882959eaafdabea452ea304bb), and [https://www.ums.ac.uk/](https://www.virustotal.com/gui/url/33723906b5ce5ed156c1d3af53bf7ccb7e9b9cffcdddae95a4ef2d92b3f79934)—demonstrates uniform clean verdicts across all scanning engines (0/92 to 0/95 malicious engine flags). 

Infrastructure mapping reveals a recent IP resolution to [207.2.121.26](https://www.virustotal.com/gui/ip-address/207.2.121.26) (recorded December 2024) and a historical resolution to [82.71.205.2](https://www.virustotal.com/gui/ip-address/82.71.205.2) (recorded October 2019). Five distinct subdomains have been identified, representing key operational services such as database and mail infrastructure. At present, there is no evidence of active malicious exploitation, compromise, or malicious payload hosting associated with these assets.

---

## II. Threat Actors and Campaigns

Based on current telemetry and GTI dataset analysis, **no Threat Actors or active Cyber Campaigns** have been associated with [ums.ac.uk](https://www.virustotal.com/gui/domain/ums.ac.uk) or its sub-infrastructure.

* **Advanced Persistent Threat (APT) Correlation**: None identified.
* **Campaign Associations**: None identified.
* **Attribution Analysis**: The domain structure adheres to legitimate academic domain naming patterns under the UK higher education TLD (`.ac.uk`). No indicators of typosquatting, credential harvesting campaigns, or command-and-control (C2) activity were detected.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps

1. **Subdomain Security Baseline**: Perform an audit of critical infrastructure subdomains, specifically database endpoints like [db.ums.ac.uk](https://www.virustotal.com/gui/domain/db.ums.ac.uk) and mail routing assets like [mail.ums.ac.uk](https://www.virustotal.com/gui/domain/mail.ums.ac.uk), to ensure strict access controls, network segmentation, and non-exposure of administrative management interfaces to the public internet.
2. **DNS and Asset Monitoring**: Monitor changes to IP resolutions for [ums.ac.uk](https://www.virustotal.com/gui/domain/ums.ac.uk) (currently mapped to [207.2.121.26](https://www.virustotal.com/gui/ip-address/207.2.121.26)) to detect DNS hijacking or unauthorized infrastructure shifts early.
3. **Mail Security Protocols**: Enforce modern email authentication standards (SPF, DKIM, DMARC) on [mail.ums.ac.uk](https://www.virustotal.com/gui/domain/mail.ums.ac.uk) to prevent spoofing of the academic domain in phishing campaigns.

### YARA Detection Rule
While no malicious binary files were observed in this dataset, the following detection rule serves as a baseline for monitoring potential suspicious artifacts or phishing scripts referencing the infrastructure of [ums.ac.uk](https://www.virustotal.com/gui/domain/ums.ac.uk):

```yara
rule Infrastructure_Monitor_UMS_AC_UK {
    meta:
        description = "Detects references to ums.ac.uk domain and associated subdomains in suspicious web artifacts or scripts"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Informational"
    strings:
        $domain = "ums.ac.uk" ascii wide nocase
        $sub1 = "db.ums.ac.uk" ascii wide nocase
        $sub2 = "mail.ums.ac.uk" ascii wide nocase
        $sub3 = "sta.ums.ac.uk" ascii wide nocase
    condition:
        any of them
}
```

### Network Monitoring & Blocklist Candidates
*Note: The following assets are currently evaluated as benign/clean (0/91 engine flags). Blocking is NOT recommended at this time; they are listed here for inclusion in internal SIEM telemetry monitoring.*

* **Domains / Hostnames for Sentinel Monitoring**:
  * [ums.ac.uk](https://www.virustotal.com/gui/domain/ums.ac.uk)
  * [www.ums.ac.uk](https://www.virustotal.com/gui/domain/www.ums.ac.uk)
  * [mail.ums.ac.uk](https://www.virustotal.com/gui/domain/mail.ums.ac.uk)
  * [db.ums.ac.uk](https://www.virustotal.com/gui/domain/db.ums.ac.uk)
  * [sta.ums.ac.uk](https://www.virustotal.com/gui/domain/sta.ums.ac.uk)
* **IP Addresses for Telemetry Logging**:
  * [207.2.121.26](https://www.virustotal.com/gui/ip-address/207.2.121.26) (Current Active IP)
  * [82.71.205.2](https://www.virustotal.com/gui/ip-address/82.71.205.2) (Historical IP)

---

## IV. Key Threats Identified

A breakdown of potential file payload and infrastructure threats categorized by severity:

| Severity Level | Threat Count | Analysis Details |
| :--- | :--- | :--- |
| **Critical** | 0 | No malicious file hashes, ransomware payloads, or high-risk threats detected. |
| **High** | 0 | No C2 communications, trojans, or exploit artifacts identified. |
| **Medium** | 0 | No suspicious suspicious scripts, adware, or PUA artifacts identified. |
| **Low / Info** | 0 | No low-risk malicious behaviors detected. |

---

## V. Undetected / Benign Observations

All assets identified within the GTI threat feed represent legitimate, benign operational infrastructure. Below is a detailed breakdown of the observed benign components:

### 1. Web Endpoints & URLs
* **Root Domain & Subdomains**: The target domain [ums.ac.uk](https://www.virustotal.com/gui/domain/ums.ac.uk) and its variations—[http://ums.ac.uk/](https://www.virustotal.com/gui/url/fce9db61294702cf5dc4a9e41ddf4126455acdcda58e7b79d8dc36b9e73470f6), [https://ums.ac.uk/](https://www.virustotal.com/gui/url/c5cde4dfe1f6fd43d08075e3e874a1b49331c1281126b09c43d45451cbe3f42b), [http://www.ums.ac.uk/](https://www.virustotal.com/gui/url/9a786cec239b758a79228a4ba6c93ff494fe322882959eaafdabea452ea304bb), and [https://www.ums.ac.uk/](https://www.virustotal.com/gui/url/33723906b5ce5ed156c1d3af53bf7ccb7e9b9cffcdddae95a4ef2d92b3f79934)—were thoroughly scanned. Detection rates ranged from 0/92 to 0/95, confirming that these HTTP/HTTPS endpoints host benign web content without malicious redirects or active drive-by downloads.

### 2. Infrastructure Subdomain Surface
* **[sta.ums.ac.uk](https://www.virustotal.com/gui/domain/sta.ums.ac.uk)**: Appears to represent an internal or staging application environment.
* **[db.ums.ac.uk](https://www.virustotal.com/gui/domain/db.ums.ac.uk)**: Likely designates database infrastructure services.
* **[mail.ums.ac.uk](https://www.virustotal.com/gui/domain/mail.ums.ac.uk)**: Designated mail transfer server endpoint.
* **[www.ums.ac.uk](https://www.virustotal.com/gui/domain/www.ums.ac.uk)** & **[ums.ac.uk](https://www.virustotal.com/gui/domain/ums.ac.uk)**: Primary public web hosting gateways.

### 3. IP Resolution History
* **[207.2.121.26](https://www.virustotal.com/gui/ip-address/207.2.121.26)**: Primary resolution registered as of December 21, 2024. Carries no active security vendor alerts.
* **[82.71.205.2](https://www.virustotal.com/gui/ip-address/82.71.205.2)**: Historical network hosting IP recorded on October 16, 2019. Shows no legacy security flags associated with the subject domain.

---

## Target (DOMAIN): [ums.ac.uk](https://www.virustotal.com/gui/domain/ums.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://ums.ac.uk/](https://www.virustotal.com/gui/url/fce9db61294702cf5dc4a9e41ddf4126455acdcda58e7b79d8dc36b9e73470f6) *(Verdict: 0/92 malicious)*
  - [https://ums.ac.uk/](https://www.virustotal.com/gui/url/c5cde4dfe1f6fd43d08075e3e874a1b49331c1281126b09c43d45451cbe3f42b) *(Verdict: 0/92 malicious)*
  - [http://www.ums.ac.uk/](https://www.virustotal.com/gui/url/9a786cec239b758a79228a4ba6c93ff494fe322882959eaafdabea452ea304bb) *(Verdict: 0/92 malicious)*
  - [https://www.ums.ac.uk/](https://www.virustotal.com/gui/url/33723906b5ce5ed156c1d3af53bf7ccb7e9b9cffcdddae95a4ef2d92b3f79934) *(Verdict: 0/95 malicious)*
- **IP / Domain Resolutions**:
  - [207.2.121.26](https://www.virustotal.com/gui/ip-address/207.2.121.26) *(Date: 2024-12-21)*
  - [82.71.205.2](https://www.virustotal.com/gui/ip-address/82.71.205.2) *(Date: 2019-10-16)*
- **Subdomains**:
  - [sta.ums.ac.uk](https://www.virustotal.com/gui/domain/sta.ums.ac.uk)
  - [db.ums.ac.uk](https://www.virustotal.com/gui/domain/db.ums.ac.uk)
  - [mail.ums.ac.uk](https://www.virustotal.com/gui/domain/mail.ums.ac.uk)
  - [ums.ac.uk](https://www.virustotal.com/gui/domain/ums.ac.uk)
  - [www.ums.ac.uk](https://www.virustotal.com/gui/domain/www.ums.ac.uk)
---