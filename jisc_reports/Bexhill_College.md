# GTI Analysis Report
Generated on: 2026-07-31 12:50:12


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Landscape & Infrastructure Analysis for `bexhillcollege.ac.uk`

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted for the target domain [bexhillcollege.ac.uk](https://www.virustotal.com/gui/domain/bexhillcollege.ac.uk). Based on aggregated Google Threat Intelligence (GTI) and VirusTotal telemetry generated on 2026-07-31, the target domain maintains an **UNDETECTED** assessment verdict with **0 out of 91** security vendors flagging the domain as malicious. The overall threat severity assigned to the apex domain is **NONE**.

Key findings from the infrastructure mapping include:
* **Zero Malicious Detections**: None of the scanned URLs, communication channels, or subdomains currently show active security vendor flags or malicious detections.
* **Exposed Access Surface**: The domain exposes multiple remote access and administrative gateways, including Citrix portals ([citrix.bexhillcollege.ac.uk](https://www.virustotal.com/gui/domain/citrix.bexhillcollege.ac.uk), [citrixadmin.bexhillcollege.ac.uk](https://www.virustotal.com/gui/domain/citrixadmin.bexhillcollege.ac.uk), [citrix247.bexhillcollege.ac.uk](https://www.virustotal.com/gui/domain/citrix247.bexhillcollege.ac.uk)), Remote Access VPN endpoints ([ra-vpn.bexhillcollege.ac.uk](https://www.virustotal.com/gui/domain/ra-vpn.bexhillcollege.ac.uk)), and development/staging environments ([staging.bexhillcollege.ac.uk](https://www.virustotal.com/gui/domain/staging.bexhillcollege.ac.uk)).
* **Infrastructure Footprint**: Historical IP resolutions link the organization to host IPs including [185.151.30.150](https://www.virustotal.com/gui/ip-address/185.151.30.150), [185.2.4.60](https://www.virustotal.com/gui/ip-address/185.2.4.60), and [85.233.160.139](https://www.virustotal.com/gui/ip-address/85.233.160.139).

Although no active malware binaries or phishing pages were explicitly linked in this telemetry dataset, the exposed remote administration infrastructure presents an opportunistic attack surface that warrants defensive hardening and proactive monitoring.

---

## II. Threat Actors and Campaigns

Currently, no specific Threat Actors or active Threat Campaigns have been directly linked to [bexhillcollege.ac.uk](https://www.virustotal.com/gui/domain/bexhillcollege.ac.uk) in the available intelligence feed.

### Contextual Threat Landscape Analysis
While no direct threat actor involvement is confirmed in this snapshot, institutions in the academic sector exposing Citrix services—such as [citrix.bexhillcollege.ac.uk](https://www.virustotal.com/gui/domain/citrix.bexhillcollege.ac.uk) and [citrix247.bexhillcollege.ac.uk](https://www.virustotal.com/gui/domain/citrix247.bexhillcollege.ac.uk)—and VPN infrastructure ([ra-vpn.bexhillcollege.ac.uk](https://www.virustotal.com/gui/domain/ra-vpn.bexhillcollege.ac.uk)) are routinely targeted by initial access brokers (IABs) and Ransomware-as-a-Service (RaaS) affiliates. Common vectors observed against similar environments involve:
1. **Credential Harvesting / Phishing**: Targeting educational user portals like [onlineapplications.bexhillcollege.ac.uk](https://www.virustotal.com/gui/domain/onlineapplications.bexhillcollege.ac.uk) or webmail at [mail.bexhillcollege.ac.uk](https://www.virustotal.com/gui/domain/mail.bexhillcollege.ac.uk).
2. **Exploitation of Remote Services**: Exploiting unpatched vulnerabilities in Citrix Gateway/ADC devices or VPN appliances to bypass authentication.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Harden and Restrict Remote Access Interfaces**:
   * Implement strict Multi-Factor Authentication (MFA) across all public remote-access portals: [citrix.bexhillcollege.ac.uk](https://www.virustotal.com/gui/domain/citrix.bexhillcollege.ac.uk), [citrixadmin.bexhillcollege.ac.uk](https://www.virustotal.com/gui/domain/citrixadmin.bexhillcollege.ac.uk), [citrix247.bexhillcollege.ac.uk](https://www.virustotal.com/gui/domain/citrix247.bexhillcollege.ac.uk), and [ra-vpn.bexhillcollege.ac.uk](https://www.virustotal.com/gui/domain/ra-vpn.bexhillcollege.ac.uk).
   * Restrict access to administrative portals (e.g., [citrixadmin.bexhillcollege.ac.uk](https://www.virustotal.com/gui/domain/citrixadmin.bexhillcollege.ac.uk)) via IP whitelisting or behind an internal-only access tier.

2. **Secure Non-Production and Staging Hosts**:
   * Restrict access to [staging.bexhillcollege.ac.uk](https://www.virustotal.com/gui/domain/staging.bexhillcollege.ac.uk) from the public internet to prevent exposure of unhardened code, configuration files, or debugging data.

3. **Audit Historic Infrastructure and Log Traffic**:
   * Monitor network connections associated with historical IP resolutions [185.151.30.150](https://www.virustotal.com/gui/ip-address/185.151.30.150), [185.2.4.60](https://www.virustotal.com/gui/ip-address/185.2.4.60), and [85.233.160.139](https://www.virustotal.com/gui/ip-address/85.233.160.139) for anomalous outbound connections or unauthorized SSH/RDP traffic.

### Threat Detection Rules (YARA)

The following proactive YARA rule is designed to detect web shells or credential harvesting artifacts attempting to target or mimic the organization's remote access endpoints:

```yara
rule ThreatHunt_Educational_Citrix_Phish_Or_Webshell {
    meta:
        description = "Proactively hunts for credential phishing artifacts or webshell payloads referencing Bexhill College infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
    strings:
        $domain = "bexhillcollege.ac.uk" ascii wide nocase
        $citrix_1 = "citrix" ascii wide nocase
        $citrix_2 = "Receiver" ascii wide nocase
        $citrix_3 = "NetScaler" ascii wide nocase
        $phish_1 = "login" ascii wide nocase
        $phish_2 = "password" ascii wide nocase
    condition:
        $domain and 1 of ($citrix_*) and all of ($phish_*)
}
```

### Network Monitoring & Blocklist Candidates

While no active malware activity was identified, the following domain and IP assets should be logged and monitored for anomalous activity:

* **Monitored Domains / Subdomains**:
  * [bexhillcollege.ac.uk](https://www.virustotal.com/gui/domain/bexhillcollege.ac.uk)
  * [citrixadmin.bexhillcollege.ac.uk](https://www.virustotal.com/gui/domain/citrixadmin.bexhillcollege.ac.uk)
  * [citrix.bexhillcollege.ac.uk](https://www.virustotal.com/gui/domain/citrix.bexhillcollege.ac.uk)
  * [citrix247.bexhillcollege.ac.uk](https://www.virustotal.com/gui/domain/citrix247.bexhillcollege.ac.uk)
  * [ra-vpn.bexhillcollege.ac.uk](https://www.virustotal.com/gui/domain/ra-vpn.bexhillcollege.ac.uk)
  * [staging.bexhillcollege.ac.uk](https://www.virustotal.com/gui/domain/staging.bexhillcollege.ac.uk)

* **Associated IP Infrastructure**:
  * [185.151.30.150](https://www.virustotal.com/gui/ip-address/185.151.30.150) (Active resolution as of 2024-01-22)
  * [185.2.4.60](https://www.virustotal.com/gui/ip-address/185.2.4.60) (Historical resolution: 2019-07-13)
  * [85.233.160.139](https://www.virustotal.com/gui/ip-address/85.233.160.139) (Historical resolution: 2015-06-29)

---

## IV. Key Threats Identified

No active malicious files, binary signatures, or malicious C2 channels were present in the target telemetry. Risk categorization is structured below based on vulnerability exposure and operational attack surface:

### Critical Severity Threats
* **None Detected**: No files or URLs associated with [bexhillcollege.ac.uk](https://www.virustotal.com/gui/domain/bexhillcollege.ac.uk) currently carry malicious vendor verdicts.

### High Severity Exposure (Attack Surface Vulnerabilities)
* **Remote Access & Gateway Interfaces**:
  * [citrixadmin.bexhillcollege.ac.uk](https://www.virustotal.com/gui/domain/citrixadmin.bexhillcollege.ac.uk): Direct access to administrative Citrix login portals represents a high-value entry point for brute-force attacks or vulnerability exploits.
  * [citrix.bexhillcollege.ac.uk](https://www.virustotal.com/gui/domain/citrix.bexhillcollege.ac.uk) & [citrix247.bexhillcollege.ac.uk](https://www.virustotal.com/gui/domain/citrix247.bexhillcollege.ac.uk): Enterprise application access endpoints.
  * [ra-vpn.bexhillcollege.ac.uk](https://www.virustotal.com/gui/domain/ra-vpn.bexhillcollege.ac.uk): Remote Access VPN interface.

### Medium / Low Severity Exposure
* **Exposed Staging Environment**:
  * [staging.bexhillcollege.ac.uk](https://www.virustotal.com/gui/domain/staging.bexhillcollege.ac.uk): Staging sites frequently harbor pre-production code, legacy software components, or disabled security mechanisms.

---

## V. Undetected/Benign Observations

All analyzed URLs and subdomains linked to [bexhillcollege.ac.uk](https://www.virustotal.com/gui/domain/bexhillcollege.ac.uk) returned clean assessments across security engines.

### Communicating Infrastructure & Web Assets
The following endpoints were evaluated and confirmed clean by security vendors:
* [https://adulted.bexhillcollege.ac.uk/](https://www.virustotal.com/gui/url/e97436829d712bb70878d649ac107e97b97f9223c4dd882b3bafad87e3228976) (Verdict: 0/93 malicious) – Adult Education portal.
* [https://www.bexhillcollege.ac.uk/](https://www.virustotal.com/gui/url/155f5d72c8f56c3e6ed79e0f670731fd9bf119be08b0d37eab7bdb3f263ec49e) (Verdict: 0/94 malicious) – Main HTTPS portal.
* [http://www.bexhillcollege.ac.uk/](https://www.virustotal.com/gui/url/369a437c4f7f99c12e30422346414393e54249a1ce36ca648598cc8a0fcba66d) (Verdict: 0/94 malicious) – Standard HTTP web interface.
* [https://onlineapplications.bexhillcollege.ac.uk/](https://www.virustotal.com/gui/url/f7f6333d6b321a2e25665d6d843d8b97fbc592d89baef198b4143e739e34f378) (Verdict: 0/95 malicious) – Student application platform.
* [http://bexhillcollege.ac.uk/](https://www.virustotal.com/gui/url/d342884a9008875d7a3ef40516bb49da73813ca1f847130fcb2d061576ba8a98) (Verdict: 0/96 malicious) – Bare domain endpoint.
* [http://mailto:marketing@bexhillcollege.ac.uk/](https://www.virustotal.com/gui/url/5d53c8d98d4a5c1e874204f4ca7c56ce40420304f86865c9c347304456181553) (Verdict: 0/88 malicious) – Marketing mailto handler.

### Additional Benign Subdomains
The following auxiliary subdomains support core organizational functions and currently pose no immediate threat:
* Mail Infrastructure: [mail.bexhillcollege.ac.uk](https://www.virustotal.com/gui/domain/mail.bexhillcollege.ac.uk), [mx1.bexhillcollege.ac.uk](https://www.virustotal.com/gui/domain/mx1.bexhillcollege.ac.uk), [mx2.bexhillcollege.ac.uk](https://www.virustotal.com/gui/domain/mx2.bexhillcollege.ac.uk), and [autodiscover.bexhillcollege.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.bexhillcollege.ac.uk).
* Internal Services & VoIP: [intranet.bexhillcollege.ac.uk](https://www.virustotal.com/gui/domain/intranet.bexhillcollege.ac.uk), [sip.bexhillcollege.ac.uk](https://www.virustotal.com/gui/domain/sip.bexhillcollege.ac.uk), and [ipsgateway.bexhillcollege.ac.uk](https://www.virustotal.com/gui/domain/ipsgateway.bexhillcollege.ac.uk).
* Student Resources: [library.bexhillcollege.ac.uk](https://www.virustotal.com/gui/domain/library.bexhillcollege.ac.uk) and [onlineapplications.bexhillcollege.ac.uk](https://www.virustotal.com/gui/domain/onlineapplications.bexhillcollege.ac.uk).

---

## Target (DOMAIN): [bexhillcollege.ac.uk](https://www.virustotal.com/gui/domain/bexhillcollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://adulted.bexhillcollege.ac.uk/](https://www.virustotal.com/gui/url/e97436829d712bb70878d649ac107e97b97f9223c4dd882b3bafad87e3228976) *(Verdict: 0/93 malicious)*
  - [https://www.bexhillcollege.ac.uk/](https://www.virustotal.com/gui/url/155f5d72c8f56c3e6ed79e0f670731fd9bf119be08b0d37eab7bdb3f263ec49e) *(Verdict: 0/94 malicious)*
  - [http://www.bexhillcollege.ac.uk/](https://www.virustotal.com/gui/url/369a437c4f7f99c12e30422346414393e54249a1ce36ca648598cc8a0fcba66d) *(Verdict: 0/94 malicious)*
  - [https://onlineapplications.bexhillcollege.ac.uk/](https://www.virustotal.com/gui/url/f7f6333d6b321a2e25665d6d843d8b97fbc592d89baef198b4143e739e34f378) *(Verdict: 0/95 malicious)*
  - [http://bexhillcollege.ac.uk/](https://www.virustotal.com/gui/url/d342884a9008875d7a3ef40516bb49da73813ca1f847130fcb2d061576ba8a98) *(Verdict: 0/96 malicious)*
  - [http://mailto:marketing@bexhillcollege.ac.uk/](https://www.virustotal.com/gui/url/5d53c8d98d4a5c1e874204f4ca7c56ce40420304f86865c9c347304456181553) *(Verdict: 0/88 malicious)*
- **IP / Domain Resolutions**:
  - [185.151.30.150](https://www.virustotal.com/gui/ip-address/185.151.30.150) *(Date: 2024-01-22)*
  - [185.2.4.60](https://www.virustotal.com/gui/ip-address/185.2.4.60) *(Date: 2019-07-13)*
  - [85.233.160.139](https://www.virustotal.com/gui/ip-address/85.233.160.139) *(Date: 2015-06-29)*
- **Subdomains**:
  - [staging.bexhillcollege.ac.uk](https://www.virustotal.com/gui/domain/staging.bexhillcollege.ac.uk)
  - [ra-vpn.bexhillcollege.ac.uk](https://www.virustotal.com/gui/domain/ra-vpn.bexhillcollege.ac.uk)
  - [citrixadmin.bexhillcollege.ac.uk](https://www.virustotal.com/gui/domain/citrixadmin.bexhillcollege.ac.uk)
  - [sip.bexhillcollege.ac.uk](https://www.virustotal.com/gui/domain/sip.bexhillcollege.ac.uk)
  - [library.bexhillcollege.ac.uk](https://www.virustotal.com/gui/domain/library.bexhillcollege.ac.uk)
  - [bexhillcollege.ac.uk](https://www.virustotal.com/gui/domain/bexhillcollege.ac.uk)
  - [mx1.bexhillcollege.ac.uk](https://www.virustotal.com/gui/domain/mx1.bexhillcollege.ac.uk)
  - [autodiscover.bexhillcollege.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.bexhillcollege.ac.uk)
  - [citrix.bexhillcollege.ac.uk](https://www.virustotal.com/gui/domain/citrix.bexhillcollege.ac.uk)
  - [citrix247.bexhillcollege.ac.uk](https://www.virustotal.com/gui/domain/citrix247.bexhillcollege.ac.uk)
  - [intranet.bexhillcollege.ac.uk](https://www.virustotal.com/gui/domain/intranet.bexhillcollege.ac.uk)
  - [ipsgateway.bexhillcollege.ac.uk](https://www.virustotal.com/gui/domain/ipsgateway.bexhillcollege.ac.uk)
  - [mail.bexhillcollege.ac.uk](https://www.virustotal.com/gui/domain/mail.bexhillcollege.ac.uk)
  - [mx2.bexhillcollege.ac.uk](https://www.virustotal.com/gui/domain/mx2.bexhillcollege.ac.uk)
  - [onlineapplications.bexhillcollege.ac.uk](https://www.virustotal.com/gui/domain/onlineapplications.bexhillcollege.ac.uk)
---