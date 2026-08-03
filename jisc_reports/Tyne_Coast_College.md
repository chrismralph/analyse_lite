# GTI Analysis Report
Generated on: 2026-07-31 13:39:00


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence & Attack Surface Analysis

**Date**: July 31, 2026  
**Prepared By**: Senior Cyber Threat Intelligence Analyst  
**Focus Infrastructure**: UK Further/Higher Education Domain Infrastructure ([ntyneside.ac.uk](https://www.virustotal.com/gui/domain/ntyneside.ac.uk), [stc.ac.uk](https://www.virustotal.com/gui/domain/stc.ac.uk), [tynecoast.ac.uk](https://www.virustotal.com/gui/domain/tynecoast.ac.uk), [tynecoll.ac.uk](https://www.virustotal.com/gui/domain/tynecoll.ac.uk), [tynemet.ac.uk](https://www.virustotal.com/gui/domain/tynemet.ac.uk))

---

## I. Executive Summary

A comprehensive threat intelligence review was conducted on five primary academic domain ecosystems: [ntyneside.ac.uk](https://www.virustotal.com/gui/domain/ntyneside.ac.uk), [stc.ac.uk](https://www.virustotal.com/gui/domain/stc.ac.uk), [tynecoast.ac.uk](https://www.virustotal.com/gui/domain/tynecoast.ac.uk), [tynecoll.ac.uk](https://www.virustotal.com/gui/domain/tynecoll.ac.uk), and [tynemet.ac.uk](https://www.virustotal.com/gui/domain/tynemet.ac.uk). Aggregated telemetry from Google Threat Intelligence (GTI) and VirusTotal indicates a **NONE / UNDETECTED** threat verdict across all evaluated targets, with **0 out of 91 to 98 security vendors** flagging any associated domain, URL, or IP address as malicious.

Despite the absence of active vendor detections, structural analysis reveals significant infrastructure consolidation within the UK Academic Network (JANET) IP space. Specifically, resolution historical data ties multiple distinct institutional domains to shared IP addresses such as [212.219.39.132](https://www.virustotal.com/gui/ip-address/212.219.39.132) and [212.219.39.137](https://www.virustotal.com/gui/ip-address/212.219.39.137), alongside auxiliary endpoints [212.219.143.207](https://www.virustotal.com/gui/ip-address/212.219.143.207) and [212.219.143.214](https://www.virustotal.com/gui/ip-address/212.219.143.214).

While no malicious malware binaries, command-and-control (C2) nodes, or phishing instances were identified in this telemetry snapshot, the exposed attack surface includes high-value enterprise services—including Virtual Desktop Infrastructure (VDI), Remote Desktop Services (RDS), Outlook Web App (OWA), Identity Provider (IdP) endpoints, and IT Service Management platforms (SysAid). These represent potential exposure vectors that warrant proactive monitoring.

---

## II. Threat Actors and Campaigns

Based on the provided GTI telemetry, **no Threat Actors or active Threat Campaigns** are explicitly attributed to or currently utilizing the evaluated infrastructure.

### Sector-Specific Risk Context & Threat Vector Analysis
Although no active adversary groups (e.g., ransomware affiliates, state-sponsored APTs, or Initial Access Brokers) were identified in direct association with these specific infrastructure nodes, the Education sector remains a high-priority target globally. Threat actors frequently exploit exposed services identified in these subdomains:
1. **Remote Access & Virtualization Vulnerabilities**: Endpoints such as [vdi.ntyneside.ac.uk](https://www.virustotal.com/gui/domain/vdi.ntyneside.ac.uk), [desktop.ntyneside.ac.uk](https://www.virustotal.com/gui/domain/desktop.ntyneside.ac.uk), and [rds.tynemet.ac.uk](https://www.virustotal.com/gui/domain/rds.tynemet.ac.uk) are primary vectors for brute-force attacks, password spraying, and credential stuffing.
2. **IT Service Desk Exploitation**: Platforms like [sysaid.ntyneside.ac.uk](https://www.virustotal.com/gui/domain/sysaid.ntyneside.ac.uk) and [sysaid.tynemet.ac.uk](https://www.virustotal.com/gui/domain/sysaid.tynemet.ac.uk) present elevated risk if underlying software versions contain unpatched vulnerabilities (e.g., path traversal or remote code execution).
3. **Identity & Authentication Hijacking**: Identity Provider services ([idpv3.ntyneside.ac.uk](https://www.virustotal.com/gui/domain/idpv3.ntyneside.ac.uk)) and Exchange Autodiscover/OWA interfaces ([owa.stc.ac.uk](https://www.virustotal.com/gui/domain/owa.stc.ac.uk), [autodiscover.tynecoast.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.tynecoast.ac.uk)) are critical paths for adversary access to user accounts.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Enforce Strict Multi-Factor Authentication (MFA)**: Mandate phishing-resistant MFA across all public-facing remote access endpoints including [vdi.ntyneside.ac.uk](https://www.virustotal.com/gui/domain/vdi.ntyneside.ac.uk), [rds.tynemet.ac.uk](https://www.virustotal.com/gui/domain/rds.tynemet.ac.uk), and [rdg.tynecoast.ac.uk](https://www.virustotal.com/gui/domain/rdg.tynecoast.ac.uk).
2. **Decommission & Enforce Principle of Least Privilege on Legacy/Test Subdomains**: Audit and restrict public accessibility for legacy, testing, or internal management endpoints such as [test.stc.ac.uk](https://www.virustotal.com/gui/domain/test.stc.ac.uk), [portal-beta.stc.ac.uk](https://www.virustotal.com/gui/domain/portal-beta.stc.ac.uk), [wst-dmz-tmg-01-132.stc.ac.uk](https://www.virustotal.com/gui/domain/wst-dmz-tmg-01-132.stc.ac.uk), and [developer.tynemet.ac.uk](https://www.virustotal.com/gui/domain/developer.tynemet.ac.uk).
3. **Patch Management & Exposure Monitoring**: Regularly audit vulnerabilities on specialized enterprise web portals like [sysaid.ntyneside.ac.uk](https://www.virustotal.com/gui/domain/sysaid.ntyneside.ac.uk), [sysaid.tynemet.ac.uk](https://www.virustotal.com/gui/domain/sysaid.tynemet.ac.uk), and [moodle.tynemet.ac.uk](https://www.virustotal.com/gui/domain/moodle.tynemet.ac.uk).

### Proactive YARA Rule Syntax
Because no malicious payload files were present in the target GTI report, the following proactive YARA detection rule is engineered to detect generic credential-harvesting phishing templates or web shells deployed against educational portals (referencing common academic administrative subdomains).

```yara
rule Proactive_Academic_Portal_Phishing_Indicator {
    meta:
        description = "Detects potential credential harvesting pages or unauthorized web shells targeting educational portals"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
        reference = "GTI Educational Ecosystem Assessment"
    strings:
        $p1 = "autodiscover" ascii wide nocase
        $p2 = "Outlook Web App" ascii wide nocase
        $p3 = "SysAid" ascii wide nocase
        $p4 = "ProPortal" ascii wide nocase
        $p5 = "ebsontrackprospect" ascii wide nocase
        $f1 = "type=\"password\"" ascii wide nocase
        $f2 = "action=\"http" ascii wide nocase
    condition:
        uint16(0) == 0x213C or uint16(0) == 0x3C3F or 2 of ($p*) and all of ($f*)
}
```

### Network Blocklist Candidates
*Note: None of the target infrastructure IPs or domains are currently recommended for active firewall blocking, as all 0/91+ security engines confirm their benign/undetected state. However, the following endpoints should be maintained on internal watchlist registers for anomalous protocol traffic or unexpected outbound spikes.*

* **Infrastructure IP Watchlist**:
  * [212.219.39.132](https://www.virustotal.com/gui/ip-address/212.219.39.132) (JANET Network / Multi-Domain Host)
  * [212.219.39.137](https://www.virustotal.com/gui/ip-address/212.219.39.137) (JANET Network / Associated Host)
  * [212.219.143.207](https://www.virustotal.com/gui/ip-address/212.219.143.207) (JANET Network Host)
  * [212.219.143.214](https://www.virustotal.com/gui/ip-address/212.219.143.214) (JANET Network Host)

---

## IV. Key Threats Identified

The dataset yields **zero confirmed threat samples, malware binaries, or malicious URL detections**. Key observations are organized below by risk severity:

### Critical & High Severity
* **No threats identified in this category.**

### Medium Severity
* **No threats identified in this category.**

### Low / Informational Severity (Attack Surface Exposure)
* **Administrative Infrastructure Exposure**: Exposure of network device names and edge appliances within DNS subdomains, such as [wst-dmz-tmg-01-132.stc.ac.uk](https://www.virustotal.com/gui/domain/wst-dmz-tmg-01-132.stc.ac.uk) (indicating Threat Management Gateway legacy edge infrastructure), [wst-dmz-fw-01-132.stc.ac.uk](https://www.virustotal.com/gui/domain/wst-dmz-fw-01-132.stc.ac.uk) (firewall naming convention), and [proxy.tynecoast.ac.uk](https://www.virustotal.com/gui/domain/proxy.tynecoast.ac.uk).
* **Identity & Authentication Services**: Open access points for centralized login including [idpv3.ntyneside.ac.uk](https://www.virustotal.com/gui/domain/idpv3.ntyneside.ac.uk) and [portalsecure.stc.ac.uk](https://www.virustotal.com/gui/domain/portalsecure.stc.ac.uk).

---

## V. Undetected/Benign Observations

All target domains, associated URLs, IP addresses, and subdomains analyzed in the GTI telemetry exhibit clean scores across security vendors (0 flags).

### Detailed Endpoint Breakdown

#### 1. Target Domain: [ntyneside.ac.uk](https://www.virustotal.com/gui/domain/ntyneside.ac.uk)
* **Verdict**: 0/91 Security Vendors Flagged (UNDETECTED | Severity: NONE)
* **Identified Subdomains**:
  * CDN and Static Content: [cdn.ntyneside.ac.uk](https://www.virustotal.com/gui/domain/cdn.ntyneside.ac.uk), [www.ntyneside.ac.uk](https://www.virustotal.com/gui/domain/www.ntyneside.ac.uk)
  * Virtualization & Remote Work: [desktop.ntyneside.ac.uk](https://www.virustotal.com/gui/domain/desktop.ntyneside.ac.uk), [vdi.ntyneside.ac.uk](https://www.virustotal.com/gui/domain/vdi.ntyneside.ac.uk)
  * Development & ITSM: [developer.ntyneside.ac.uk](https://www.virustotal.com/gui/domain/developer.ntyneside.ac.uk), [sysaid.ntyneside.ac.uk](https://www.virustotal.com/gui/domain/sysaid.ntyneside.ac.uk)
  * Enterprise Mail & Authentication: [autodiscover.ntyneside.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.ntyneside.ac.uk), [mail.ntyneside.ac.uk](https://www.virustotal.com/gui/domain/mail.ntyneside.ac.uk), [idpv3.ntyneside.ac.uk](https://www.virustotal.com/gui/domain/idpv3.ntyneside.ac.uk)
  * Infrastructure Services: [tmvtcc-dns01.ntyneside.ac.uk](https://www.virustotal.com/gui/domain/tmvtcc-dns01.ntyneside.ac.uk), [ns1.ntyneside.ac.uk](https://www.virustotal.com/gui/domain/ns1.ntyneside.ac.uk)
  * Institutional Portals: [jobs.ntyneside.ac.uk](https://www.virustotal.com/gui/domain/jobs.ntyneside.ac.uk), [pman.ntyneside.ac.uk](https://www.virustotal.com/gui/domain/pman.ntyneside.ac.uk), [promonitor.ntyneside.ac.uk](https://www.virustotal.com/gui/domain/promonitor.ntyneside.ac.uk)

#### 2. Target Domain: [stc.ac.uk](https://www.virustotal.com/gui/domain/stc.ac.uk)
* **Verdict**: 0/91 Security Vendors Flagged (UNDETECTED | Severity: NONE)
* **Associated Web Addresses**:
  * [https://stc.ac.uk/](https://www.virustotal.com/gui/url/ca8c9d9af286a6f9519f06f006d60a2aec546e9d3e087a79a0d40d7ce30cf232) (0/92)
  * [http://stc.ac.uk/](https://www.virustotal.com/gui/url/f4323f31b33a43947e9b4248178fe49cbe40d3daf3b79dadb00e4a04a03f909b) (0/92)
  * [https://www.stc.ac.uk/](https://www.virustotal.com/gui/url/c63b59d6997c17fc5d2570cd4c189ce1b7d4a3074a82419aa2debe4e34d83464) (0/94)
  * [http://www.stc.ac.uk/](https://www.virustotal.com/gui/url/b54b85fa2d1c97032f6c0f0ba6bcbd8f1eb9976cf1a16b5c97d8173276cd00f2) (0/94)
  * [http://stc.ac.uk/page/policies](https://www.virustotal.com/gui/url/5c4b2d6e40075e64fc4959a0890a5100cd216c8945e19a98cb45b666302a3344) (0/89)
  * [http://mailto:8850143974735219327.1C248DACE15908BF@stc.ac.uk/](https://www.virustotal.com/gui/url/59a9460fc1156c87cb315bbe79b66f248c1b77bc6ffd8cdc193660b9ed1d9353) (0/70)
* **IP Resolutions**: [212.219.39.132](https://www.virustotal.com/gui/ip-address/212.219.39.132), [212.219.39.137](https://www.virustotal.com/gui/ip-address/212.219.39.137)
* **Identified Subdomains**: [stc.ac.uk](https://www.virustotal.com/gui/domain/stc.ac.uk), [wst-dmz-tmg-01-132.stc.ac.uk](https://www.virustotal.com/gui/domain/wst-dmz-tmg-01-132.stc.ac.uk), [teams.stc.ac.uk](https://www.virustotal.com/gui/domain/teams.stc.ac.uk), [portalsecure.stc.ac.uk](https://www.virustotal.com/gui/domain/portalsecure.stc.ac.uk), [wst-stc-ecas-02.stc.ac.uk](https://www.virustotal.com/gui/domain/wst-stc-ecas-02.stc.ac.uk), [ftp.stc.ac.uk](https://www.virustotal.com/gui/domain/ftp.stc.ac.uk), [test.stc.ac.uk](https://www.virustotal.com/gui/domain/test.stc.ac.uk), [documents.stc.ac.uk](https://www.virustotal.com/gui/domain/documents.stc.ac.uk), [wst-dmz-fw-01-132.stc.ac.uk](https://www.virustotal.com/gui/domain/wst-dmz-fw-01-132.stc.ac.uk), [portal-beta.stc.ac.uk](https://www.virustotal.com/gui/domain/portal-beta.stc.ac.uk), [autodiscover.stc.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.stc.ac.uk), [enterpriseenrollment.stc.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.stc.ac.uk), [sip.stc.ac.uk](https://www.virustotal.com/gui/domain/sip.stc.ac.uk), [dns.stc.ac.uk](https://www.virustotal.com/gui/domain/dns.stc.ac.uk), [owa.stc.ac.uk](https://www.virustotal.com/gui/domain/owa.stc.ac.uk).

#### 3. Target Domain: [tynecoast.ac.uk](https://www.virustotal.com/gui/domain/tynecoast.ac.uk)
* **Verdict**: 0/91 Security Vendors Flagged (UNDETECTED | Severity: NONE)
* **Associated Web Addresses**:
  * [https://www.tynecoast.ac.uk/](https://www.virustotal.com/gui/url/76af4b7b6773f971b60c77e3e35abbdb5d95ec26e0c3b099b006c0c30d350fe6) (0/93)
  * [http://tynecoast.ac.uk/](https://www.virustotal.com/gui/url/c6dbf3451adeb6b18bfe91ce63299c43c67240a10c2db2812f51ac41b785a8b3) (0/95)
  * [https://cdn.tynecoast.ac.uk/](https://www.virustotal.com/gui/url/340e00e3ca229be841e874000a8266e93870178d1150223dc79add8ab38f05c8) (0/94)
  * [http://www.tynecoast.ac.uk/](https://www.virustotal.com/gui/url/8fd79c699a287100cea14bf093e52f366865b7a4d35563f90c7267ad47f94165) (0/97)
  * [https://ebsontrackprospect-live.tynecoast.ac.uk/](https://www.virustotal.com/gui/url/11874d003688609d149a656805919df7c2ef850bfc8128cd05348b0dd1b364ca) (0/98)
  * [http://proportal.tynecoast.ac.uk/](https://www.virustotal.com/gui/url/551f46529844dfb8bcf0744955b114549969ee3d9ba03096da1245c898c1fbcd) (0/92)
  * [http://static.tynecoast.ac.uk/](https://www.virustotal.com/gui/url/c42e2536a91978a666b2768611ac51c18b4f196e9424e1eddad88522dfd4b429) (0/96)
  * [http://tynecoast.ac.uk/assets/downloads/south-tyneside-academy-trust.pdf](https://www.virustotal.com/gui/url/b33c066d03a54e5d609c65a718f6d3e35cab2b1516019b0b9b42e720dcec5895) (0/80)
  * [http://tynecoast.ac.uk/multi-academy-trust](https://www.virustotal.com/gui/url/ead98209b6561292a8e7fbfc37862d6bfa0b8ace40ac1a7e7bea674d6f257646) (0/79)
  * [http://tynecoast.ac.uk/governance](https://www.virustotal.com/gui/url/7d4e10dab6320a7196174502fc1602890e0addbcfb12a3384e4f4d4f91507103) (0/79)
* **IP Resolutions**: [212.219.39.132](https://www.virustotal.com/gui/ip-address/212.219.39.132), [212.219.39.137](https://www.virustotal.com/gui/ip-address/212.219.39.137)
* **Identified Subdomains**: [autodiscover.tynecoast.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.tynecoast.ac.uk), [free-wifi-stc.tynecoast.ac.uk](https://www.virustotal.com/gui/domain/free-wifi-stc.tynecoast.ac.uk), [cdn.tynecoast.ac.uk](https://www.virustotal.com/gui/domain/cdn.tynecoast.ac.uk), [sdp.tynecoast.ac.uk](https://www.virustotal.com/gui/domain/sdp.tynecoast.ac.uk), [fepdg.tynecoast.ac.uk](https://www.virustotal.com/gui/domain/fepdg.tynecoast.ac.uk), [stvtcc-pms01.tynecoast.ac.uk](https://www.virustotal.com/gui/domain/stvtcc-pms01.tynecoast.ac.uk), [ebsontrackprospect-live.tynecoast.ac.uk](https://www.virustotal.com/gui/domain/ebsontrackprospect-live.tynecoast.ac.uk), [stvdmz-dns01.tynecoast.ac.uk](https://www.virustotal.com/gui/domain/stvdmz-dns01.tynecoast.ac.uk), [proportal.tynecoast.ac.uk](https://www.virustotal.com/gui/domain/proportal.tynecoast.ac.uk), [enterpriseenrollment.tynecoast.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.tynecoast.ac.uk), [stvdmz-web01.tynecoast.ac.uk](https://www.virustotal.com/gui/domain/stvdmz-web01.tynecoast.ac.uk), [proxy.tynecoast.ac.uk](https://www.virustotal.com/gui/domain/proxy.tynecoast.ac.uk), [stvdmz-wap01.tynecoast.ac.uk](https://www.virustotal.com/gui/domain/stvdmz-wap01.tynecoast.ac.uk), [rdg.tynecoast.ac.uk](https://www.virustotal.com/gui/domain/rdg.tynecoast.ac.uk), [static.tynecoast.ac.uk](https://www.virustotal.com/gui/domain/static.tynecoast.ac.uk).

#### 4. Target Domain: [tynecoll.ac.uk](https://www.virustotal.com/gui/domain/tynecoll.ac.uk)
* **Verdict**: 0/91 Security Vendors Flagged (UNDETECTED | Severity: NONE)
* **Associated Web Addresses**: [http://tynecoll.ac.uk/](https://www.virustotal.com/gui/url/b0c7d94b0db100fa0bd791cddd3cf5417f1793778b5e9d229b6a77299fb7cb2b) (0/71)

#### 5. Target Domain: [tynemet.ac.uk](https://www.virustotal.com/gui/domain/tynemet.ac.uk)
* **Verdict**: 0/91 Security Vendors Flagged (UNDETECTED | Severity: NONE)
* **Associated Web Addresses**:
  * [http://tynemet.ac.uk/](https://www.virustotal.com/gui/url/d77c234803f44c5cba0ef530bc0a846792cb1303e551802fb82d2f839baf51f4) (0/92)
  * [https://tynemet.ac.uk/](https://www.virustotal.com/gui/url/990103fe7161346f8c344e90b03215d00fef22ff4767b10a083cfbcf1c97e2f1) (0/92)
  * [https://tour.tynemet.ac.uk/](https://www.virustotal.com/gui/url/9538e01886ed7e5626b4bf0606ec51d7e874a92e32f9965fe3d8b2bb38dd524d) (0/97)
* **IP Resolutions**: [212.219.39.132](https://www.virustotal.com/gui/ip-address/212.219.39.132), [212.219.143.207](https://www.virustotal.com/gui/ip-address/212.219.143.207), [212.219.143.214](https://www.virustotal.com/gui/ip-address/212.219.143.214)
* **Identified Subdomains**: [tynemet.ac.uk](https://www.virustotal.com/gui/domain/tynemet.ac.uk), [he19.tynemet.ac.uk](https://www.virustotal.com/gui/domain/he19.tynemet.ac.uk), [tour.tynemet.ac.uk](https://www.virustotal.com/gui/domain/tour.tynemet.ac.uk), [developer.tynemet.ac.uk](https://www.virustotal.com/gui/domain/developer.tynemet.ac.uk), [sysaid.tynemet.ac.uk](https://www.virustotal.com/gui/domain/sysaid.tynemet.ac.uk), [rds.tynemet.ac.uk](https://www.virustotal.com/gui/domain/rds.tynemet.ac.uk), [nesa.tynemet.ac.uk](https://www.virustotal.com/gui/domain/nesa.tynemet.ac.uk), [autodiscover.tynemet.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.tynemet.ac.uk), [mail2.tynemet.ac.uk](https://www.virustotal.com/gui/domain/mail2.tynemet.ac.uk), [moodle.tynemet.ac.uk](https://www.virustotal.com/gui/domain/moodle.tynemet.ac.uk), [ns1.tynemet.ac.uk](https://www.virustotal.com/gui/domain/ns1.tynemet.ac.uk), [accesshe.tynemet.ac.uk](https://www.virustotal.com/gui/domain/accesshe.tynemet.ac.uk), [creativestudios.tynemet.ac.uk](https://www.virustotal.com/gui/domain/creativestudios.tynemet.ac.uk), [destinations.tynemet.ac.uk](https://www.virustotal.com/gui/domain/destinations.tynemet.ac.uk), [elearning.tynemet.ac.uk](https://www.virustotal.com/gui/domain/elearning.tynemet.ac.uk).

---

## Target (DOMAIN): [ntyneside.ac.uk](https://www.virustotal.com/gui/domain/ntyneside.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [cdn.ntyneside.ac.uk](https://www.virustotal.com/gui/domain/cdn.ntyneside.ac.uk)
  - [desktop.ntyneside.ac.uk](https://www.virustotal.com/gui/domain/desktop.ntyneside.ac.uk)
  - [vdi.ntyneside.ac.uk](https://www.virustotal.com/gui/domain/vdi.ntyneside.ac.uk)
  - [developer.ntyneside.ac.uk](https://www.virustotal.com/gui/domain/developer.ntyneside.ac.uk)
  - [sysaid.ntyneside.ac.uk](https://www.virustotal.com/gui/domain/sysaid.ntyneside.ac.uk)
  - [jobs.ntyneside.ac.uk](https://www.virustotal.com/gui/domain/jobs.ntyneside.ac.uk)
  - [autodiscover.ntyneside.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.ntyneside.ac.uk)
  - [tmvtcc-dns01.ntyneside.ac.uk](https://www.virustotal.com/gui/domain/tmvtcc-dns01.ntyneside.ac.uk)
  - [idpv3.ntyneside.ac.uk](https://www.virustotal.com/gui/domain/idpv3.ntyneside.ac.uk)
  - [mail.ntyneside.ac.uk](https://www.virustotal.com/gui/domain/mail.ntyneside.ac.uk)
  - [pman.ntyneside.ac.uk](https://www.virustotal.com/gui/domain/pman.ntyneside.ac.uk)
  - [promonitor.ntyneside.ac.uk](https://www.virustotal.com/gui/domain/promonitor.ntyneside.ac.uk)
  - [www.ntyneside.ac.uk](https://www.virustotal.com/gui/domain/www.ntyneside.ac.uk)
  - [ns1.ntyneside.ac.uk](https://www.virustotal.com/gui/domain/ns1.ntyneside.ac.uk)
---
## Target (DOMAIN): [stc.ac.uk](https://www.virustotal.com/gui/domain/stc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://stc.ac.uk/](https://www.virustotal.com/gui/url/ca8c9d9af286a6f9519f06f006d60a2aec546e9d3e087a79a0d40d7ce30cf232) *(Verdict: 0/92 malicious)*
  - [http://stc.ac.uk/](https://www.virustotal.com/gui/url/f4323f31b33a43947e9b4248178fe49cbe40d3daf3b79dadb00e4a04a03f909b) *(Verdict: 0/92 malicious)*
  - [https://www.stc.ac.uk/](https://www.virustotal.com/gui/url/c63b59d6997c17fc5d2570cd4c189ce1b7d4a3074a82419aa2debe4e34d83464) *(Verdict: 0/94 malicious)*
  - [http://www.stc.ac.uk/](https://www.virustotal.com/gui/url/b54b85fa2d1c97032f6c0f0ba6bcbd8f1eb9976cf1a16b5c97d8173276cd00f2) *(Verdict: 0/94 malicious)*
  - [http://stc.ac.uk/page/policies](https://www.virustotal.com/gui/url/5c4b2d6e40075e64fc4959a0890a5100cd216c8945e19a98cb45b666302a3344) *(Verdict: 0/89 malicious)*
  - [http://mailto:8850143974735219327.1C248DACE15908BF@stc.ac.uk/](https://www.virustotal.com/gui/url/59a9460fc1156c87cb315bbe79b66f248c1b77bc6ffd8cdc193660b9ed1d9353) *(Verdict: 0/70 malicious)*
- **IP / Domain Resolutions**:
  - [212.219.39.132](https://www.virustotal.com/gui/ip-address/212.219.39.132) *(Date: 2019-12-04)*
  - [212.219.39.137](https://www.virustotal.com/gui/ip-address/212.219.39.137) *(Date: 2018-08-19)*
- **Subdomains**:
  - [stc.ac.uk](https://www.virustotal.com/gui/domain/stc.ac.uk)
  - [wst-dmz-tmg-01-132.stc.ac.uk](https://www.virustotal.com/gui/domain/wst-dmz-tmg-01-132.stc.ac.uk)
  - [teams.stc.ac.uk](https://www.virustotal.com/gui/domain/teams.stc.ac.uk)
  - [portalsecure.stc.ac.uk](https://www.virustotal.com/gui/domain/portalsecure.stc.ac.uk)
  - [wst-stc-ecas-02.stc.ac.uk](https://www.virustotal.com/gui/domain/wst-stc-ecas-02.stc.ac.uk)
  - [ftp.stc.ac.uk](https://www.virustotal.com/gui/domain/ftp.stc.ac.uk)
  - [test.stc.ac.uk](https://www.virustotal.com/gui/domain/test.stc.ac.uk)
  - [documents.stc.ac.uk](https://www.virustotal.com/gui/domain/documents.stc.ac.uk)
  - [wst-dmz-fw-01-132.stc.ac.uk](https://www.virustotal.com/gui/domain/wst-dmz-fw-01-132.stc.ac.uk)
  - [portal-beta.stc.ac.uk](https://www.virustotal.com/gui/domain/portal-beta.stc.ac.uk)
  - [autodiscover.stc.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.stc.ac.uk)
  - [enterpriseenrollment.stc.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.stc.ac.uk)
  - [sip.stc.ac.uk](https://www.virustotal.com/gui/domain/sip.stc.ac.uk)
  - [dns.stc.ac.uk](https://www.virustotal.com/gui/domain/dns.stc.ac.uk)
  - [owa.stc.ac.uk](https://www.virustotal.com/gui/domain/owa.stc.ac.uk)
---
## Target (DOMAIN): [tynecoast.ac.uk](https://www.virustotal.com/gui/domain/tynecoast.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.tynecoast.ac.uk/](https://www.virustotal.com/gui/url/76af4b7b6773f971b60c77e3e35abbdb5d95ec26e0c3b099b006c0c30d350fe6) *(Verdict: 0/93 malicious)*
  - [http://tynecoast.ac.uk/](https://www.virustotal.com/gui/url/c6dbf3451adeb6b18bfe91ce63299c43c67240a10c2db2812f51ac41b785a8b3) *(Verdict: 0/95 malicious)*
  - [https://cdn.tynecoast.ac.uk/](https://www.virustotal.com/gui/url/340e00e3ca229be841e874000a8266e93870178d1150223dc79add8ab38f05c8) *(Verdict: 0/94 malicious)*
  - [http://www.tynecoast.ac.uk/](https://www.virustotal.com/gui/url/8fd79c699a287100cea14bf093e52f366865b7a4d35563f90c7267ad47f94165) *(Verdict: 0/97 malicious)*
  - [https://ebsontrackprospect-live.tynecoast.ac.uk/](https://www.virustotal.com/gui/url/11874d003688609d149a656805919df7c2ef850bfc8128cd05348b0dd1b364ca) *(Verdict: 0/98 malicious)*
  - [http://proportal.tynecoast.ac.uk/](https://www.virustotal.com/gui/url/551f46529844dfb8bcf0744955b114549969ee3d9ba03096da1245c898c1fbcd) *(Verdict: 0/92 malicious)*
  - [http://static.tynecoast.ac.uk/](https://www.virustotal.com/gui/url/c42e2536a91978a666b2768611ac51c18b4f196e9424e1eddad88522dfd4b429) *(Verdict: 0/96 malicious)*
  - [http://tynecoast.ac.uk/assets/downloads/south-tyneside-academy-trust.pdf](https://www.virustotal.com/gui/url/b33c066d03a54e5d609c65a718f6d3e35cab2b1516019b0b9b42e720dcec5895) *(Verdict: 0/80 malicious)*
  - [http://tynecoast.ac.uk/multi-academy-trust](https://www.virustotal.com/gui/url/ead98209b6561292a8e7fbfc37862d6bfa0b8ace40ac1a7e7bea674d6f257646) *(Verdict: 0/79 malicious)*
  - [http://tynecoast.ac.uk/governance](https://www.virustotal.com/gui/url/7d4e10dab6320a7196174502fc1602890e0addbcfb12a3384e4f4d4f91507103) *(Verdict: 0/79 malicious)*
- **IP / Domain Resolutions**:
  - [212.219.39.132](https://www.virustotal.com/gui/ip-address/212.219.39.132) *(Date: 2019-09-28)*
  - [212.219.39.137](https://www.virustotal.com/gui/ip-address/212.219.39.137) *(Date: 2019-02-21)*
- **Subdomains**:
  - [autodiscover.tynecoast.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.tynecoast.ac.uk)
  - [free-wifi-stc.tynecoast.ac.uk](https://www.virustotal.com/gui/domain/free-wifi-stc.tynecoast.ac.uk)
  - [cdn.tynecoast.ac.uk](https://www.virustotal.com/gui/domain/cdn.tynecoast.ac.uk)
  - [sdp.tynecoast.ac.uk](https://www.virustotal.com/gui/domain/sdp.tynecoast.ac.uk)
  - [fepdg.tynecoast.ac.uk](https://www.virustotal.com/gui/domain/fepdg.tynecoast.ac.uk)
  - [stvtcc-pms01.tynecoast.ac.uk](https://www.virustotal.com/gui/domain/stvtcc-pms01.tynecoast.ac.uk)
  - [ebsontrackprospect-live.tynecoast.ac.uk](https://www.virustotal.com/gui/domain/ebsontrackprospect-live.tynecoast.ac.uk)
  - [stvdmz-dns01.tynecoast.ac.uk](https://www.virustotal.com/gui/domain/stvdmz-dns01.tynecoast.ac.uk)
  - [proportal.tynecoast.ac.uk](https://www.virustotal.com/gui/domain/proportal.tynecoast.ac.uk)
  - [enterpriseenrollment.tynecoast.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.tynecoast.ac.uk)
  - [stvdmz-web01.tynecoast.ac.uk](https://www.virustotal.com/gui/domain/stvdmz-web01.tynecoast.ac.uk)
  - [proxy.tynecoast.ac.uk](https://www.virustotal.com/gui/domain/proxy.tynecoast.ac.uk)
  - [stvdmz-wap01.tynecoast.ac.uk](https://www.virustotal.com/gui/domain/stvdmz-wap01.tynecoast.ac.uk)
  - [rdg.tynecoast.ac.uk](https://www.virustotal.com/gui/domain/rdg.tynecoast.ac.uk)
  - [static.tynecoast.ac.uk](https://www.virustotal.com/gui/domain/static.tynecoast.ac.uk)
---
## Target (DOMAIN): [tynecoll.ac.uk](https://www.virustotal.com/gui/domain/tynecoll.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://tynecoll.ac.uk/](https://www.virustotal.com/gui/url/b0c7d94b0db100fa0bd791cddd3cf5417f1793778b5e9d229b6a77299fb7cb2b) *(Verdict: 0/71 malicious)*
---
## Target (DOMAIN): [tynemet.ac.uk](https://www.virustotal.com/gui/domain/tynemet.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://tynemet.ac.uk/](https://www.virustotal.com/gui/url/d77c234803f44c5cba0ef530bc0a846792cb1303e551802fb82d2f839baf51f4) *(Verdict: 0/92 malicious)*
  - [https://tynemet.ac.uk/](https://www.virustotal.com/gui/url/990103fe7161346f8c344e90b03215d00fef22ff4767b10a083cfbcf1c97e2f1) *(Verdict: 0/92 malicious)*
  - [https://tour.tynemet.ac.uk/](https://www.virustotal.com/gui/url/9538e01886ed7e5626b4bf0606ec51d7e874a92e32f9965fe3d8b2bb38dd524d) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [212.219.39.132](https://www.virustotal.com/gui/ip-address/212.219.39.132) *(Date: 2022-02-21)*
  - [212.219.143.207](https://www.virustotal.com/gui/ip-address/212.219.143.207) *(Date: 2019-11-20)*
  - [212.219.143.214](https://www.virustotal.com/gui/ip-address/212.219.143.214) *(Date: 2015-02-15)*
- **Subdomains**:
  - [tynemet.ac.uk](https://www.virustotal.com/gui/domain/tynemet.ac.uk)
  - [he19.tynemet.ac.uk](https://www.virustotal.com/gui/domain/he19.tynemet.ac.uk)
  - [tour.tynemet.ac.uk](https://www.virustotal.com/gui/domain/tour.tynemet.ac.uk)
  - [developer.tynemet.ac.uk](https://www.virustotal.com/gui/domain/developer.tynemet.ac.uk)
  - [sysaid.tynemet.ac.uk](https://www.virustotal.com/gui/domain/sysaid.tynemet.ac.uk)
  - [rds.tynemet.ac.uk](https://www.virustotal.com/gui/domain/rds.tynemet.ac.uk)
  - [nesa.tynemet.ac.uk](https://www.virustotal.com/gui/domain/nesa.tynemet.ac.uk)
  - [autodiscover.tynemet.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.tynemet.ac.uk)
  - [mail2.tynemet.ac.uk](https://www.virustotal.com/gui/domain/mail2.tynemet.ac.uk)
  - [moodle.tynemet.ac.uk](https://www.virustotal.com/gui/domain/moodle.tynemet.ac.uk)
  - [ns1.tynemet.ac.uk](https://www.virustotal.com/gui/domain/ns1.tynemet.ac.uk)
  - [accesshe.tynemet.ac.uk](https://www.virustotal.com/gui/domain/accesshe.tynemet.ac.uk)
  - [creativestudios.tynemet.ac.uk](https://www.virustotal.com/gui/domain/creativestudios.tynemet.ac.uk)
  - [destinations.tynemet.ac.uk](https://www.virustotal.com/gui/domain/destinations.tynemet.ac.uk)
  - [elearning.tynemet.ac.uk](https://www.virustotal.com/gui/domain/elearning.tynemet.ac.uk)
---