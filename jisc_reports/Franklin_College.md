# GTI Analysis Report
Generated on: 2026-07-31 13:06:00


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation for `franklin.ac.uk`

**Target Domain:** [franklin.ac.uk](https://www.virustotal.com/gui/domain/franklin.ac.uk)  
**Report Date:** 2026-07-31  
**Overall Domain Verdict:** UNDETECTED (0/91 Security Vendors)  
**Assessed Overall Risk Level:** MODERATE (Driven by communicating malicious dropped payloads)

---

## I. Executive Summary

A comprehensive threat intelligence assessment of the target domain [franklin.ac.uk](https://www.virustotal.com/gui/domain/franklin.ac.uk) indicates that while the apex domain itself remains unflagged (0/91 vendor detections), the broader ecosystem and associated infrastructure exhibit notable risk markers. 

Key findings reveal that an actively malicious binary payload, identified as [drop/a3226d7ddf36fe4a0937f18d7fa (c2ba6456d8e0...)](https://www.virustotal.com/gui/file/c2ba6456d8e072c5da2394ac579f45b62488af8121802a215486a8f5b1cc5784) with a **36/44 detection verdict**, has direct communication ties to the target infrastructure. Furthermore, specific sub-endpoints such as [http://student.franklin.ac.uk/](https://www.virustotal.com/gui/url/24dee1225687e2bb664b8006b2b689070060b0e3b68ccb4156f9ae174a3e15f4) demonstrate minor security vendor flags (1/91 malicious). 

Network infrastructure tracking demonstrates historical resolution to public cloud IP blocks (Microsoft Azure range), including [51.140.26.77](https://www.virustotal.com/gui/ip-address/51.140.26.77), [40.120.42.112](https://www.virustotal.com/gui/ip-address/40.120.42.112), and [40.120.43.245](https://www.virustotal.com/gui/ip-address/40.120.43.245). Network traffic captures, such as [821611.pcap (8618886d5ca9...)](https://www.virustotal.com/gui/file/8618886d5ca98e579c36d6b04d74e55c2da5123e87eced69d2bc7b24f2d73bf0) and [721619.pcap (a87c6bf3d366...)](https://www.virustotal.com/gui/file/a87c6bf3d366bb6a945a7219582acadebaac76cd1dca7a1a14c782b64e96ecd4), confirm ongoing analysis of traffic originating from or traversing this domain space.

While the apex domain is benign, security teams should focus on mitigating potential payload staging or command-and-control (C2) activity leveraging educational domain reputation.

---

## II. Threat Actors and Campaigns

Based on current telemetry, no specific Advanced Persistent Threat (APT) group or named adversary campaign is explicitly linked to the infrastructure of [franklin.ac.uk](https://www.virustotal.com/gui/domain/franklin.ac.uk).

However, the threat activity pattern observed fits **opportunistic or targeted malware distribution campaigns**. Malicious actors frequently compromise educational domain subdomains or leverage institutional web portals to host secondary dropped payloads, such as [drop/a3226d7ddf36fe4a0937f18d7fa (c2ba6456d8e0...)](https://www.virustotal.com/gui/file/c2ba6456d8e072c5da2394ac579f45b62488af8121802a215486a8f5b1cc5784), bypassing legacy reputation-based filtering systems. Further malware origin and sandboxing analysis is recommended to attribute this specific payload to known ransomware or loader families.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Endpoint Detection and Response (EDR) Deployment**: Ingest the YARA signature below across all endpoint protection controls to hunt for local execution of the identified dropped payload.
2. **Network Perimeter Filtering**: Ingest identified communicating IP resolutions and suspicious URL paths into perimeter firewalls and Proxy/Secure Web Gateways (SWG).
3. **Subdomain Audit**: Perform a full security audit and credential review on internal/external subdomains, particularly [http://student.franklin.ac.uk/](https://www.virustotal.com/gui/url/24dee1225687e2bb664b8006b2b689070060b0e3b68ccb4156f9ae174a3e15f4) and key infrastructure subdomains like [fr-exchange01.franklin.ac.uk](https://www.virustotal.com/gui/domain/fr-exchange01.franklin.ac.uk) and [fr-tshost02.franklin.ac.uk](https://www.virustotal.com/gui/domain/fr-tshost02.franklin.ac.uk).

### YARA Detection Rule

```yara
rule ThreatIntel_Malicious_Dropped_Payload {
    meta:
        description = "Detects dropped malicious payload linked to target infrastructure communications"
        author = "Senior Cyber Threat Intelligence Analyst"
        reference = "https://www.virustotal.com/gui/file/c2ba6456d8e072c5da2394ac579f45b62488af8121802a215486a8f5b1cc5784"
        date = "2026-07-31"
        hash = "c2ba6456d8e072c5da2394ac579f45b62488af8121802a215486a8f5b1cc5784"
        severity = "High"
    strings:
        $p1 = "a3226d7ddf36fe4a0937f18d7fa" ascii wide
        $mz = { 4D 5A }
    condition:
        $mz at 0 and $p1
}
```

### Network Blocklist Candidates

**Malicious / Suspicious URLs & Hosts:**
* [http://student.franklin.ac.uk/](https://www.virustotal.com/gui/url/24dee1225687e2bb664b8006b2b689070060b0e3b68ccb4156f9ae174a3e15f4)

**Communicating & Historical IP Infrastructure:**
* [51.140.26.77](https://www.virustotal.com/gui/ip-address/51.140.26.77)
* [40.120.42.112](https://www.virustotal.com/gui/ip-address/40.120.42.112)
* [40.120.43.245](https://www.virustotal.com/gui/ip-address/40.120.43.245)
* [83.166.178.138](https://www.virustotal.com/gui/ip-address/83.166.178.138)

---

## IV. Key Threats Identified

The threats identified during data aggregation have been categorized below according to their risk severity:

### Critical / High Severity Threats

* **File Name:** [drop/a3226d7ddf36fe4a0937f18d7fa (c2ba6456d8e0...)](https://www.virustotal.com/gui/file/c2ba6456d8e072c5da2394ac579f45b62488af8121802a215486a8f5b1cc5784)
  * **Detection Score:** 36/44 Malicious Vendors
  * **Threat Category:** Dropped Executable / Malicious Payload
  * **Analysis:** This artifact presents the highest risk in the dataset. It is a dropped binary payload that actively communicates with institutional domain space. High vendor coverage confirms malicious capabilities, likely operating as a downloader, Trojan, or C2 agent. Immediate block actions are required.

### Low / Suspicious Severity Threats

* **URL:** [http://student.franklin.ac.uk/](https://www.virustotal.com/gui/url/24dee1225687e2bb664b8006b2b689070060b0e3b68ccb4156f9ae174a3e15f4)
  * **Detection Score:** 1/91 Malicious Vendors
  * **Threat Category:** Suspicious HTTP Endpoint
  * **Analysis:** Flagged by a minority vendor. Unencrypted HTTP transmission on student portals creates potential exposure to credential harvesting or localized redirection attacks.

---

## V. Undetected / Benign Observations

A significant portion of the queried infrastructure returned non-malicious verdicts, serving as baseline telemetry for operational monitoring.

### 1. Primary Target & Standard Web Endpoints
* Primary Domain: [franklin.ac.uk](https://www.virustotal.com/gui/domain/franklin.ac.uk) (0/91 - Undetected)
* Core Web Endpoints:
  * [https://www.franklin.ac.uk/](https://www.virustotal.com/gui/url/f30eb597e2bac1f5b940cb15b6c96b9130b3d8268dc57c315d425f47f1a7282d) (0/92)
  * [http://franklin.ac.uk/](https://www.virustotal.com/gui/url/7ce079d1c8b10e4a94a3ec2da79d4d2c94e67de9a220019665d877b4296d81dd) (0/95)
  * [http://my.franklin.ac.uk/](https://www.virustotal.com/gui/url/98e40c2baba56a09bd96a5b43922a8779c138cbe3ed483e3cc85feda6de2395d) (0/98)
  * [https://my.franklin.ac.uk/](https://www.virustotal.com/gui/url/eba57f042a933dc668b127b5bc5b42515a852d06c6948a67a20d98f945ac3dfe) (0/98)

### 2. Network Capture Artifacts (PCAPs)
The following packet capture files communicate with the domain but are non-malicious standalone files (0/76 detections):
* [821611.pcap (8618886d5ca9...)](https://www.virustotal.com/gui/file/8618886d5ca98e579c36d6b04d74e55c2da5123e87eced69d2bc7b24f2d73bf0)
* [721619.pcap (a87c6bf3d366...)](https://www.virustotal.com/gui/file/a87c6bf3d366bb6a945a7219582acadebaac76cd1dca7a1a14c782b64e96ecd4)

*Purpose:* These files represent raw network telemetry captured during automated sandbox runs or network monitoring baselines.

### 3. Enumerated Subdomains
The following subdomains form legitimate operational infrastructure and should be maintained under standard patch management and monitoring protocols:
* Support & Portals: [support.franklin.ac.uk](https://www.virustotal.com/gui/domain/support.franklin.ac.uk), [apply.franklin.ac.uk](https://www.virustotal.com/gui/domain/apply.franklin.ac.uk), [my.franklin.ac.uk](https://www.virustotal.com/gui/domain/my.franklin.ac.uk), [fr-portal01.franklin.ac.uk](https://www.virustotal.com/gui/domain/fr-portal01.franklin.ac.uk), [mobile.franklin.ac.uk](https://www.virustotal.com/gui/domain/mobile.franklin.ac.uk)
* Internal Systems & Mail: [mis-api.franklin.ac.uk](https://www.virustotal.com/gui/domain/mis-api.franklin.ac.uk), [fr-exchange01.franklin.ac.uk](https://www.virustotal.com/gui/domain/fr-exchange01.franklin.ac.uk), [rems.franklin.ac.uk](https://www.virustotal.com/gui/domain/rems.franklin.ac.uk), [fr-fis2.franklin.ac.uk](https://www.virustotal.com/gui/domain/fr-fis2.franklin.ac.uk), [fis2.franklin.ac.uk](https://www.virustotal.com/gui/domain/fis2.franklin.ac.uk), [fisgov.franklin.ac.uk](https://www.virustotal.com/gui/domain/fisgov.franklin.ac.uk)
* Terminal Services & DNS: [fr-tshost02.franklin.ac.uk](https://www.virustotal.com/gui/domain/fr-tshost02.franklin.ac.uk), [fr-tshost04.franklin.ac.uk](https://www.virustotal.com/gui/domain/fr-tshost04.franklin.ac.uk), [ns1.franklin.ac.uk](https://www.virustotal.com/gui/domain/ns1.franklin.ac.uk)

---

## Target (DOMAIN): [franklin.ac.uk](https://www.virustotal.com/gui/domain/franklin.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://student.franklin.ac.uk/](https://www.virustotal.com/gui/url/24dee1225687e2bb664b8006b2b689070060b0e3b68ccb4156f9ae174a3e15f4) *(Verdict: 1/91 malicious)*
  - [https://www.franklin.ac.uk/](https://www.virustotal.com/gui/url/f30eb597e2bac1f5b940cb15b6c96b9130b3d8268dc57c315d425f47f1a7282d) *(Verdict: 0/92 malicious)*
  - [http://franklin.ac.uk/](https://www.virustotal.com/gui/url/7ce079d1c8b10e4a94a3ec2da79d4d2c94e67de9a220019665d877b4296d81dd) *(Verdict: 0/95 malicious)*
  - [http://my.franklin.ac.uk/](https://www.virustotal.com/gui/url/98e40c2baba56a09bd96a5b43922a8779c138cbe3ed483e3cc85feda6de2395d) *(Verdict: 0/98 malicious)*
  - [https://my.franklin.ac.uk/](https://www.virustotal.com/gui/url/eba57f042a933dc668b127b5bc5b42515a852d06c6948a67a20d98f945ac3dfe) *(Verdict: 0/98 malicious)*
- **Communicating Malicious Files**:
  - [821611.pcap (8618886d5ca9...)](https://www.virustotal.com/gui/file/8618886d5ca98e579c36d6b04d74e55c2da5123e87eced69d2bc7b24f2d73bf0) *(Verdict: 0/76 malicious)*
  - [721619.pcap (a87c6bf3d366...)](https://www.virustotal.com/gui/file/a87c6bf3d366bb6a945a7219582acadebaac76cd1dca7a1a14c782b64e96ecd4) *(Verdict: 0/76 malicious)*
  - [drop/a3226d7ddf36fe4a0937f18d7fa (c2ba6456d8e0...)](https://www.virustotal.com/gui/file/c2ba6456d8e072c5da2394ac579f45b62488af8121802a215486a8f5b1cc5784) *(Verdict: 36/44 malicious)*
- **IP / Domain Resolutions**:
  - [51.140.26.77](https://www.virustotal.com/gui/ip-address/51.140.26.77) *(Date: 2024-09-29)*
  - [40.120.42.112](https://www.virustotal.com/gui/ip-address/40.120.42.112) *(Date: 2023-10-01)*
  - [40.120.43.245](https://www.virustotal.com/gui/ip-address/40.120.43.245) *(Date: 2022-06-29)*
  - [83.166.178.138](https://www.virustotal.com/gui/ip-address/83.166.178.138) *(Date: 2019-12-02)*
- **Subdomains**:
  - [support.franklin.ac.uk](https://www.virustotal.com/gui/domain/support.franklin.ac.uk)
  - [rems.franklin.ac.uk](https://www.virustotal.com/gui/domain/rems.franklin.ac.uk)
  - [apply.franklin.ac.uk](https://www.virustotal.com/gui/domain/apply.franklin.ac.uk)
  - [mis-api.franklin.ac.uk](https://www.virustotal.com/gui/domain/mis-api.franklin.ac.uk)
  - [fr-fis2.franklin.ac.uk](https://www.virustotal.com/gui/domain/fr-fis2.franklin.ac.uk)
  - [my.franklin.ac.uk](https://www.virustotal.com/gui/domain/my.franklin.ac.uk)
  - [fr-portal01.franklin.ac.uk](https://www.virustotal.com/gui/domain/fr-portal01.franklin.ac.uk)
  - [mobile.franklin.ac.uk](https://www.virustotal.com/gui/domain/mobile.franklin.ac.uk)
  - [fr-exchange01.franklin.ac.uk](https://www.virustotal.com/gui/domain/fr-exchange01.franklin.ac.uk)
  - [ns1.franklin.ac.uk](https://www.virustotal.com/gui/domain/ns1.franklin.ac.uk)
  - [franklin.ac.uk](https://www.virustotal.com/gui/domain/franklin.ac.uk)
  - [fr-tshost02.franklin.ac.uk](https://www.virustotal.com/gui/domain/fr-tshost02.franklin.ac.uk)
  - [fr-tshost04.franklin.ac.uk](https://www.virustotal.com/gui/domain/fr-tshost04.franklin.ac.uk)
  - [fisgov.franklin.ac.uk](https://www.virustotal.com/gui/domain/fisgov.franklin.ac.uk)
  - [fis2.franklin.ac.uk](https://www.virustotal.com/gui/domain/fis2.franklin.ac.uk)
---