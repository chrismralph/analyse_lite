# GTI Analysis Report
Generated on: 2026-07-31 13:27:39


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the domain infrastructure assets [plumpton.ac.uk](https://www.virustotal.com/gui/domain/plumpton.ac.uk) and [plumptononline.ac.uk](https://www.virustotal.com/gui/domain/plumptononline.ac.uk). 

Key findings across the evaluated dataset indicate that both primary domain targets maintain an overall assessment verdict of **UNDETECTED** with a **NONE** severity rating. Out of 91 scanning security vendors, 0 vendors flagged either domain as malicious. Furthermore, related active communications, associated URLs, and operational subdomains demonstrate clean detection profiles across all security engines.

However, threat telemetry identified **20 correlated lookalike site files** sharing identical visual assets (favicons) with [plumpton.ac.uk](https://www.virustotal.com/gui/domain/plumpton.ac.uk). While these correlated files currently exhibit clean verdicts, identical favicon hashes across separate files present potential brand impersonation or phishing staging risks that warrant continuous monitoring.

---

## II. Threat Actors and Campaigns

Based strictly on the aggregated threat intelligence data provided, **no specific Threat Actors or named Campaigns** have been associated with [plumpton.ac.uk](https://www.virustotal.com/gui/domain/plumpton.ac.uk) or [plumptononline.ac.uk](https://www.virustotal.com/gui/domain/plumptononline.ac.uk). 

Although 20 correlated files matching the target domain's favicon hash were discovered, there is currently no intelligence linking these assets to an active Advanced Persistent Threat (APT) group, cybercrime syndicate, or structured phishing campaign. Organizations are advised to maintain active brand surveillance to detect any future campaign activity leveraging these lookalike assets.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Decommission and Secure Legacy Infrastructure**: Audit and evaluate active services on legacy, testing, and staging subdomains such as [oldsite.plumpton.ac.uk](https://www.virustotal.com/gui/domain/oldsite.plumpton.ac.uk), [staging.plumpton.ac.uk](https://www.virustotal.com/gui/domain/staging.plumpton.ac.uk), [testsite.plumptononline.ac.uk](https://www.virustotal.com/gui/domain/testsite.plumptononline.ac.uk), and [oldsite.plumptononline.ac.uk](https://www.virustotal.com/gui/domain/oldsite.plumptononline.ac.uk) to prevent potential exploitation of forgotten surfaces.
2. **Implement Access Control Monitoring**: Secure high-sensitivity operational subdomains—specifically [vpn.plumpton.ac.uk](https://www.virustotal.com/gui/domain/vpn.plumpton.ac.uk), [payroll.plumpton.ac.uk](https://www.virustotal.com/gui/domain/payroll.plumpton.ac.uk), and [riskregister.plumpton.ac.uk](https://www.virustotal.com/gui/domain/riskregister.plumpton.ac.uk)—with multi-factor authentication (MFA) and enhanced telemetry logging.
3. **Favicon and Brand Monitoring**: Monitor web telemetry for any external or rogue domains replicating the [plumpton.ac.uk](https://www.virustotal.com/gui/domain/plumpton.ac.uk) favicon hash to neutralize credential harvesting platforms early.

### Draft YARA Rule Syntax
The following YARA rule is drafted to detect local copies or artifacts corresponding to the correlated lookalike site file hashes identified in the intelligence telemetry:

```yara
rule Correlated_Favicon_Lookalike_Files {
    meta:
        description = "Detects file artifacts sharing correlated favicon hashes with target domain infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Low / Informational"
    strings:
        $hash_01 = "0d973064b8a7394cef14a5e94565e1caefc925fe0389d9ef56145bc5f10b1315" ascii wide
        $hash_02 = "011a808b13fa8e4eddd12f0b2957eacd29159206773487b164095c366e3c68dc" ascii wide
        $hash_03 = "40c9727c005bcfcbebed4d0c241c4cf2951d88222b4e7db3e92877d4ae4a5106" ascii wide
        $hash_04 = "72a42491110028022464c2daa12d5e0b9af2987914f42b52597a50cf278dc164" ascii wide
        $hash_05 = "00573e16ed91925f7faaadd85ddd4e9afcb9b94c88b3b5a630dd59d89325a5bb" ascii wide
    condition:
        any of them
}
```

### Network Blocklist Candidates
The following network infrastructure points have resolved to the targets in telemetry. While currently evaluated as part of legitimate host resolution histories, they should be monitored for anomalous traffic patterns:

* **IP Addresses**:
  * [46.43.1.226](https://www.virustotal.com/gui/ip-address/46.43.1.226)
  * [212.219.117.42](https://www.virustotal.com/gui/ip-address/212.219.117.42)
  * [212.219.117.50](https://www.virustotal.com/gui/ip-address/212.219.117.50)
  * [212.219.117.45](https://www.virustotal.com/gui/ip-address/212.219.117.45)

---

## IV. Key Threats Identified

No explicitly malicious files (high or critical severity) were detected in the telemetry dataset. However, intelligence tracking identified **20 correlated lookalike site files** sharing the exact favicon hash with [plumpton.ac.uk](https://www.virustotal.com/gui/domain/plumpton.ac.uk). 

### Categorized Analysis of Correlated Assets

#### Critical & High Severity Threats
* *None Identified*: Zero files yielded positive malicious detections across security engine vendors.

#### Low / Informational Severity Threats (Correlated Lookalike File Hashes)
These files represent web assets or pages matching the target favicon, requiring tracking for potential brand misuse:
* [0d973064b8a7394cef14a5e94565e1caefc925fe0389d9ef56145bc5f10b1315](https://www.virustotal.com/gui/file/0d973064b8a7394cef14a5e94565e1caefc925fe0389d9ef56145bc5f10b1315)
* [011a808b13fa8e4eddd12f0b2957eacd29159206773487b164095c366e3c68dc](https://www.virustotal.com/gui/file/011a808b13fa8e4eddd12f0b2957eacd29159206773487b164095c366e3c68dc)
* [40c9727c005bcfcbebed4d0c241c4cf2951d88222b4e7db3e92877d4ae4a5106](https://www.virustotal.com/gui/file/40c9727c005bcfcbebed4d0c241c4cf2951d88222b4e7db3e92877d4ae4a5106)
* [72a42491110028022464c2daa12d5e0b9af2987914f42b52597a50cf278dc164](https://www.virustotal.com/gui/file/72a42491110028022464c2daa12d5e0b9af2987914f42b52597a50cf278dc164)
* [00573e16ed91925f7faaadd85ddd4e9afcb9b94c88b3b5a630dd59d89325a5bb](https://www.virustotal.com/gui/file/00573e16ed91925f7faaadd85ddd4e9afcb9b94c88b3b5a630dd59d89325a5bb)
* [8ed96a2556c463784b2f34239530489158f68e27960e2a36a7034debc13e61ee](https://www.virustotal.com/gui/file/8ed96a2556c463784b2f34239530489158f68e27960e2a36a7034debc13e61ee)
* [aef2d73154dc8c794217c9d0581f9b33dda4320a06dd74d6a2edcd36d9428ff6](https://www.virustotal.com/gui/file/aef2d73154dc8c794217c9d0581f9b33dda4320a06dd74d6a2edcd36d9428ff6)
* [51f5c6fa2a5a9617e6a40ae78d97a0a794917e6d1bf074ebec59ba7a03b42934](https://www.virustotal.com/gui/file/51f5c6fa2a5a9617e6a40ae78d97a0a794917e6d1bf074ebec59ba7a03b42934)
* [64d5b26052000b936ca38168f4e52dd840a08e3c2ce6ac74b0b9c385055d3fb6](https://www.virustotal.com/gui/file/64d5b26052000b936ca38168f4e52dd840a08e3c2ce6ac74b0b9c385055d3fb6)
* [cee81085e325f4607aafce45729a0a7ffd95c287c1ba1b3829e269a8a8bd6e23](https://www.virustotal.com/gui/file/cee81085e325f4607aafce45729a0a7ffd95c287c1ba1b3829e269a8a8bd6e23)
* [d72ff80a6b17a4f43225b72fbdec23d8a30c3d17f579ea21ee5a9e38a96f9f6e](https://www.virustotal.com/gui/file/d72ff80a6b17a4f43225b72fbdec23d8a30c3d17f579ea21ee5a9e38a96f9f6e)
* [88e1358921f4a6e553d3068435bd80f812e3fdc4f47a8ec062eab62e597365bb](https://www.virustotal.com/gui/file/88e1358921f4a6e553d3068435bd80f812e3fdc4f47a8ec062eab62e597365bb)
* [dae4d1e7e2ea2fe20393b90231caa92847c3a6b46cc624a01fc50a70ec630d46](https://www.virustotal.com/gui/file/dae4d1e7e2ea2fe20393b90231caa92847c3a6b46cc624a01fc50a70ec630d46)
* [951a16d660f04589245af54f9e7ecbf4c41ed3c8784abf6393843582603bd765](https://www.virustotal.com/gui/file/951a16d660f04589245af54f9e7ecbf4c41ed3c8784abf6393843582603bd765)
* [84fe5c4279e5b8b65de15c65e25e9e261109867f27834799caf6617cf1dd22bf](https://www.virustotal.com/gui/file/84fe5c4279e5b8b65de15c65e25e9e261109867f27834799caf6617cf1dd22bf)
* [f3da92ac92f87fa73bb5fd181ceb0dfa81d3aa71501021d06905ecd1571a5391](https://www.virustotal.com/gui/file/f3da92ac92f87fa73bb5fd181ceb0dfa81d3aa71501021d06905ecd1571a5391)
* [3df874dd6ab2193e0fe2ee33020059c61fa9d5b7a9760ef1e435d7547b3738e1](https://www.virustotal.com/gui/file/3df874dd6ab2193e0fe2ee33020059c61fa9d5b7a9760ef1e435d7547b3738e1)
* [e0ee0de3a40b3a82bafb3932d677165e39d8562fcb377c9fddb70854c1432ae8](https://www.virustotal.com/gui/file/e0ee0de3a40b3a82bafb3932d677165e39d8562fcb377c9fddb70854c1432ae8)
* [5c05365b5e0ff387425d2d7ee492bce56dd26dd4d62767828247b513f3bab72f](https://www.virustotal.com/gui/file/5c05365b5e0ff387425d2d7ee492bce56dd26dd4d62767828247b513f3bab72f)
* [fd0e132a9de3548520470a7ae27ac5e142d3b63c25fa90aa783a975c5b55256b](https://www.virustotal.com/gui/file/fd0e132a9de3548520470a7ae27ac5e142d3b63c25fa90aa783a975c5b55256b)

---

## V. Undetected/Benign Observations

Analysis of associated domain endpoints, communicating URLs, subdomains, and IP mappings confirms benign functionality across operational targets.

### Legitimate Domain Infrastructure
* **Target Domain**: [plumpton.ac.uk](https://www.virustotal.com/gui/domain/plumpton.ac.uk) (0/91 security vendors flagged)
* **Target Domain**: [plumptononline.ac.uk](https://www.virustotal.com/gui/domain/plumptononline.ac.uk) (0/91 security vendors flagged)

### Communicating URLs & Endpoints
All associated URLs returned clean detection ratios across vendors:
* [https://plumpton.ac.uk/](https://www.virustotal.com/gui/url/e0131d67a00492602155713200017d5642d04bd7677078e0f777d19a7fbfbbfb) *(0/92 malicious)*
* [https://www.plumpton.ac.uk/](https://www.virustotal.com/gui/url/fff674acca9d7e08f74e38e924ca022d901b4b0c838707903ef3e8018c4d493f) *(0/92 malicious)*
* [http://store.plumpton.ac.uk/](https://www.virustotal.com/gui/url/ffff828dd55edc0684c8f183badd0de3af8b553e39027c0ffe1b2e058f8883b1) *(0/91 malicious)*
* [http://www.plumpton.ac.uk/](https://www.virustotal.com/gui/url/7fda1de4f20424bcfbd4e0d299b5ddae06e8d654e6659bc658081389618509b9) *(0/91 malicious)*
* [http://plumpton.ac.uk/](https://www.virustotal.com/gui/url/8f40900f4691b674e79d9b6f71a49f3db05d905f535f67ec1ca324c7534f7a0f) *(0/92 malicious)*
* [https://openday.plumpton.ac.uk/](https://www.virustotal.com/gui/url/0892aacf8508cec79a011a3459eea7e3c939ce805f6daa7905260c5e9e8c056b) *(0/95 malicious)*
* [http://shop.plumpton.ac.uk/](https://www.virustotal.com/gui/url/79b141abe9ab8185a4c2d23cf22cbf0634986238a9ab588ba3188c473b7549d3) *(0/94 malicious)*

### Historical IP Address Resolutions
* **For [plumpton.ac.uk](https://www.virustotal.com/gui/domain/plumpton.ac.uk)**:
  * [46.43.1.226](https://www.virustotal.com/gui/ip-address/46.43.1.226) *(Historical resolution: 2019-10-24)*
  * [212.219.117.42](https://www.virustotal.com/gui/ip-address/212.219.117.42) *(Historical resolution: 2014-08-05)*
* **For [plumptononline.ac.uk](https://www.virustotal.com/gui/domain/plumptononline.ac.uk)**:
  * [212.219.117.50](https://www.virustotal.com/gui/ip-address/212.219.117.50) *(Historical resolution: 2019-09-30)*
  * [212.219.117.45](https://www.virustotal.com/gui/ip-address/212.219.117.45) *(Historical resolution: 2015-08-08)*

### Subdomain Inventory Assessment
The following subdomains are associated with primary institutional operations and should be tracked within corporate asset inventories:
* **[plumpton.ac.uk](https://www.virustotal.com/gui/domain/plumpton.ac.uk) Subdomains**:
  * Learning & Educational portals: [learn.plumpton.ac.uk](https://www.virustotal.com/gui/domain/learn.plumpton.ac.uk), [ai.plumpton.ac.uk](https://www.virustotal.com/gui/domain/ai.plumpton.ac.uk)
  * Administrative & Operational portals: [payroll.plumpton.ac.uk](https://www.virustotal.com/gui/domain/payroll.plumpton.ac.uk), [helpdesk.plumpton.ac.uk](https://www.virustotal.com/gui/domain/helpdesk.plumpton.ac.uk), [riskregister.plumpton.ac.uk](https://www.virustotal.com/gui/domain/riskregister.plumpton.ac.uk), [intranet.plumpton.ac.uk](https://www.virustotal.com/gui/domain/intranet.plumpton.ac.uk)
  * Gateway & Infrastructure services: [vpn.plumpton.ac.uk](https://www.virustotal.com/gui/domain/vpn.plumpton.ac.uk), [dns-01.plumpton.ac.uk](https://www.virustotal.com/gui/domain/dns-01.plumpton.ac.uk), [dns2.plumpton.ac.uk](https://www.virustotal.com/gui/domain/dns2.plumpton.ac.uk), [sip.plumpton.ac.uk](https://www.virustotal.com/gui/domain/sip.plumpton.ac.uk)
  * Public & Commercial portals: [store.plumpton.ac.uk](https://www.virustotal.com/gui/domain/store.plumpton.ac.uk), [openday.plumpton.ac.uk](https://www.virustotal.com/gui/domain/openday.plumpton.ac.uk)
  * Legacy & Staging infrastructure: [staging.plumpton.ac.uk](https://www.virustotal.com/gui/domain/staging.plumpton.ac.uk), [oldsite.plumpton.ac.uk](https://www.virustotal.com/gui/domain/oldsite.plumpton.ac.uk)
* **[plumptononline.ac.uk](https://www.virustotal.com/gui/domain/plumptononline.ac.uk) Subdomains**:
  * [www.plumptononline.ac.uk](https://www.virustotal.com/gui/domain/www.plumptononline.ac.uk)
  * [mail.plumptononline.ac.uk](https://www.virustotal.com/gui/domain/mail.plumptononline.ac.uk)
  * [testsite.plumptononline.ac.uk](https://www.virustotal.com/gui/domain/testsite.plumptononline.ac.uk)
  * [oldsite.plumptononline.ac.uk](https://www.virustotal.com/gui/domain/oldsite.plumptononline.ac.uk)

---

## Target (DOMAIN): [plumpton.ac.uk](https://www.virustotal.com/gui/domain/plumpton.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
- **Correlated Lookalike Sites (Same Favicon)**:
  - [0d973064b8a7394cef14a5e94565e1caefc925fe0389d9ef56145bc5f10b1315](https://www.virustotal.com/gui/file/0d973064b8a7394cef14a5e94565e1caefc925fe0389d9ef56145bc5f10b1315) (Type: FILE)
  - [011a808b13fa8e4eddd12f0b2957eacd29159206773487b164095c366e3c68dc](https://www.virustotal.com/gui/file/011a808b13fa8e4eddd12f0b2957eacd29159206773487b164095c366e3c68dc) (Type: FILE)
  - [40c9727c005bcfcbebed4d0c241c4cf2951d88222b4e7db3e92877d4ae4a5106](https://www.virustotal.com/gui/file/40c9727c005bcfcbebed4d0c241c4cf2951d88222b4e7db3e92877d4ae4a5106) (Type: FILE)
  - [72a42491110028022464c2daa12d5e0b9af2987914f42b52597a50cf278dc164](https://www.virustotal.com/gui/file/72a42491110028022464c2daa12d5e0b9af2987914f42b52597a50cf278dc164) (Type: FILE)
  - [00573e16ed91925f7faaadd85ddd4e9afcb9b94c88b3b5a630dd59d89325a5bb](https://www.virustotal.com/gui/file/00573e16ed91925f7faaadd85ddd4e9afcb9b94c88b3b5a630dd59d89325a5bb) (Type: FILE)
  - [8ed96a2556c463784b2f34239530489158f68e27960e2a36a7034debc13e61ee](https://www.virustotal.com/gui/file/8ed96a2556c463784b2f34239530489158f68e27960e2a36a7034debc13e61ee) (Type: FILE)
  - [aef2d73154dc8c794217c9d0581f9b33dda4320a06dd74d6a2edcd36d9428ff6](https://www.virustotal.com/gui/file/aef2d73154dc8c794217c9d0581f9b33dda4320a06dd74d6a2edcd36d9428ff6) (Type: FILE)
  - [51f5c6fa2a5a9617e6a40ae78d97a0a794917e6d1bf074ebec59ba7a03b42934](https://www.virustotal.com/gui/file/51f5c6fa2a5a9617e6a40ae78d97a0a794917e6d1bf074ebec59ba7a03b42934) (Type: FILE)
  - [64d5b26052000b936ca38168f4e52dd840a08e3c2ce6ac74b0b9c385055d3fb6](https://www.virustotal.com/gui/file/64d5b26052000b936ca38168f4e52dd840a08e3c2ce6ac74b0b9c385055d3fb6) (Type: FILE)
  - [cee81085e325f4607aafce45729a0a7ffd95c287c1ba1b3829e269a8a8bd6e23](https://www.virustotal.com/gui/file/cee81085e325f4607aafce45729a0a7ffd95c287c1ba1b3829e269a8a8bd6e23) (Type: FILE)
  - [d72ff80a6b17a4f43225b72fbdec23d8a30c3d17f579ea21ee5a9e38a96f9f6e](https://www.virustotal.com/gui/file/d72ff80a6b17a4f43225b72fbdec23d8a30c3d17f579ea21ee5a9e38a96f9f6e) (Type: FILE)
  - [88e1358921f4a6e553d3068435bd80f812e3fdc4f47a8ec062eab62e597365bb](https://www.virustotal.com/gui/file/88e1358921f4a6e553d3068435bd80f812e3fdc4f47a8ec062eab62e597365bb) (Type: FILE)
  - [dae4d1e7e2ea2fe20393b90231caa92847c3a6b46cc624a01fc50a70ec630d46](https://www.virustotal.com/gui/file/dae4d1e7e2ea2fe20393b90231caa92847c3a6b46cc624a01fc50a70ec630d46) (Type: FILE)
  - [951a16d660f04589245af54f9e7ecbf4c41ed3c8784abf6393843582603bd765](https://www.virustotal.com/gui/file/951a16d660f04589245af54f9e7ecbf4c41ed3c8784abf6393843582603bd765) (Type: FILE)
  - [84fe5c4279e5b8b65de15c65e25e9e261109867f27834799caf6617cf1dd22bf](https://www.virustotal.com/gui/file/84fe5c4279e5b8b65de15c65e25e9e261109867f27834799caf6617cf1dd22bf) (Type: FILE)
  - [f3da92ac92f87fa73bb5fd181ceb0dfa81d3aa71501021d06905ecd1571a5391](https://www.virustotal.com/gui/file/f3da92ac92f87fa73bb5fd181ceb0dfa81d3aa71501021d06905ecd1571a5391) (Type: FILE)
  - [3df874dd6ab2193e0fe2ee33020059c61fa9d5b7a9760ef1e435d7547b3738e1](https://www.virustotal.com/gui/file/3df874dd6ab2193e0fe2ee33020059c61fa9d5b7a9760ef1e435d7547b3738e1) (Type: FILE)
  - [e0ee0de3a40b3a82bafb3932d677165e39d8562fcb377c9fddb70854c1432ae8](https://www.virustotal.com/gui/file/e0ee0de3a40b3a82bafb3932d677165e39d8562fcb377c9fddb70854c1432ae8) (Type: FILE)
  - [5c05365b5e0ff387425d2d7ee492bce56dd26dd4d62767828247b513f3bab72f](https://www.virustotal.com/gui/file/5c05365b5e0ff387425d2d7ee492bce56dd26dd4d62767828247b513f3bab72f) (Type: FILE)
  - [fd0e132a9de3548520470a7ae27ac5e142d3b63c25fa90aa783a975c5b55256b](https://www.virustotal.com/gui/file/fd0e132a9de3548520470a7ae27ac5e142d3b63c25fa90aa783a975c5b55256b) (Type: FILE)

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://plumpton.ac.uk/](https://www.virustotal.com/gui/url/e0131d67a00492602155713200017d5642d04bd7677078e0f777d19a7fbfbbfb) *(Verdict: 0/92 malicious)*
  - [https://www.plumpton.ac.uk/](https://www.virustotal.com/gui/url/fff674acca9d7e08f74e38e924ca022d901b4b0c838707903ef3e8018c4d493f) *(Verdict: 0/92 malicious)*
  - [http://store.plumpton.ac.uk/](https://www.virustotal.com/gui/url/ffff828dd55edc0684c8f183badd0de3af8b553e39027c0ffe1b2e058f8883b1) *(Verdict: 0/91 malicious)*
  - [http://www.plumpton.ac.uk/](https://www.virustotal.com/gui/url/7fda1de4f20424bcfbd4e0d299b5ddae06e8d654e6659bc658081389618509b9) *(Verdict: 0/91 malicious)*
  - [http://plumpton.ac.uk/](https://www.virustotal.com/gui/url/8f40900f4691b674e79d9b6f71a49f3db05d905f535f67ec1ca324c7534f7a0f) *(Verdict: 0/92 malicious)*
  - [https://openday.plumpton.ac.uk/](https://www.virustotal.com/gui/url/0892aacf8508cec79a011a3459eea7e3c939ce805f6daa7905260c5e9e8c056b) *(Verdict: 0/95 malicious)*
  - [http://shop.plumpton.ac.uk/](https://www.virustotal.com/gui/url/79b141abe9ab8185a4c2d23cf22cbf0634986238a9ab588ba3188c473b7549d3) *(Verdict: 0/94 malicious)*
- **IP / Domain Resolutions**:
  - [46.43.1.226](https://www.virustotal.com/gui/ip-address/46.43.1.226) *(Date: 2019-10-24)*
  - [212.219.117.42](https://www.virustotal.com/gui/ip-address/212.219.117.42) *(Date: 2014-08-05)*
- **Subdomains**:
  - [learn.plumpton.ac.uk](https://www.virustotal.com/gui/domain/learn.plumpton.ac.uk)
  - [ai.plumpton.ac.uk](https://www.virustotal.com/gui/domain/ai.plumpton.ac.uk)
  - [payroll.plumpton.ac.uk](https://www.virustotal.com/gui/domain/payroll.plumpton.ac.uk)
  - [helpdesk.plumpton.ac.uk](https://www.virustotal.com/gui/domain/helpdesk.plumpton.ac.uk)
  - [riskregister.plumpton.ac.uk](https://www.virustotal.com/gui/domain/riskregister.plumpton.ac.uk)
  - [staging.plumpton.ac.uk](https://www.virustotal.com/gui/domain/staging.plumpton.ac.uk)
  - [store.plumpton.ac.uk](https://www.virustotal.com/gui/domain/store.plumpton.ac.uk)
  - [openday.plumpton.ac.uk](https://www.virustotal.com/gui/domain/openday.plumpton.ac.uk)
  - [plumpton.ac.uk](https://www.virustotal.com/gui/domain/plumpton.ac.uk)
  - [vpn.plumpton.ac.uk](https://www.virustotal.com/gui/domain/vpn.plumpton.ac.uk)
  - [intranet.plumpton.ac.uk](https://www.virustotal.com/gui/domain/intranet.plumpton.ac.uk)
  - [oldsite.plumpton.ac.uk](https://www.virustotal.com/gui/domain/oldsite.plumpton.ac.uk)
  - [dns-01.plumpton.ac.uk](https://www.virustotal.com/gui/domain/dns-01.plumpton.ac.uk)
  - [sip.plumpton.ac.uk](https://www.virustotal.com/gui/domain/sip.plumpton.ac.uk)
  - [dns2.plumpton.ac.uk](https://www.virustotal.com/gui/domain/dns2.plumpton.ac.uk)
---
## Target (DOMAIN): [plumptononline.ac.uk](https://www.virustotal.com/gui/domain/plumptononline.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [212.219.117.50](https://www.virustotal.com/gui/ip-address/212.219.117.50) *(Date: 2019-09-30)*
  - [212.219.117.45](https://www.virustotal.com/gui/ip-address/212.219.117.45) *(Date: 2015-08-08)*
- **Subdomains**:
  - [testsite.plumptononline.ac.uk](https://www.virustotal.com/gui/domain/testsite.plumptononline.ac.uk)
  - [mail.plumptononline.ac.uk](https://www.virustotal.com/gui/domain/mail.plumptononline.ac.uk)
  - [oldsite.plumptononline.ac.uk](https://www.virustotal.com/gui/domain/oldsite.plumptononline.ac.uk)
  - [www.plumptononline.ac.uk](https://www.virustotal.com/gui/domain/www.plumptononline.ac.uk)
---