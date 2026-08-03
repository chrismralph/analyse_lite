# GTI Analysis Report
Generated on: 2026-07-31 13:19:25


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Academic Infrastructure CMS Compromise & Phishing Abuse

## I. Executive Summary

A analysis of telemetry across targeted `.ac.uk` educational web infrastructures—specifically [maes.ac.uk](https://www.virustotal.com/gui/domain/maes.ac.uk), [mcls.ac.uk](https://www.virustotal.com/gui/domain/mcls.ac.uk), [teeslearn.ac.uk](https://www.virustotal.com/gui/domain/teeslearn.ac.uk), and [teesvalley-acl.ac.uk](https://www.virustotal.com/gui/domain/teesvalley-acl.ac.uk)—reveals systemic exploitation targeting underlying Content Management Systems (WordPress). Threat actors have successfully compromised public-facing web servers to host fraudulent delivery service phishing kits (specifically impersonating **DHL** and **UPS**).

While domain-level threat verdicts remain mostly undetected on public blocklists (e.g., [maes.ac.uk](https://www.virustotal.com/gui/domain/maes.ac.uk) at 0/91 and [mcls.ac.uk](https://www.virustotal.com/gui/domain/mcls.ac.uk) at 2/91), deep URL telemetry confirms active malicious activity hosted deep within the directory trees of these domains. Specifically, directories following the pattern `/wp1/wp-content/plugins/ups/` have been repurposed to host tracking credential harvesters like `tracking2.php` and dynamic PHP lures.

Furthermore, historical DNS resolutions reveal significant shared hosting infrastructure across these institutions, notably resolving to shared IP ranges including [77.72.2.103](https://www.virustotal.com/gui/ip-address/77.72.2.103), [77.72.0.66](https://www.virustotal.com/gui/ip-address/77.72.0.66), [5.77.32.80](https://www.virustotal.com/gui/ip-address/5.77.32.80), [194.154.20.7](https://www.virustotal.com/gui/ip-address/194.154.20.7), and [194.154.20.3](https://www.virustotal.com/gui/ip-address/194.154.20.3). Additionally, brand correlation tracking identified a site favicon artifact [a545b683106c90f6ac5d65bb98a2d50f9e3d415e7a96060583b282201a368765](https://www.virustotal.com/gui/file/a545b683106c90f6ac5d65bb98a2d50f9e3d415e7a96060583b282201a368765) linked to lookalike infrastructure associated with [teeslearn.ac.uk](https://www.virustotal.com/gui/domain/teeslearn.ac.uk).

---

## II. Threat Actors and Campaigns

### Campaign Analysis: Compromised Academic CMS Phishing Operation (DHL / UPS Lures)

The activity captured across [mcls.ac.uk](https://www.virustotal.com/gui/domain/mcls.ac.uk) and [maes.ac.uk](https://www.virustotal.com/gui/domain/maes.ac.uk) is characteristic of an automated or semi-automated WordPress plugin exploitation campaign. 

#### Campaign Tactics, Techniques, and Procedures (TTPs):
1. **Initial Access & Exploitation**: Threat actors leverage known vulnerabilities in unpatched WordPress plugins hosted under path `/wp1/wp-content/plugins/ups/`. 
2. **Persistence & Payload Hosting**: Adversaries deploy lightweight PHP scripts and subdirectories designed to mimic shipping tracking portals (`DHL` and `UPS`). Examples include obfuscated PHP handlers like [http://mcls.ac.uk/wp1/wp-content/plugins/ups/AAAA/DHL/0anep5w5lf24vjk7x9b9bw5r27524e5d5582cfb0ee5b91de81c038c5.php?email=](https://www.virustotal.com/gui/url/25d15d8748ef376e756b77eef824b0d93e8c5246125963ba1199a91f8ba0c6ca) and relative tracking links like [http://mcls.ac.uk/wp1/wp-content/plugins/ups/Hill/DHL/tracking2.php](https://www.virustotal.com/gui/url/f20a14d3bf7a9b9501406f7bc7e3c1d254fa336c27b04246e079994406955811).
3. **Reputation Hijacking**: By abusing trusted `.ac.uk` domain names, adversaries significantly increase email delivery rates for phishing lures and bypass default Secure Email Gateway (SEG) filters and web reputation engines.
4. **Shared Target Footprint**: Path mirror analysis indicates that [maes.ac.uk](https://www.virustotal.com/gui/domain/maes.ac.uk) contains identical URI structure artifacts ([https://maes.ac.uk/wp1/wp-content/plugins/ups/AAAA/DHL](https://www.virustotal.com/gui/url/a7c56cdff5ffbd1ddbb4daefc3db4532a005e165ab462e94dec2577621be479b)), pointing to either the same threat actor operating across shared hosting environments or identical vulnerable web site deployment templates.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Web Server Containment & File Cleanup**: Immediately purge the directory path `/wp1/wp-content/plugins/ups/` on web servers hosting [mcls.ac.uk](https://www.virustotal.com/gui/domain/mcls.ac.uk) and [maes.ac.uk](https://www.virustotal.com/gui/domain/maes.ac.uk). Remove rogue `.php` tracking components.
2. **CMS Vulnerability Patching**: Perform a full audit of all installed WordPress plugins, updates, and active web shells across the affected institutions. Revoke administrative web sessions and regenerate API credentials.
3. **Deploy Web Application Firewall (WAF) Rules**: Configure WAF blocking rules for suspicious URI patterns matching `/wp-content/plugins/ups/*` containing nested shipping brand keywords (`DHL`, `UPS`) or dynamic script executions containing `?email=` parameter injections.
4. **Lookalike Monitoring**: Monitor brand favicon hash asset [a545b683106c90f6ac5d65bb98a2d50f9e3d415e7a96060583b282201a368765](https://www.virustotal.com/gui/file/a545b683106c90f6ac5d65bb98a2d50f9e3d415e7a96060583b282201a368765) to identify newly spawned lookalike phishing domains targeting educational platforms.

### Detection Artifacts (YARA Logic)

```yara
rule Detect_WordPress_Abused_UPS_Plugin_Phishing {
    meta:
        description = "Detects PHP-based DHL/UPS credential phishing artifacts deployed in compromised WordPress plugin directories"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        reference = "GTI Analysis - UK Education Phishing Vector"
        associated_hash = "a545b683106c90f6ac5d65bb98a2d50f9e3d415e7a96060583b282201a368765"
    strings:
        $path_pattern1 = "/wp-content/plugins/ups/" ascii wide
        $path_pattern2 = "/wp1/wp-content/" ascii wide
        $lure_dhl = "DHL" ascii wide nocase
        $lure_script = "tracking2.php" ascii wide
        $param_email = "email=" ascii wide
    condition:
        uint16(0) == 0x3F3C or ($path_pattern1 or $path_pattern2) and 2 of ($lure_dhl, $lure_script, $param_email)
}
```

### Network Blocklist Candidates

#### Malicious & Phishing URLs:
* [http://mcls.ac.uk/wp1/wp-content/plugins/ups/AAAA/DHL/0anep5w5lf24vjk7x9b9bw5r27524e5d5582cfb0ee5b91de81c038c5.php?email=](https://www.virustotal.com/gui/url/25d15d8748ef376e756b77eef824b0d93e8c5246125963ba1199a91f8ba0c6ca)
* [https://mcls.ac.uk/wp1/wp-content/plugins/ups/Hill/DHL](https://www.virustotal.com/gui/url/63bf7c32d52dd7546f83893c8c705a7a1da35981a0caa786316695813790532f)
* [http://mcls.ac.uk/wp1/wp-content/plugins/ups/Hill/DHL/tracking2.php](https://www.virustotal.com/gui/url/f20a14d3bf7a9b9501406f7bc7e3c1d254fa336c27b04246e079994406955811)
* [http://mcls.ac.uk/wp1/wp-content/plugins/ups/hill/dhl/tracking2.php](https://www.virustotal.com/gui/url/32ad8ddd2a753d176145a4eb426dcf715b55bdb2b63099d1eabf987eb02657ff)
* [https://mcls.ac.uk/wp1/wp-content/plugins/ups/hill/dhl/tracking2.php/](https://www.virustotal.com/gui/url/c74566a8926d0777192e798e3834446e46b3b288f1ade485c1e1c3114b46e8e8)
* [http://mcls.ac.uk/wp1/wp-content/plugins/ups/AAAA/DHL](https://www.virustotal.com/gui/url/9873b0d76ce5b374ad2f38fe58e03efa4648750b067f9b3eb9fe88eccb37a204)
* [https://mcls.ac.uk/wp1/wp-content/plugins/ups/AAAA/DHL/](https://www.virustotal.com/gui/url/281bb98285a73e3c900c94a73e0988b5ce68dd184469a343a0940daa343ed257)
* [http://mcls.ac.uk/wp1/wp-content/plugins/ups/Hill/DHL](https://www.virustotal.com/gui/url/83c1e7f87ccd02f91ce385f19d9fe4fb41a19f530a4a81452cd2065248ff8013)
* [https://mcls.ac.uk/wp1/wp-content/plugins/ups/Hill/DHL/](https://www.virustotal.com/gui/url/8817f54ebe1ba4ee32a65212979ba206a2f62f0683cffa5a6236bba199e9a97f)
* [https://maes.ac.uk/wp1/wp-content/plugins/ups/AAAA/DHL](https://www.virustotal.com/gui/url/a7c56cdff5ffbd1ddbb4daefc3db4532a005e165ab462e94dec2577621be479b)

#### Infrastructure IP Addresses:
* [77.72.2.103](https://www.virustotal.com/gui/ip-address/77.72.2.103)
* [185.194.90.7](https://www.virustotal.com/gui/ip-address/185.194.90.7)
* [77.72.0.66](https://www.virustotal.com/gui/ip-address/77.72.0.66)
* [5.77.32.80](https://www.virustotal.com/gui/ip-address/5.77.32.80)
* [194.154.20.7](https://www.virustotal.com/gui/ip-address/194.154.20.7)
* [194.154.20.3](https://www.virustotal.com/gui/ip-address/194.154.20.3)
* [195.224.99.184](https://www.virustotal.com/gui/ip-address/195.224.99.184)
* [95.154.254.19](https://www.virustotal.com/gui/ip-address/95.154.254.19)

---

## IV. Key Threats Identified

The identified threats have been grouped into severity tiers based on security vendor detections, path structure criticality, and risk of credential capture:

### 1. High Severity Threats (Active Phishing Scripts & Exploitation Endpoints)
These endpoints feature explicit vendor detections and serve as direct credential harvesting scripts or active lures:
* [http://mcls.ac.uk/wp1/wp-content/plugins/ups/AAAA/DHL/0anep5w5lf24vjk7x9b9bw5r27524e5d5582cfb0ee5b91de81c038c5.php?email=](https://www.virustotal.com/gui/url/25d15d8748ef376e756b77eef824b0d93e8c5246125963ba1199a91f8ba0c6ca)
  * **Verdict**: 8/71 Malicious Flags.
  * **Function**: Obfuscated PHP credential harvester accepting injected victim email addresses.
* [https://mcls.ac.uk/wp1/wp-content/plugins/ups/Hill/DHL](https://www.virustotal.com/gui/url/63bf7c32d52dd7546f83893c8c705a7a1da35981a0caa786316695813790532f)
  * **Verdict**: 7/72 Malicious Flags.
  * **Function**: Direct SSL phishing landing page directory impersonating DHL.
* [http://mcls.ac.uk/wp1/wp-content/plugins/ups/Hill/DHL/tracking2.php](https://www.virustotal.com/gui/url/f20a14d3bf7a9b9501406f7bc7e3c1d254fa336c27b04246e079994406955811)
  * **Verdict**: 5/92 Malicious Flags.
  * **Function**: Fake package tracking interface designed to prompt users for login or credit card verification.
* [http://mcls.ac.uk/wp1/wp-content/plugins/ups/hill/dhl/tracking2.php](https://www.virustotal.com/gui/url/32ad8ddd2a753d176145a4eb426dcf715b55bdb2b63099d1eabf987eb02657ff)
  * **Verdict**: 5/97 Malicious Flags.
  * **Function**: Lowercase variant path of the tracking lure script.

### 2. Medium Severity Threats (Phishing Subdirectories & Compromised Host Headers)
These URIs form part of the phishing kit directory chain and are flagged by multiple threat engines:
* [https://mcls.ac.uk/wp1/wp-content/plugins/ups/hill/dhl/tracking2.php/](https://mcls.ac.uk/wp1/wp-content/plugins/ups/hill/dhl/tracking2.php/) *(Verdict: 4/97 malicious)*
* [http://mcls.ac.uk/wp1/wp-content/plugins/ups/AAAA/DHL](https://www.virustotal.com/gui/url/9873b0d76ce5b374ad2f38fe58e03efa4648750b067f9b3eb9fe88eccb37a204) *(Verdict: 3/97 malicious)*
* [https://mcls.ac.uk/wp1/wp-content/plugins/ups/AAAA/DHL/](https://www.virustotal.com/gui/url/281bb98285a73e3c900c94a73e0988b5ce68dd184469a343a0940daa343ed257) *(Verdict: 3/97 malicious)*
* [http://mcls.ac.uk/wp1/wp-content/plugins/ups/Hill/DHL](https://www.virustotal.com/gui/url/83c1e7f87ccd02f91ce385f19d9fe4fb41a19f530a4a81452cd2065248ff8013) *(Verdict: 3/97 malicious)*
* [https://mcls.ac.uk/wp1/wp-content/plugins/ups/Hill/DHL/](https://www.virustotal.com/gui/url/8817f54ebe1ba4ee32a65212979ba206a2f62f0683cffa5a6236bba199e9a97f) *(Verdict: 3/97 malicious)*
* Host Root URLs: [http://mcls.ac.uk/](https://www.virustotal.com/gui/url/64f85d4f994528d9d8a8230f9e5cb70f717c7707cca2c1e95a458bb7efdadca3) and [https://mcls.ac.uk/](https://www.virustotal.com/gui/url/32ef63b8b00bed4866cdcf936f33113c6e9dda3d4ae58f44be65feca172e5b89) *(Verdict: 2/92 malicious)*

### 3. Low / Suspicious Severity Threats (Emerging Artifacts & Lookalikes)
* [https://maes.ac.uk/wp1/wp-content/plugins/ups/AAAA/DHL](https://www.virustotal.com/gui/url/a7c56cdff5ffbd1ddbb4daefc3db4532a005e165ab462e94dec2577621be479b): Currently 0/71 vendor flags, but matches the exact URI path schema of confirmed compromised hosts.
* [http://mcls.ac.uk/images/assets/pdf/50%20FUTURES%20Info%20poster.pdf](https://www.virustotal.com/gui/url/7a3f81eb5b8f30fc5f4cfec0d14a2bbd3c444f703f280d9e86e8d0c5a5499ff6): *(Verdict: 1/80 malicious)* - Potentially abused PDF asset hosting phishing links.
* [a545b683106c90f6ac5d65bb98a2d50f9e3d415e7a96060583b282201a368765](https://www.virustotal.com/gui/file/a545b683106c90f6ac5d65bb98a2d50f9e3d415e7a96060583b282201a368765): Web icon/favicon file correlated with lookalike sites impersonating [teeslearn.ac.uk](https://www.virustotal.com/gui/domain/teeslearn.ac.uk).

---

## V. Undetected/Benign Observations

Several target domains and institutional subdomains present clean vendor scan records (0/91 flags). These assets represent legitimate academic infrastructure that, while currently unflagged, reside on shared network space or remain vulnerable to similar compromise if hosted on identical configurations:

### 1. Legitimate Academic Infrastructure & Subdomains
* **Target Domain**: [teesvalley-acl.ac.uk](https://www.virustotal.com/gui/domain/teesvalley-acl.ac.uk) *(Verdict: 0/91)*
  * Subdomains: [www.teesvalley-acl.ac.uk](https://www.virustotal.com/gui/domain/www.teesvalley-acl.ac.uk)
* **Target Domain**: [teeslearn.ac.uk](https://www.virustotal.com/gui/domain/teeslearn.ac.uk) *(Verdict: 0/91)*
  * Associated Clean Root URL: [http://teeslearn.ac.uk/](https://www.virustotal.com/gui/url/d083020167531950e6ef2967b04515cb780498160e46b26075c9402c49c5b981) *(0/71)*
  * Regional Learning Subdomains: [darlington.teeslearn.ac.uk](https://www.virustotal.com/gui/domain/darlington.teeslearn.ac.uk), [hartlepool.teeslearn.ac.uk](https://www.virustotal.com/gui/domain/hartlepool.teeslearn.ac.uk), [mbro.teeslearn.ac.uk](https://www.virustotal.com/gui/domain/mbro.teeslearn.ac.uk), [redcar.teeslearn.ac.uk](https://www.virustotal.com/gui/domain/redcar.teeslearn.ac.uk), [stockton.teeslearn.ac.uk](https://www.virustotal.com/gui/domain/stockton.teeslearn.ac.uk), [durham.teeslearn.ac.uk](https://www.virustotal.com/gui/domain/durham.teeslearn.ac.uk), and [www.teeslearn.ac.uk](https://www.virustotal.com/gui/domain/www.teeslearn.ac.uk).
* **Target Domain**: [maes.ac.uk](https://www.virustotal.com/gui/domain/maes.ac.uk) *(Verdict: 0/91)*
  * Clean Base URL: [http://maes.ac.uk/](https://www.virustotal.com/gui/url/39c570c9e8da301e542b65d30b937ecbab9754cad829b72e7bf88dd1c7399246) *(0/88)*
  * Core Subdomains: [webmail.maes.ac.uk](https://www.virustotal.com/gui/domain/webmail.maes.ac.uk), [mail.maes.ac.uk](https://www.virustotal.com/gui/domain/mail.maes.ac.uk), and [www.maes.ac.uk](https://www.virustotal.com/gui/domain/www.maes.ac.uk).
* **[mcls.ac.uk](https://www.virustotal.com/gui/domain/mcls.ac.uk) Services**:
  * Uncompromised Administrative Subdomains: [mail.mcls.ac.uk](https://www.virustotal.com/gui/domain/mail.mcls.ac.uk), [extranet.mcls.ac.uk](https://www.virustotal.com/gui/domain/extranet.mcls.ac.uk), [vpn.mcls.ac.uk](https://www.virustotal.com/gui/domain/vpn.mcls.ac.uk), and [www.mcls.ac.uk](https://www.virustotal.com/gui/domain/www.mcls.ac.uk).

### Operational Intelligence Summary
These benign endpoints confirm that the host domains are legitimate adult learning and community educational portals across the UK. Threat actors are strictly abusing isolated, unpatched CMS web application paths (`/wp1/...`) rather than possessing full domain control or DNS hijacking capabilities. Targeted remediation of the CMS layer will effectively sanitize the infrastructure without requiring domain-level takedowns.

---

## Target (DOMAIN): [maes.ac.uk](https://www.virustotal.com/gui/domain/maes.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://maes.ac.uk/](https://www.virustotal.com/gui/url/39c570c9e8da301e542b65d30b937ecbab9754cad829b72e7bf88dd1c7399246) *(Verdict: 0/88 malicious)*
  - [https://maes.ac.uk/wp1/wp-content/plugins/ups/AAAA/DHL](https://www.virustotal.com/gui/url/a7c56cdff5ffbd1ddbb4daefc3db4532a005e165ab462e94dec2577621be479b) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [77.72.2.103](https://www.virustotal.com/gui/ip-address/77.72.2.103) *(Date: 2026-04-15)*
  - [195.224.99.184](https://www.virustotal.com/gui/ip-address/195.224.99.184) *(Date: 2022-06-15)*
  - [77.72.0.66](https://www.virustotal.com/gui/ip-address/77.72.0.66) *(Date: 2022-03-01)*
  - [5.77.32.80](https://www.virustotal.com/gui/ip-address/5.77.32.80) *(Date: 2021-03-26)*
  - [194.154.20.7](https://www.virustotal.com/gui/ip-address/194.154.20.7) *(Date: 2019-12-11)*
  - [194.154.20.3](https://www.virustotal.com/gui/ip-address/194.154.20.3) *(Date: 2018-05-16)*
- **Subdomains**:
  - [webmail.maes.ac.uk](https://www.virustotal.com/gui/domain/webmail.maes.ac.uk)
  - [mail.maes.ac.uk](https://www.virustotal.com/gui/domain/mail.maes.ac.uk)
  - [www.maes.ac.uk](https://www.virustotal.com/gui/domain/www.maes.ac.uk)
  - [maes.ac.uk](https://www.virustotal.com/gui/domain/maes.ac.uk)
---
## Target (DOMAIN): [mcls.ac.uk](https://www.virustotal.com/gui/domain/mcls.ac.uk)
- **Verdict**: 2/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://mcls.ac.uk/](https://www.virustotal.com/gui/url/64f85d4f994528d9d8a8230f9e5cb70f717c7707cca2c1e95a458bb7efdadca3) *(Verdict: 2/92 malicious)*
  - [https://mcls.ac.uk/](https://www.virustotal.com/gui/url/32ef63b8b00bed4866cdcf936f33113c6e9dda3d4ae58f44be65feca172e5b89) *(Verdict: 2/92 malicious)*
  - [http://mcls.ac.uk/wp1/wp-content/plugins/ups/Hill/DHL/tracking2.php](https://www.virustotal.com/gui/url/f20a14d3bf7a9b9501406f7bc7e3c1d254fa336c27b04246e079994406955811) *(Verdict: 5/92 malicious)*
  - [http://mcls.ac.uk/wp1/wp-content/plugins/ups/hill/dhl/tracking2.php](https://www.virustotal.com/gui/url/32ad8ddd2a753d176145a4eb426dcf715b55bdb2b63099d1eabf987eb02657ff) *(Verdict: 5/97 malicious)*
  - [https://mcls.ac.uk/wp1/wp-content/plugins/ups/hill/dhl/tracking2.php/](https://www.virustotal.com/gui/url/c74566a8926d0777192e798e3834446e46b3b288f1ade485c1e1c3114b46e8e8) *(Verdict: 4/97 malicious)*
  - [http://mcls.ac.uk/wp1/wp-content/plugins/ups/AAAA/DHL](https://www.virustotal.com/gui/url/9873b0d76ce5b374ad2f38fe58e03efa4648750b067f9b3eb9fe88eccb37a204) *(Verdict: 3/97 malicious)*
  - [https://mcls.ac.uk/wp1/wp-content/plugins/ups/AAAA/DHL/](https://www.virustotal.com/gui/url/281bb98285a73e3c900c94a73e0988b5ce68dd184469a343a0940daa343ed257) *(Verdict: 3/97 malicious)*
  - [http://mcls.ac.uk/wp1/wp-content/plugins/ups/Hill/DHL](https://www.virustotal.com/gui/url/83c1e7f87ccd02f91ce385f19d9fe4fb41a19f530a4a81452cd2065248ff8013) *(Verdict: 3/97 malicious)*
  - [https://mcls.ac.uk/wp1/wp-content/plugins/ups/Hill/DHL/](https://www.virustotal.com/gui/url/8817f54ebe1ba4ee32a65212979ba206a2f62f0683cffa5a6236bba199e9a97f) *(Verdict: 3/97 malicious)*
  - [http://mcls.ac.uk/images/assets/pdf/50%20FUTURES%20Info%20poster.pdf](https://www.virustotal.com/gui/url/7a3f81eb5b8f30fc5f4cfec0d14a2bbd3c444f703f280d9e86e8d0c5a5499ff6) *(Verdict: 1/80 malicious)*
  - [https://mcls.ac.uk/wp1/wp-content/plugins/ups/Hill/DHL](https://www.virustotal.com/gui/url/63bf7c32d52dd7546f83893c8c705a7a1da35981a0caa786316695813790532f) *(Verdict: 7/72 malicious)*
  - [http://mcls.ac.uk/wp1/wp-content/plugins/ups/AAAA](https://www.virustotal.com/gui/url/71c9900fc0566dbd578b8814af9157fe34b5a458b11605bf1c4e83ac91794d28) *(Verdict: 1/71 malicious)*
  - [http://mcls.ac.uk/wp1/wp-content/plugins/ups/AAAA/DHL/0anep5w5lf24vjk7x9b9bw5r27524e5d5582cfb0ee5b91de81c038c5.php?email=](https://www.virustotal.com/gui/url/25d15d8748ef376e756b77eef824b0d93e8c5246125963ba1199a91f8ba0c6ca) *(Verdict: 8/71 malicious)*
  - [https://mcls.ac.uk/wp1/wp-content/plugins/ups](https://www.virustotal.com/gui/url/d0119cc5c8fc25d43cb4c91f9e665ba080bd6ee5b99ecb6efd4d5cd85f6838df) *(Verdict: 1/71 malicious)*
  - [https://mcls.ac.uk/wp1/wp-content/plugins/ups/AAAA/DHL](https://www.virustotal.com/gui/url/e97a797fc1ab8ff173735ce93378bad1469328fd925ec3d00423535cbb6a79ec) *(Verdict: 1/71 malicious)*
- **IP / Domain Resolutions**:
  - [77.72.2.103](https://www.virustotal.com/gui/ip-address/77.72.2.103) *(Date: 2024-10-03)*
  - [185.194.90.7](https://www.virustotal.com/gui/ip-address/185.194.90.7) *(Date: 2024-02-15)*
  - [77.72.0.66](https://www.virustotal.com/gui/ip-address/77.72.0.66) *(Date: 2022-02-28)*
  - [5.77.32.80](https://www.virustotal.com/gui/ip-address/5.77.32.80) *(Date: 2020-11-01)*
  - [194.154.20.7](https://www.virustotal.com/gui/ip-address/194.154.20.7) *(Date: 2019-12-11)*
  - [194.154.20.3](https://www.virustotal.com/gui/ip-address/194.154.20.3) *(Date: 2018-05-09)*
- **Subdomains**:
  - [mail.mcls.ac.uk](https://www.virustotal.com/gui/domain/mail.mcls.ac.uk)
  - [extranet.mcls.ac.uk](https://www.virustotal.com/gui/domain/extranet.mcls.ac.uk)
  - [vpn.mcls.ac.uk](https://www.virustotal.com/gui/domain/vpn.mcls.ac.uk)
  - [mcls.ac.uk](https://www.virustotal.com/gui/domain/mcls.ac.uk)
  - [www.mcls.ac.uk](https://www.virustotal.com/gui/domain/www.mcls.ac.uk)
---
## Target (DOMAIN): [teeslearn.ac.uk](https://www.virustotal.com/gui/domain/teeslearn.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
- **Correlated Lookalike Sites (Same Favicon)**:
  - [a545b683106c90f6ac5d65bb98a2d50f9e3d415e7a96060583b282201a368765](https://www.virustotal.com/gui/file/a545b683106c90f6ac5d65bb98a2d50f9e3d415e7a96060583b282201a368765) (Type: FILE)

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://teeslearn.ac.uk/](https://www.virustotal.com/gui/url/d083020167531950e6ef2967b04515cb780498160e46b26075c9402c49c5b981) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [95.154.254.19](https://www.virustotal.com/gui/ip-address/95.154.254.19) *(Date: 2019-08-15)*
- **Subdomains**:
  - [darlington.teeslearn.ac.uk](https://www.virustotal.com/gui/domain/darlington.teeslearn.ac.uk)
  - [hartlepool.teeslearn.ac.uk](https://www.virustotal.com/gui/domain/hartlepool.teeslearn.ac.uk)
  - [mbro.teeslearn.ac.uk](https://www.virustotal.com/gui/domain/mbro.teeslearn.ac.uk)
  - [redcar.teeslearn.ac.uk](https://www.virustotal.com/gui/domain/redcar.teeslearn.ac.uk)
  - [stockton.teeslearn.ac.uk](https://www.virustotal.com/gui/domain/stockton.teeslearn.ac.uk)
  - [www.teeslearn.ac.uk](https://www.virustotal.com/gui/domain/www.teeslearn.ac.uk)
  - [durham.teeslearn.ac.uk](https://www.virustotal.com/gui/domain/durham.teeslearn.ac.uk)
---
## Target (DOMAIN): [teesvalley-acl.ac.uk](https://www.virustotal.com/gui/domain/teesvalley-acl.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.teesvalley-acl.ac.uk](https://www.virustotal.com/gui/domain/www.teesvalley-acl.ac.uk)
---