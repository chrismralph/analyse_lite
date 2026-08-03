# GTI Analysis Report
Generated on: 2026-07-31 13:24:17


## Executive AI Risk Report (Gemini)
# Comprehensive Executive Risk Report

**Target Subject**: [qmc.ac.uk](https://www.virustotal.com/gui/domain/qmc.ac.uk)  
**Report Date**: July 31, 2026  
**Prepared By**: Senior Cyber Threat Intelligence (CTI) Analyst  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the domain [qmc.ac.uk](https://www.virustotal.com/gui/domain/qmc.ac.uk) based on telemetry and infrastructure telemetry aggregated from VirusTotal and Google Threat Intelligence (GTI). The primary target domain belongs to Queen Mary’s College, an educational institution based in the United Kingdom.

The overall security assessment for [qmc.ac.uk](https://www.virustotal.com/gui/domain/qmc.ac.uk) yields a verdict of **UNDETECTED** with a **NONE** severity level. Out of 91 security vendors evaluated, **0 vendors flagged the target domain as malicious or suspicious**. Similarly, all evaluated HTTP/HTTPS URLs associated with the domain—including core services and underlying subdomains—have received clean verdicts across 92 to 97 security vendors.

Despite the absence of active malicious flags, an analysis of the external attack surface reveals key operational infrastructure and internet-facing assets. The domain demonstrates an active footprint with underlying CMS architecture (WordPress), identity management endpoints ([idp.qmc.ac.uk](https://www.virustotal.com/gui/domain/idp.qmc.ac.uk)), payment portals ([payments.qmc.ac.uk](https://www.virustotal.com/gui/domain/payments.qmc.ac.uk)), internal infrastructure assets ([netbotz.qmc.ac.uk](https://www.virustotal.com/gui/domain/netbotz.qmc.ac.uk)), and historic IP transitions spanning Cloudflare hosting ([162.159.135.42](https://www.virustotal.com/gui/ip-address/162.159.135.42)) to legacy hosting providers ([188.65.37.112](https://www.virustotal.com/gui/ip-address/188.65.37.112), [185.221.207.9](https://www.virustotal.com/gui/ip-address/185.221.207.9), and [134.213.3.221](https://www.virustotal.com/gui/ip-address/134.213.3.221)). While no threat actor activity or campaign targeting was observed, maintaining defensive visibility across these administrative and administrative support subdomains is recommended to mitigate opportunistic exploitation.

---

## II. Threat Actors and Campaigns

Based on current aggregated intelligence and telemetry, **no specific Threat Actors or structured Cyber Campaigns** have been associated with [qmc.ac.uk](https://www.virustotal.com/gui/domain/qmc.ac.uk).

### Threat Landscape Context:
* **Attribution**: No advanced persistent threat (APT) groups, cybercrime syndicates, or hacktivist collectives are linked to the domain or its historical IP resolutions.
* **Campaign Identification**: There is no evidence of active phishing campaigns, credential harvesting operations, or malware distribution campaigns leveraging [qmc.ac.uk](https://www.virustotal.com/gui/domain/qmc.ac.uk) or any of its subdomains.
* **Risk Assessment**: Educational institutions are frequently targeted by opportunistic threat actors (e.g., initial access brokers, ransomware affiliates, and credential thieves). Continuous monitoring is advised for key access vectors such as [idp.qmc.ac.uk](https://www.virustotal.com/gui/domain/idp.qmc.ac.uk) and [email.qmc.ac.uk](https://www.virustotal.com/gui/domain/email.qmc.ac.uk).

---

## III. Actionable Summary

### Prioritized Remediation & Posture Recommendations

1. **Attack Surface Reduction & Hardening**:
   * **IoT/Environmental Monitoring Exposure**: Review the external accessibility of [netbotz.qmc.ac.uk](https://www.virustotal.com/gui/domain/netbotz.qmc.ac.uk). NetBotz appliances monitor physical environmental conditions and should be restricted behind a VPN or internal management zone rather than exposed directly to the public internet.
   * **CMS Hardening**: The domain utilizes WordPress dependencies (as indicated by [https://qmc.ac.uk/wp-includes/js/jquery/jquery-migrate.min.js](https://www.virustotal.com/gui/url/b52359828be8464dea0b2425ef2d7f8d8ca695bb9057656b9f12d91043663bc9)). Ensure that core files, plugins, and themes are kept strictly up to date and that integrity checks are regularly executed on web resources.
   * **Authentication Protection**: Ensure multi-factor authentication (MFA) is strictly enforced across identity provider gateways including [idp.qmc.ac.uk](https://www.virustotal.com/gui/domain/idp.qmc.ac.uk), [email.qmc.ac.uk](https://www.virustotal.com/gui/domain/email.qmc.ac.uk), and [autodiscover.qmc.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.qmc.ac.uk).

2. **Proactive Detection Engineering**:
   Implement threat-hunting YARA rules to detect potential JavaScript web shell insertions or malicious script tampering within critical CMS directories (e.g., WordPress `wp-includes` paths).

```yara
rule Proactive_Web_WordPress_Script_Tampering {
    meta:
        description = "Detects obfuscated malicious JavaScript or unauthorized eval blocks injected into legitimate WordPress libraries"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        severity = "Medium"
        target_domain = "qmc.ac.uk"
    strings:
        $wp_js = "jQuery Migrate" ascii wide nocase
        $eval = "eval(function(p,a,c,k,e,r)" ascii wide
        $obf_hex = /\\x[0-9a-fA-F]{2}\\x[0-9a-fA-F]{2}\\x[0-9a-fA-F]{2}/
        $webshell_sig = "base64_decode" ascii wide
    condition:
        $wp_js and ($eval or $obf_hex or $webshell_sig)
}
```

### Network Blocklist & Monitoring Candidates

Currently, **no network blocklist actions are required** as all domain resolutions and IPs maintain clean security verdicts. However, security teams should log and audit traffic to historical and current infrastructure endpoints:

* **Current Active IP (Cloudflare Content Delivery Network)**:
  * [162.159.135.42](https://www.virustotal.com/gui/ip-address/162.159.135.42) (Resolved: 2025-12-10 - Clean/0 Vendor Flags)
* **Historical Infrastructure IPs (For historical SIEM log queries)**:
  * [188.65.37.112](https://www.virustotal.com/gui/ip-address/188.65.37.112) (Resolved: 2023-11-26 - Clean/0 Vendor Flags)
  * [185.221.207.9](https://www.virustotal.com/gui/ip-address/185.221.207.9) (Resolved: 2021-11-29 - Clean/0 Vendor Flags)
  * [134.213.3.221](https://www.virustotal.com/gui/ip-address/134.213.3.221) (Resolved: 2019-11-29 - Clean/0 Vendor Flags)

---

## IV. Key Threats Identified

A thorough evaluation of telemetry data returned **zero malicious files or payloads** directly hosted on or delivered by [qmc.ac.uk](https://www.virustotal.com/gui/domain/qmc.ac.uk). 

### Threat Categorization Breakdown:

* **CRITICAL SEVERITY THREATS**: `0 Identified`
  * No active ransomware, wipers, or critical Remote Code Execution (RCE) exploits associated with the domain infrastructure.
* **HIGH SEVERITY THREATS**: `0 Identified`
  * No credential harvesters, command-and-control (C2) agents, or backdoors identified.
* **MEDIUM SEVERITY THREATS**: `0 Identified`
  * No active adware, potentially unwanted applications (PUAs), or suspicious downloaders linked.
* **LOW SEVERITY THREATS**: `0 Identified`
  * No tracking anomalies, expired certificate abuse, or minor domain security flags present.

---

## V. Undetected / Benign Observations

All infrastructure, subdomains, URLs, and IP addresses listed in the threat intelligence dataset verified clean across vendor databases. Below is a detailed breakdown of the legitimate assets observed during the analysis:

### 1. Evaluated Core and Service URLs
All monitored web endpoints demonstrated a 0-flag malicious detection ratio across vendors:
* Main Web Interfaces: [https://qmc.ac.uk/](https://www.virustotal.com/gui/url/374ecc09c7f3828310a336ccd5a1a54a797aa006b3c47b2b5f427c986a0ca89e), [https://www.qmc.ac.uk/](https://www.virustotal.com/gui/url/df33ba063bb4c5fc2ffb45661bf0dc5cac41c4f3cdd28b5ee710c9793d3ab046), [http://qmc.ac.uk/](https://www.virustotal.com/gui/url/d99225ca18c6605a885d2aed2357e9356799b0a6b39367083dca04a5b28a300e), and [http://www.qmc.ac.uk/](https://www.virustotal.com/gui/url/b40de10ca6ab8088225bd06ff1f2bbbe6cc105a7e8a14d2b36eeb8bb382fb2ea) (0/92 vendors).
* Service Portals: [https://bookings.qmc.ac.uk/](https://www.virustotal.com/gui/url/dda104220c470b32114ca7de558217ea03ba26ab22172630dbee26dfecc84425) (0/93 vendors), [https://applications.qmc.ac.uk/](https://www.virustotal.com/gui/url/803e66ee9bbb799729e4c15e399fc827d56631918b810bed0bf216d683260085) (0/94 vendors), and [https://intranet.qmc.ac.uk/](https://www.virustotal.com/gui/url/50f3abaf2608dfda1a34caac0494b8d78d4fc5c1e191959b3b16e02b7ed82dab) (0/94 vendors).
* Information Subdomains: [http://prospectus.qmc.ac.uk/](https://www.virustotal.com/gui/url/7869f5f5df6a68c72586993278e4d7f32b9bb657e330f9ee7a2398761cf8d71b) (0/97 vendors).
* Static Web Content: [https://qmc.ac.uk/wp-includes/js/jquery/jquery-migrate.min.js](https://www.virustotal.com/gui/url/b52359828be8464dea0b2425ef2d7f8d8ca695bb9057656b9f12d91043663bc9) (0/96 vendors). This asset corresponds to standard WordPress core JavaScript dependencies.

### 2. Discovered Subdomain Infrastructure
Analysis mapped the target's internal and external subdomain structure:
* **Identity and Access Management**: [idp.qmc.ac.uk](https://www.virustotal.com/gui/domain/idp.qmc.ac.uk) (Identity Provider)
* **Email & Communications Infrastructure**: [email.qmc.ac.uk](https://www.virustotal.com/gui/domain/email.qmc.ac.uk), [autodiscover.qmc.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.qmc.ac.uk), [lyncdiscover.qmc.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.qmc.ac.uk)
* **Financial & Administrative Portals**: [payments.qmc.ac.uk](https://www.virustotal.com/gui/domain/payments.qmc.ac.uk), [bookings.qmc.ac.uk](https://www.virustotal.com/gui/domain/bookings.qmc.ac.uk), [applications.qmc.ac.uk](https://www.virustotal.com/gui/domain/applications.qmc.ac.uk), [prospectus.qmc.ac.uk](https://www.virustotal.com/gui/domain/prospectus.qmc.ac.uk)
* **Operational & Technical Infrastructure**: [netbotz.qmc.ac.uk](https://www.virustotal.com/gui/domain/netbotz.qmc.ac.uk), [ns1.qmc.ac.uk](https://www.virustotal.com/gui/domain/ns1.qmc.ac.uk), [qmc-cp.qmc.ac.uk](https://www.virustotal.com/gui/domain/qmc-cp.qmc.ac.uk), [vistanext.qmc.ac.uk](https://www.virustotal.com/gui/domain/vistanext.qmc.ac.uk), [landing.qmc.ac.uk](https://www.virustotal.com/gui/domain/landing.qmc.ac.uk), [localhost.qmc.ac.uk](https://www.virustotal.com/gui/domain/localhost.qmc.ac.uk), and the parent domain [qmc.ac.uk](https://www.virustotal.com/gui/domain/qmc.ac.uk).

### 3. IP Resolution History
The domain [qmc.ac.uk](https://www.virustotal.com/gui/domain/qmc.ac.uk) demonstrates an evolving hosting footprint:
* **2025–Present**: Resolves to [162.159.135.42](https://www.virustotal.com/gui/ip-address/162.159.135.42), indicating fronting via Cloudflare CDN for performance and DDoS defense.
* **2023**: Resolved to [188.65.37.112](https://www.virustotal.com/gui/ip-address/188.65.37.112).
* **2021**: Resolved to [185.221.207.9](https://www.virustotal.com/gui/ip-address/185.221.207.9).
* **2019**: Resolved to [134.213.3.221](https://www.virustotal.com/gui/ip-address/134.213.3.221).

### Conclusion
The target domain [qmc.ac.uk](https://www.virustotal.com/gui/domain/qmc.ac.uk) currently presents a benign security posture with no signs of active compromise, malicious hosting, or adversary targeting. Continuous routine monitoring and attack surface management remain recommended to maintain this posture.

---

## Target (DOMAIN): [qmc.ac.uk](https://www.virustotal.com/gui/domain/qmc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://qmc.ac.uk/](https://www.virustotal.com/gui/url/374ecc09c7f3828310a336ccd5a1a54a797aa006b3c47b2b5f427c986a0ca89e) *(Verdict: 0/92 malicious)*
  - [http://www.qmc.ac.uk/](https://www.virustotal.com/gui/url/b40de10ca6ab8088225bd06ff1f2bbbe6cc105a7e8a14d2b36eeb8bb382fb2ea) *(Verdict: 0/92 malicious)*
  - [https://bookings.qmc.ac.uk/](https://www.virustotal.com/gui/url/dda104220c470b32114ca7de558217ea03ba26ab22172630dbee26dfecc84425) *(Verdict: 0/93 malicious)*
  - [https://www.qmc.ac.uk/](https://www.virustotal.com/gui/url/df33ba063bb4c5fc2ffb45661bf0dc5cac41c4f3cdd28b5ee710c9793d3ab046) *(Verdict: 0/93 malicious)*
  - [https://applications.qmc.ac.uk/](https://www.virustotal.com/gui/url/803e66ee9bbb799729e4c15e399fc827d56631918b810bed0bf216d683260085) *(Verdict: 0/94 malicious)*
  - [https://intranet.qmc.ac.uk/](https://www.virustotal.com/gui/url/50f3abaf2608dfda1a34caac0494b8d78d4fc5c1e191959b3b16e02b7ed82dab) *(Verdict: 0/94 malicious)*
  - [http://qmc.ac.uk/](https://www.virustotal.com/gui/url/d99225ca18c6605a885d2aed2357e9356799b0a6b39367083dca04a5b28a300e) *(Verdict: 0/92 malicious)*
  - [http://prospectus.qmc.ac.uk/](https://www.virustotal.com/gui/url/7869f5f5df6a68c72586993278e4d7f32b9bb657e330f9ee7a2398761cf8d71b) *(Verdict: 0/97 malicious)*
  - [https://qmc.ac.uk/wp-includes/js/jquery/jquery-migrate.min.js](https://www.virustotal.com/gui/url/b52359828be8464dea0b2425ef2d7f8d8ca695bb9057656b9f12d91043663bc9) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [162.159.135.42](https://www.virustotal.com/gui/ip-address/162.159.135.42) *(Date: 2025-12-10)*
  - [188.65.37.112](https://www.virustotal.com/gui/ip-address/188.65.37.112) *(Date: 2023-11-26)*
  - [185.221.207.9](https://www.virustotal.com/gui/ip-address/185.221.207.9) *(Date: 2021-11-29)*
  - [134.213.3.221](https://www.virustotal.com/gui/ip-address/134.213.3.221) *(Date: 2019-11-29)*
- **Subdomains**:
  - [landing.qmc.ac.uk](https://www.virustotal.com/gui/domain/landing.qmc.ac.uk)
  - [qmc-cp.qmc.ac.uk](https://www.virustotal.com/gui/domain/qmc-cp.qmc.ac.uk)
  - [email.qmc.ac.uk](https://www.virustotal.com/gui/domain/email.qmc.ac.uk)
  - [payments.qmc.ac.uk](https://www.virustotal.com/gui/domain/payments.qmc.ac.uk)
  - [vistanext.qmc.ac.uk](https://www.virustotal.com/gui/domain/vistanext.qmc.ac.uk)
  - [qmc.ac.uk](https://www.virustotal.com/gui/domain/qmc.ac.uk)
  - [prospectus.qmc.ac.uk](https://www.virustotal.com/gui/domain/prospectus.qmc.ac.uk)
  - [applications.qmc.ac.uk](https://www.virustotal.com/gui/domain/applications.qmc.ac.uk)
  - [lyncdiscover.qmc.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.qmc.ac.uk)
  - [idp.qmc.ac.uk](https://www.virustotal.com/gui/domain/idp.qmc.ac.uk)
  - [autodiscover.qmc.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.qmc.ac.uk)
  - [bookings.qmc.ac.uk](https://www.virustotal.com/gui/domain/bookings.qmc.ac.uk)
  - [netbotz.qmc.ac.uk](https://www.virustotal.com/gui/domain/netbotz.qmc.ac.uk)
  - [localhost.qmc.ac.uk](https://www.virustotal.com/gui/domain/localhost.qmc.ac.uk)
  - [ns1.qmc.ac.uk](https://www.virustotal.com/gui/domain/ns1.qmc.ac.uk)
---