# GTI Analysis Report
Generated on: 2026-07-31 13:30:40


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment for [rcpe.ac.uk](https://www.virustotal.com/gui/domain/rcpe.ac.uk)

**Date**: July 31, 2026  
**Prepared by**: Senior Cyber Threat Intelligence Analyst  
**Target Domain**: [rcpe.ac.uk](https://www.virustotal.com/gui/domain/rcpe.ac.uk)  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the primary domain [rcpe.ac.uk](https://www.virustotal.com/gui/domain/rcpe.ac.uk), representing the Royal College of Physicians of Edinburgh. Based on aggregated Global Threat Intelligence (GTI) data, the root domain currently maintains an overall verdict of **UNDETECTED** with **NONE (0/91 security vendors)** flagging it as malicious.

However, granular ecosystem mapping reveals minor exposure risks. Specifically, one executable file—[07f43fbc5e72 (07f43fbc5e72...)](https://www.virustotal.com/gui/file/07f43fbc5e721477e79254a05703e4fd9891e19776d23493138cb2603c55e2dc)—has been recorded actively communicating with [rcpe.ac.uk](https://www.virustotal.com/gui/domain/rcpe.ac.uk) and carries a single vendor flag (**1/79 malicious**). Infrastructure analysis indicates that [rcpe.ac.uk](https://www.virustotal.com/gui/domain/rcpe.ac.uk) relies heavily on Fastly Content Delivery Network (CDN) nodes alongside legacy IP resolutions ([31.221.109.40](https://www.virustotal.com/gui/ip-address/31.221.109.40) and [212.219.59.73](https://www.virustotal.com/gui/ip-address/212.219.59.73)). 

Key operational services highlighted in the subdomain profile include Zero Trust Network Access ([ztna.rcpe.ac.uk](https://www.virustotal.com/gui/domain/ztna.rcpe.ac.uk)), content management ([rcpe-drupal10.rcpe.ac.uk](https://www.virustotal.com/gui/domain/rcpe-drupal10.rcpe.ac.uk)), email security gateways ([spamtitan.rcpe.ac.uk](https://www.virustotal.com/gui/domain/spamtitan.rcpe.ac.uk)), and learning management portals ([moodle2.rcpe.ac.uk](https://www.virustotal.com/gui/domain/moodle2.rcpe.ac.uk)). Overall threat risk to the primary domain remains **LOW**, but proactive monitoring is advised regarding communicating endpoints and publicly exposed infrastructure assets.

---

## II. Threat Actors and Campaigns

### Explicit Threat Actor & Campaign Analysis
A deep-dive investigation into the provided intelligence dataset indicates **no explicit Threat Actors or Advanced Persistent Threat (APT) groups** currently linked to [rcpe.ac.uk](https://www.virustotal.com/gui/domain/rcpe.ac.uk). Furthermore, no organized cyber campaigns (e.g., targeted ransomware, spear-phishing, or state-sponsored espionage operations) have been correlated with this infrastructure or the identified communicating artifact [07f43fbc5e72 (07f43fbc5e72...)](https://www.virustotal.com/gui/file/07f43fbc5e721477e79254a05703e4fd9891e19776d23493138cb2603c55e2dc).

### Strategic Assessment
1. **Low Threat Actor Affinity**: The absence of tagged threat groups suggests that [rcpe.ac.uk](https://www.virustotal.com/gui/domain/rcpe.ac.uk) is not presently targeted by high-profile threat campaigns tracked in standard threat intelligence feeds.
2. **Communicating File Context**: The file [07f43fbc5e72 (07f43fbc5e72...)](https://www.virustotal.com/gui/file/07f43fbc5e721477e79254a05703e4fd9891e19776d23493138cb2603c55e2dc) carries a very low detection ratio (1/79). This pattern frequently points toward either an unconfirmed false positive, an aggressive heuristic detection by a single security vendor, or benign software making legitimate API/HTTP connections to public academic resources.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Monitor Endpoint Network Traffic**: Audit internal systems for communication attempting to reach external hosts while associated with sample [07f43fbc5e72 (07f43fbc5e72...)](https://www.virustotal.com/gui/file/07f43fbc5e721477e79254a05703e4fd9891e19776d23493138cb2603c55e2dc).
2. **Harden Public Attack Surfaces**: Audit and secure publicly facing administrative subdomains, specifically [ztna.rcpe.ac.uk](https://www.virustotal.com/gui/domain/ztna.rcpe.ac.uk) and [rcpe-drupal10.rcpe.ac.uk](https://www.virustotal.com/gui/domain/rcpe-drupal10.rcpe.ac.uk), ensuring patched CMS software and multi-factor authentication enforcement.
3. **Email Gateway Verification**: Review incoming mail filter policies managed via [spamtitan.rcpe.ac.uk](https://www.virustotal.com/gui/domain/spamtitan.rcpe.ac.uk) to prevent inbound spoofing or malicious document attachment campaigns.

### YARA Detection Rule
The following rule is drafted to detect instances or variants of the communicating file associated with the domain:

```yara
rule ThreatIntel_CommunicatingFile_07f43fbc {
    meta:
        description = "Detects suspicious file associated with communication to rcpe.ac.uk infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        sample_hash = "07f43fbc5e721477e79254a05703e4fd9891e19776d23493138cb2603c55e2dc"
        severity = "Low"
    strings:
        $domain = "rcpe.ac.uk" ascii wide nocase
        $url_pattern = "rcpe.ac.uk/sites/default/files" ascii wide nocase
    condition:
        (uint16(0) == 0x5A4D or uint32(0) == 0x464C457F) and any of ($domain, $url_pattern)
}
```

### Network Blocklist Candidates
*Note: The following infrastructure includes shared CDN networks and primary institutional domains. Blocking should be applied selectively in SIEM/Proxy logging rather than hard perimeter blocking to avoid disrupting legitimate business operations.*

* **Low-Risk IP Candidates (For Incident Correlation & Logging)**:
  * [151.101.1.193](https://www.virustotal.com/gui/ip-address/151.101.1.193) (Fastly CDN)
  * [151.101.193.193](https://www.virustotal.com/gui/ip-address/151.101.193.193) (Fastly CDN)
  * [151.101.65.193](https://www.virustotal.com/gui/ip-address/151.101.65.193) (Fastly CDN)
  * [151.101.129.193](https://www.virustotal.com/gui/ip-address/151.101.129.193) (Fastly CDN)
  * [31.221.109.40](https://www.virustotal.com/gui/ip-address/31.221.109.40) (Historic IP)
  * [212.219.59.73](https://www.virustotal.com/gui/ip-address/212.219.59.73) (Historic IP)

---

## IV. Key Threats Identified

### Malicious Files Analysis

#### Low Severity / Suspicious
* **File Identifier**: [07f43fbc5e72 (07f43fbc5e72...)](https://www.virustotal.com/gui/file/07f43fbc5e721477e79254a05703e4fd9891e19776d23493138cb2603c55e2dc)
  * **SHA-256**: `07f43fbc5e721477e79254a05703e4fd9891e19776d23493138cb2603c55e2dc`
  * **Detection Score**: 1/79 (Low Confidence / Potential False Positive)
  * **Threat Classification**: Suspicious Communicating Artifact
  * **Analysis Summary**: This file was flagged by a single security vendor out of 79 engines evaluated. Dynamic execution logs indicate network communication directed toward [rcpe.ac.uk](https://www.virustotal.com/gui/domain/rcpe.ac.uk). Given the high vendor consensus on benign status across the domain, this sample likely represents a utility software or installer interacting with web resources hosted on the target domain, though sandbox monitoring should be maintained to verify the lack of secondary malicious payloads.

---

## V. Undetected/Benign Observations

### Domain & URL Infrastructure Assessment
The core domain [rcpe.ac.uk](https://www.virustotal.com/gui/domain/rcpe.ac.uk) is completely clean according to 91 security engines. All evaluated active web resources and URLs mapped to this infrastructure demonstrate zero security flags:

* **Core Web Endpoints**:
  * [https://rcpe.ac.uk/](https://www.virustotal.com/gui/url/34c4a26281ca94fb2c20eb26215ffacaf7aae7057b4aedc1eeecaae1c0b98177) *(0/92 malicious)*
  * [http://rcpe.ac.uk/](https://www.virustotal.com/gui/url/6ea64ebfa43d195f2f0113de9e41429be9456835bd648acc28db82090062a45a) *(0/92 malicious)*
  * [http://www.rcpe.ac.uk/](https://www.virustotal.com/gui/url/35b95275c3f2fecc92ea7a7c62cc6849f9934d0fc58af9352a3630f30b446dfb) *(0/92 malicious)*
  * [https://www.rcpe.ac.uk/](https://www.virustotal.com/gui/url/e8081bda4b152527a0a18399f6f1e9bd3f03b0da09e9f395d21dff3c8a668f1c) *(0/95 malicious)*
* **Sub-Services and Content Links**:
  * Archives: [http://archives.rcpe.ac.uk/](https://www.virustotal.com/gui/url/5cff7bb7a166a5198f9ebb672c1aa8711348b6e523251695d905b167154ed897) *(0/92 malicious)*
  * Events Portal: [https://events.rcpe.ac.uk/](https://www.virustotal.com/gui/url/8f471d7489dd0239f94c53c587c476e6737b2e0d409a76e1da8cb82056cc8c53) *(0/94 malicious)*
  * Streaming Service: [https://stream.rcpe.ac.uk/](https://www.virustotal.com/gui/url/7f2732361c91c644be923ee6427ef8228b4645915e9187fbdaecc5a356b04f45) *(0/98 malicious)*
  * Member Portal: [https://member.rcpe.ac.uk/](https://www.virustotal.com/gui/url/4d9a1048fc8e76f35325010fcd220665407db0a0c1ca146d922dae145262df8b) *(0/97 malicious)*
  * Heritage Page: [http://rcpe.ac.uk/heritage/after-life-history-death](https://www.virustotal.com/gui/url/18217be740523be9878201ce4bf5e366d5e5fdc4148e39c771b08d17d8468a03) *(0/96 malicious)*
  * PDF Document: [http://rcpe.ac.uk/sites/default/files/foong.pdf](https://www.virustotal.com/gui/url/5d666b23f25a5c4dc7bbbb28107f4e93e5ee8bb8b4320166489e15cf26291387) *(0/82 malicious)*

### Subdomain Attack Surface Overview
Analysis reveals an extensive collection of subdomains serving legitimate educational, administrative, and technological functions. Threat monitoring teams should maintain continuous asset inventory on these subdomains:

* **Authentication & Access**: [ztna.rcpe.ac.uk](https://www.virustotal.com/gui/domain/ztna.rcpe.ac.uk), [staff.rcpe.ac.uk](https://www.virustotal.com/gui/domain/staff.rcpe.ac.uk)
* **Email & Security Infrastructure**: [spamtitan.rcpe.ac.uk](https://www.virustotal.com/gui/domain/spamtitan.rcpe.ac.uk), [lwmail.rcpe.ac.uk](https://www.virustotal.com/gui/domain/lwmail.rcpe.ac.uk)
* **Web & Application Content Management**: [rcpe-drupal10.rcpe.ac.uk](https://www.virustotal.com/gui/domain/rcpe-drupal10.rcpe.ac.uk), [moodle2.rcpe.ac.uk](https://www.virustotal.com/gui/domain/moodle2.rcpe.ac.uk), [artifacts.rcpe.ac.uk](https://www.virustotal.com/gui/domain/artifacts.rcpe.ac.uk), [updates.rcpe.ac.uk](https://www.virustotal.com/gui/domain/updates.rcpe.ac.uk)
* **Media & Public Outreach**: [streaming.rcpe.ac.uk](https://www.virustotal.com/gui/domain/streaming.rcpe.ac.uk), [stream.rcpe.ac.uk](https://www.virustotal.com/gui/domain/stream.rcpe.ac.uk), [podcasts.rcpe.ac.uk](https://www.virustotal.com/gui/domain/podcasts.rcpe.ac.uk), [showcase.rcpe.ac.uk](https://www.virustotal.com/gui/domain/showcase.rcpe.ac.uk), [advance.rcpe.ac.uk](https://www.virustotal.com/gui/domain/advance.rcpe.ac.uk), [phg.rcpe.ac.uk](https://www.virustotal.com/gui/domain/phg.rcpe.ac.uk), [wake.rcpe.ac.uk](https://www.virustotal.com/gui/domain/wake.rcpe.ac.uk)

### Conclusion
The target domain [rcpe.ac.uk](https://www.virustotal.com/gui/domain/rcpe.ac.uk) represents a healthy, non-compromised domain environment. The sole communicating file [07f43fbc5e72 (07f43fbc5e72...)](https://www.virustotal.com/gui/file/07f43fbc5e721477e79254a05703e4fd9891e19776d23493138cb2603c55e2dc) carries minimal risk due to low vendor consensus. Routine maintenance of exposed subdomains and standard EDR/SIEM telemetry reviews are recommended.

---

## Target (DOMAIN): [rcpe.ac.uk](https://www.virustotal.com/gui/domain/rcpe.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://rcpe.ac.uk/](https://www.virustotal.com/gui/url/34c4a26281ca94fb2c20eb26215ffacaf7aae7057b4aedc1eeecaae1c0b98177) *(Verdict: 0/92 malicious)*
  - [http://archives.rcpe.ac.uk/](https://www.virustotal.com/gui/url/5cff7bb7a166a5198f9ebb672c1aa8711348b6e523251695d905b167154ed897) *(Verdict: 0/92 malicious)*
  - [http://rcpe.ac.uk/](https://www.virustotal.com/gui/url/6ea64ebfa43d195f2f0113de9e41429be9456835bd648acc28db82090062a45a) *(Verdict: 0/92 malicious)*
  - [http://www.rcpe.ac.uk/](https://www.virustotal.com/gui/url/35b95275c3f2fecc92ea7a7c62cc6849f9934d0fc58af9352a3630f30b446dfb) *(Verdict: 0/92 malicious)*
  - [https://www.rcpe.ac.uk/](https://www.virustotal.com/gui/url/e8081bda4b152527a0a18399f6f1e9bd3f03b0da09e9f395d21dff3c8a668f1c) *(Verdict: 0/95 malicious)*
  - [https://events.rcpe.ac.uk/](https://www.virustotal.com/gui/url/8f471d7489dd0239f94c53c587c476e6737b2e0d409a76e1da8cb82056cc8c53) *(Verdict: 0/94 malicious)*
  - [https://stream.rcpe.ac.uk/](https://www.virustotal.com/gui/url/7f2732361c91c644be923ee6427ef8228b4645915e9187fbdaecc5a356b04f45) *(Verdict: 0/98 malicious)*
  - [https://member.rcpe.ac.uk/](https://www.virustotal.com/gui/url/4d9a1048fc8e76f35325010fcd220665407db0a0c1ca146d922dae145262df8b) *(Verdict: 0/97 malicious)*
  - [http://rcpe.ac.uk/heritage/after-life-history-death](https://www.virustotal.com/gui/url/18217be740523be9878201ce4bf5e366d5e5fdc4148e39c771b08d17d8468a03) *(Verdict: 0/96 malicious)*
  - [http://rcpe.ac.uk/sites/default/files/foong.pdf](https://www.virustotal.com/gui/url/5d666b23f25a5c4dc7bbbb28107f4e93e5ee8bb8b4320166489e15cf26291387) *(Verdict: 0/82 malicious)*
- **Communicating Malicious Files**:
  - [07f43fbc5e72 (07f43fbc5e72...)](https://www.virustotal.com/gui/file/07f43fbc5e721477e79254a05703e4fd9891e19776d23493138cb2603c55e2dc) *(Verdict: 1/79 malicious)*
- **IP / Domain Resolutions**:
  - [151.101.1.193](https://www.virustotal.com/gui/ip-address/151.101.1.193) *(Date: 2025-06-17)*
  - [151.101.193.193](https://www.virustotal.com/gui/ip-address/151.101.193.193) *(Date: 2025-02-27)*
  - [151.101.65.193](https://www.virustotal.com/gui/ip-address/151.101.65.193) *(Date: 2025-01-13)*
  - [151.101.129.193](https://www.virustotal.com/gui/ip-address/151.101.129.193) *(Date: 2025-01-04)*
  - [31.221.109.40](https://www.virustotal.com/gui/ip-address/31.221.109.40) *(Date: 2019-12-12)*
  - [212.219.59.73](https://www.virustotal.com/gui/ip-address/212.219.59.73) *(Date: 2018-12-19)*
- **Subdomains**:
  - [streaming.rcpe.ac.uk](https://www.virustotal.com/gui/domain/streaming.rcpe.ac.uk)
  - [phg.rcpe.ac.uk](https://www.virustotal.com/gui/domain/phg.rcpe.ac.uk)
  - [lwmail.rcpe.ac.uk](https://www.virustotal.com/gui/domain/lwmail.rcpe.ac.uk)
  - [rcpe-drupal10.rcpe.ac.uk](https://www.virustotal.com/gui/domain/rcpe-drupal10.rcpe.ac.uk)
  - [advance.rcpe.ac.uk](https://www.virustotal.com/gui/domain/advance.rcpe.ac.uk)
  - [artifacts.rcpe.ac.uk](https://www.virustotal.com/gui/domain/artifacts.rcpe.ac.uk)
  - [moodle2.rcpe.ac.uk](https://www.virustotal.com/gui/domain/moodle2.rcpe.ac.uk)
  - [wake.rcpe.ac.uk](https://www.virustotal.com/gui/domain/wake.rcpe.ac.uk)
  - [ztna.rcpe.ac.uk](https://www.virustotal.com/gui/domain/ztna.rcpe.ac.uk)
  - [staff.rcpe.ac.uk](https://www.virustotal.com/gui/domain/staff.rcpe.ac.uk)
  - [podcasts.rcpe.ac.uk](https://www.virustotal.com/gui/domain/podcasts.rcpe.ac.uk)
  - [showcase.rcpe.ac.uk](https://www.virustotal.com/gui/domain/showcase.rcpe.ac.uk)
  - [updates.rcpe.ac.uk](https://www.virustotal.com/gui/domain/updates.rcpe.ac.uk)
  - [spamtitan.rcpe.ac.uk](https://www.virustotal.com/gui/domain/spamtitan.rcpe.ac.uk)
  - [stream.rcpe.ac.uk](https://www.virustotal.com/gui/domain/stream.rcpe.ac.uk)
---