# GTI Analysis Report
Generated on: 2026-07-31 12:52:39


## Executive AI Risk Report (Gemini)
# Executive Risk Report: UK Academic Infrastructure & Document Intelligence

**Generated On:** 2026-07-31  
**Prepared By:** Senior Cyber Threat Intelligence Analyst  
**Focus Targets:** [biri.ac.uk](https://www.virustotal.com/gui/domain/biri.ac.uk), [britac.ac.uk](https://www.virustotal.com/gui/domain/britac.ac.uk), [britishacademy.ac.uk](https://www.virustotal.com/gui/domain/britishacademy.ac.uk), [thebritishacademy.ac.uk](https://www.virustotal.com/gui/domain/thebritishacademy.ac.uk)

---

## I. Executive Summary

A strategic Threat Intelligence review was conducted across aggregated Google Threat Intelligence (GTI) and VirusTotal dataset telemetry targeting key UK educational and national research institution infrastructure: [biri.ac.uk](https://www.virustotal.com/gui/domain/biri.ac.uk), [britac.ac.uk](https://www.virustotal.com/gui/domain/britac.ac.uk), [britishacademy.ac.uk](https://www.virustotal.com/gui/domain/britishacademy.ac.uk), and [thebritishacademy.ac.uk](https://www.virustotal.com/gui/domain/thebritishacademy.ac.uk). 

### Key Findings:
1. **Overall Risk Assessment**: **NONE / LOW**. Across all security vendors (0/91 engine detections), all four primary target domains maintain an **UNDETECTED** verdict with benign reputation scores.
2. **Infrastructure Convergence**: Historical DNS telemetry highlights significant shared cloud hosting infrastructure between [britac.ac.uk](https://www.virustotal.com/gui/domain/britac.ac.uk), [britishacademy.ac.uk](https://www.virustotal.com/gui/domain/britishacademy.ac.uk), and [thebritishacademy.ac.uk](https://www.virustotal.com/gui/domain/thebritishacademy.ac.uk), which resolve to identical AWS infrastructure points: [18.200.179.139](https://www.virustotal.com/gui/ip-address/18.200.179.139) and [176.34.176.53](https://www.virustotal.com/gui/ip-address/176.34.176.53).
3. **Document Telemetry & Communicating Files**: Four specific communicating files were identified in relationship with the target infrastructure. While all files currently retain a **0/74 to 0/76 UNDETECTED** security vendor status, one document string ([vnd.openxmlformats-officedocument.wordprocessingml.document;%20name="BA%20Fellowships%20ad.docx"&N=BA%20Fellowships%20ad.docx&attachment=q&XSS=3 (8519a9fb101a...)](https://www.virustotal.com/gui/file/8519a9fb101afb00efc4daf80f286ad5c5d55d5ee3eb938e4c7e5fa224e87564)) exhibits URI query parameters referencing potential XSS probes (`XSS=3`), warranting proactive monitoring against lure weaponization.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
No specific, named threat actors (e.g., APT groups) or active malware campaigns are explicitly attributed within the raw dataset. 

### Strategic Threat Landscape & Adversary Profile
Despite the absence of direct threat actor markers, academic and policy research organizations operating under [thebritishacademy.ac.uk](https://www.virustotal.com/gui/domain/thebritishacademy.ac.uk) and [britac.ac.uk](https://www.virustotal.com/gui/domain/britac.ac.uk) routinely fall within the target profiles of state-sponsored Advanced Persistent Threat (APT) groups (such as Iranian, Russian, and Chinese cyber-espionage collectives). These groups target higher education and think tanks for:
* **Credential Harvesting & Strategic Spear-Phishing**: Weaponizing legitimate academic lures (e.g., policy papers, fellowship announcements) to lure researchers and policy advisors.
* **Supply Chain/Trust Exploitation**: Using trusted institutional subdomains such as [remote.britac.ac.uk](https://www.virustotal.com/gui/domain/remote.britac.ac.uk), [portal.thebritishacademy.ac.uk](https://www.virustotal.com/gui/domain/portal.thebritishacademy.ac.uk), or [email.britac.ac.uk](https://www.virustotal.com/gui/domain/email.britac.ac.uk) to bypass secure email gateways (SEGs).

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Web Application & Attachment Monitoring**: Monitor web server request logs for unusual parameter manipulation targeting academic attachments (e.g., appended query parameters like `XSS=3` on office document downloads).
2. **Infrastructure Auditing**: Validate operational access controls on legacy and remote subdomains such as [remote.britac.ac.uk](https://www.virustotal.com/gui/domain/remote.britac.ac.uk), [proc.britac.ac.uk](https://www.virustotal.com/gui/domain/proc.britac.ac.uk), and [portal.thebritishacademy.ac.uk](https://www.virustotal.com/gui/domain/portal.thebritishacademy.ac.uk).
3. **Proactive YARA Deployment**: Deploy targeted threat hunting rules across email gateways and endpoints to audit suspicious OOXML and PDF document structures associated with academic fellowship themes.

### Draft YARA Rule Syntax

```yara
rule Academic_Document_Lure_Hunting {
    meta:
        description = "Detects academic document artifacts associated with British Academy lure themes and potential query anomalies"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Informational"
    strings:
        $header_pdf = { 25 50 44 46 2D } // %PDF-
        $header_docx = { 50 4B 03 04 }  // PK.. (ZIP container)
        
        $str_ba1 = "BA Fellowships" ascii wide
        $str_ba2 = "British Academy" ascii wide
        $str_ba3 = "Cognitive-Benefits-Language-Learning" ascii wide
        $str_ba4 = "Building-future-pandemic-preparedness" ascii wide
        
        $anomaly1 = "XSS=" ascii wide
    condition:
        ($header_pdf at 0 or $header_docx at 0) and (
            any of ($str_ba*) or $anomaly1
        )
}
```

### Network Blocklist / Infrastructure Monitoring Candidates

#### Associated IP Addresses
* [62.1.171.122](https://www.virustotal.com/gui/ip-address/62.1.171.122) (Resolved via [biri.ac.uk](https://www.virustotal.com/gui/domain/biri.ac.uk))
* [78.157.217.11](https://www.virustotal.com/gui/ip-address/78.157.217.11) (Resolved via [biri.ac.uk](https://www.virustotal.com/gui/domain/biri.ac.uk))
* [18.200.179.139](https://www.virustotal.com/gui/ip-address/18.200.179.139) (Shared AWS IP for [britac.ac.uk](https://www.virustotal.com/gui/domain/britac.ac.uk), [britishacademy.ac.uk](https://www.virustotal.com/gui/domain/britishacademy.ac.uk), [thebritishacademy.ac.uk](https://www.virustotal.com/gui/domain/thebritishacademy.ac.uk))
* [176.34.176.53](https://www.virustotal.com/gui/ip-address/176.34.176.53) (Shared AWS IP for [britac.ac.uk](https://www.virustotal.com/gui/domain/britac.ac.uk), [britishacademy.ac.uk](https://www.virustotal.com/gui/domain/britishacademy.ac.uk), [thebritishacademy.ac.uk](https://www.virustotal.com/gui/domain/thebritishacademy.ac.uk))
* [194.233.195.129](https://www.virustotal.com/gui/ip-address/194.233.195.129) (Historical IP for [britac.ac.uk](https://www.virustotal.com/gui/domain/britac.ac.uk))
* [194.176.69.87](https://www.virustotal.com/gui/ip-address/194.176.69.87) (Historical IP for [britac.ac.uk](https://www.virustotal.com/gui/domain/britac.ac.uk))
* [194.168.19.37](https://www.virustotal.com/gui/ip-address/194.168.19.37) (Historical IP for [britac.ac.uk](https://www.virustotal.com/gui/domain/britac.ac.uk))

#### Key Domains & Subdomains to Monitor
* Primary Domains: [biri.ac.uk](https://www.virustotal.com/gui/domain/biri.ac.uk), [britac.ac.uk](https://www.virustotal.com/gui/domain/britac.ac.uk), [britishacademy.ac.uk](https://www.virustotal.com/gui/domain/britishacademy.ac.uk), [thebritishacademy.ac.uk](https://www.virustotal.com/gui/domain/thebritishacademy.ac.uk)
* Critical Administrative Subdomains: [remote.britac.ac.uk](https://www.virustotal.com/gui/domain/remote.britac.ac.uk), [autodiscover.britac.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.britac.ac.uk), [proc.britac.ac.uk](https://www.virustotal.com/gui/domain/proc.britac.ac.uk), [portal.thebritishacademy.ac.uk](https://www.virustotal.com/gui/domain/portal.thebritishacademy.ac.uk), [email.thebritishacademy.ac.uk](https://www.virustotal.com/gui/domain/email.thebritishacademy.ac.uk)

---

## IV. Key Threats Identified

All files analyzed in this dataset currently maintain zero vendor detections. However, because they communicate directly with institutional infrastructure, they are categorized and detailed below based on potential operational risk profiles.

### Severity Categories

#### Critical / High Severity Threats
* *No files currently meet Critical or High severity thresholds (0 vendor detections across all samples).*

#### Medium / Informational Risk (Communicating Files Analysis)

1. **[vnd.openxmlformats-officedocument.wordprocessingml.document;%20name="BA%20Fellowships%20ad.docx"&N=BA%20Fellowships%20ad.docx&attachment=q&XSS=3 (8519a9fb101a...)](https://www.virustotal.com/gui/file/8519a9fb101afb00efc4daf80f286ad5c5d55d5ee3eb938e4c7e5fa224e87564)**
   * **Verdict**: 0/76 Malicious (Undetected)
   * **Communicating Infrastructure**: [thebritishacademy.ac.uk](https://www.virustotal.com/gui/domain/thebritishacademy.ac.uk)
   * **Analysis**: Microsoft Word document associated with fellowship advertisements. The string metadata includes a appended query string `XSS=3`. This likely indicates past vulnerability security scanning or automated testing against document attachment handling on the web application. While undetected as a binary payload, document templates targeting fellowship opportunities are high-probability vectors for social engineering.

2. **[Building-future-pandemic-preparedness-summary-policy-synthesis-COVID-G7.pdf (85fbfd174009...)](https://www.virustotal.com/gui/file/85fbfd17400969fe153836e91208a12cc382e63ef03f0f9a07d84dd2c7be0f82)**
   * **Verdict**: 0/74 Malicious (Undetected)
   * **Communicating Infrastructure**: [thebritishacademy.ac.uk](https://www.virustotal.com/gui/domain/thebritishacademy.ac.uk)
   * **Analysis**: A legitimate or benign policy synthesis document regarding COVID-19 pandemic preparedness. PDF documents referencing sensitive government or G7 policy research require verification to ensure they do not contain hidden external PDF action triggers or malicious hyperlink redirects.

3. **[/documents/25/Annual-Report-2003-2004.pdf (adacbe66f452...)](https://www.virustotal.com/gui/file/adacbe66f452451cfe50c0da1a29466aa8e0044b9e41d6650ea9c8f216a80602)**
   * **Verdict**: 0/74 Malicious (Undetected)
   * **Communicating Infrastructure**: [britac.ac.uk](https://www.virustotal.com/gui/domain/britac.ac.uk)
   * **Analysis**: Archival institutional document (Annual Report 2003-2004). Assessed as benign standard archival material hosted on official institutional paths.

4. **[ab6778e0d19d (ab6778e0d19d...)](https://www.virustotal.com/gui/file/ab6778e0d19df847a9157d77874190bd029fcb84cf7d4fab7e614c031a928ecc)**
   * **Verdict**: 0/76 Malicious (Undetected)
   * **Communicating Infrastructure**: [britac.ac.uk](https://www.virustotal.com/gui/domain/britac.ac.uk)
   * **Analysis**: Unnamed data blob/file hash communicating with [britac.ac.uk](https://www.virustotal.com/gui/domain/britac.ac.uk). Fully clean across vendor engines, likely representing standard static site media or script resources.

---

## V. Undetected/Benign Observations

### Domain Integrity & Subdomain Hygiene
An assessment of the subdomains and associated URLs indicates healthy, legitimate institutional infrastructure across the academic organizations.

#### Audited Domain Reputations:
* [biri.ac.uk](https://www.virustotal.com/gui/domain/biri.ac.uk): Clean (0/91 engine detections). Subdomains include active developmental web servers such as [digital.biri.ac.uk](https://www.virustotal.com/gui/domain/digital.biri.ac.uk).
* [britac.ac.uk](https://www.virustotal.com/gui/domain/britac.ac.uk): Clean (0/91 engine detections). Hosts administrative endpoints including [remote.britac.ac.uk](https://www.virustotal.com/gui/domain/remote.britac.ac.uk), [proc.britac.ac.uk](https://www.virustotal.com/gui/domain/proc.britac.ac.uk), [ols.britac.ac.uk](https://www.virustotal.com/gui/domain/ols.britac.ac.uk), and [email.britac.ac.uk](https://www.virustotal.com/gui/domain/email.britac.ac.uk).
* [britishacademy.ac.uk](https://www.virustotal.com/gui/domain/britishacademy.ac.uk): Clean (0/91 engine detections). Acts primarily as a primary apex/alias pointer resolving alongside [thebritishacademy.ac.uk](https://www.virustotal.com/gui/domain/thebritishacademy.ac.uk).
* [thebritishacademy.ac.uk](https://www.virustotal.com/gui/domain/thebritishacademy.ac.uk): Clean (0/91 engine detections). Houses publishing portals, research indices, and user authentication points such as [portal.thebritishacademy.ac.uk](https://www.virustotal.com/gui/domain/portal.thebritishacademy.ac.uk) and [journal.thebritishacademy.ac.uk](https://www.virustotal.com/gui/domain/journal.thebritishacademy.ac.uk).

#### Evaluated URLs (All Undetected):
All evaluated endpoints across target networks are clean, representing legitimate institutional content, academic research papers, grant applications, and publications:
* [http://dev.digital.biri.ac.uk/](https://www.virustotal.com/gui/url/ef8eb066f44b16755a140b2ce58f20697ab2e6a1b29b3237b1f47550d4d3d4ee) (0/92)
* [http://digital.biri.ac.uk/](https://www.virustotal.com/gui/url/f3e4d5c55ef355e2ac6cc4283d4754020dd06ceca2f44f0152f7f952f064fd47) (0/94)
* [http://biri.ac.uk/](https://www.virustotal.com/gui/url/425f585fa65516b3c89903a470e03b6911202ad134d65642b412daa94f6ce9bb) (0/97)
* [https://britac.ac.uk/](https://www.virustotal.com/gui/url/c3cb6d9fff4cc5f7f29215d5c94232bcc75416e2e2010829239a95c39ed59b9c) (0/92)
* [http://britac3.britac.ac.uk/](https://www.virustotal.com/gui/url/dc1d25dd1ca8626bcc548bc6dfee1e3777a06727c8ebf8db68c59a7360b12460) (0/92)
* [http://britac.ac.uk/](https://www.virustotal.com/gui/url/34768af1610d4234c57dac9191d194e4d59eee21822644d1dd5191f51373fa04) (0/92)
* [http://britac.ac.uk/pubs/dialogus/winfal.html](https://www.virustotal.com/gui/url/02d9214faf374e73e3a87bdbab63e00ecb9bcd92f4dc8b14511dd92a2f700bb6) (0/98)
* [http://britac.ac.uk/pubs/dialogus/polth.html](https://www.virustotal.com/gui/url/5f6190d3ad55dd4c2ff836969ab4fc58826373f5e3b5926647657cf1f6bf991c) (0/98)
* [http://britac.ac.uk/pubs/dialogus/wwomen.html](https://www.virustotal.com/gui/url/f04262d3904ec3b9addfd3df5f4b79b9732de2e557853cac8b0d7c6c37d6501c) (0/98)
* [http://mvw.britac.ac.uk/](https://www.virustotal.com/gui/url/b43db5aa51493bf002af7c3c95784737b57615e056cf3db4a8a36364cb01e591) (0/97)
* [http://britac.ac.uk/funding/awards/grants/srg99_00.cfm](https://www.virustotal.com/gui/url/8ea22f02ed4a2f97e799d518ef409648eca7a0b91a6eab50ef6483c8502ca3d4) (0/92)
* [http://britac.ac.uk/pubs/src/popper/part3b.html](https://www.virustotal.com/gui/url/09f49f1f10474abca376d43301f63414d965b48898b7c43db72000b8d4313d71) (0/90)
* [https://britac.ac.uk/ba-leverhulme-small-research-grants](https://www.virustotal.com/gui/url/73c5103d3d0766267fd6a940caa33723076a7f52e971c168c4bd83919fa4f489) (0/88)
* [http://thebritishacademy.ac.uk/](https://www.virustotal.com/gui/url/1c92c61128aa7903af7652603b4c68e22ee91e85ee8aec7b0b09b2e18007af8e) (0/92)
* [https://thebritishacademy.ac.uk/](https://www.virustotal.com/gui/url/6e98ff7ce2dcf96dd59e21ac7a54d4624c569961775b85202725b53fdcc50d90) (0/92)
* [https://www.thebritishacademy.ac.uk/](https://www.virustotal.com/gui/url/fc371712689bc84759503e1c2e935a21b75499792a31054d4984844c77465aab) (0/92)
* [https://thebritishacademy.ac.uk/documents/287/Cognitive-Benefits-Language-Learning-Final-Report.pdf](https://www.virustotal.com/gui/url/87ff6c9a86c80aa846c8f219ab67a686f6aec830cd67d489d007b3a893384b0c) (0/93)
* [http://portal.thebritishacademy.ac.uk/](https://www.virustotal.com/gui/url/4e3bc85ad5a00cee544b8b9e8528ef27c0a3d7cb2aeda528eeeeeb94d6ffb5a9) (0/95)
* [http://www.thebritishacademy.ac.uk/](https://www.virustotal.com/gui/url/4e2cb9023a0812f3e8cd53732336ab2adb23524b646fa7b310c210eab26c214e) (0/95)
* [https://thebritishacademy.ac.uk/policy-and-research/british-academy-shape-observatory/shape-in-numbers/](https://www.virustotal.com/gui/url/c9a0fc25e1efda195b42cadae07666eca941994243a646a0ffaafdf702585c6d) (0/94)
* [https://thebritishacademy.ac.uk/social-sciences/](https://www.virustotal.com/gui/url/615a52db01e50b40f561d69a14bff6a5296037a26850c9992fa33e5054992c78) (0/98)
* [http://thebritishacademy.ac.uk/pubs/dialogus/winfal.html](https://www.virustotal.com/gui/url/a9be4bbceb4e03857957846f3b7d7258dc36262e1a8eca46a7c2ab16f916f5db) (0/98)
* [https://thebritishacademy.ac.uk/publications/stress-work/](https://www.virustotal.com/gui/url/453aff00641abdc08efd88972f522b81fb23d63335036f02f378a2cb23c783d2) (0/98)
* [http://publications.thebritishacademy.ac.uk/](https://www.virustotal.com/gui/url/9604921dad316830e816e3d1bbaf3e18b4eca58cd873e463ab53611616cf324d) (0/98)
* [https://thebritishacademy.ac.uk/publications/society-counts-quantitative-studies-social-sciences-and-humanities/](https://www.virustotal.com/gui/url/129a8ce63e4fcba66c3147fd0acb6dbb9d288828a51f3c12a70c38866cbc9d74) (0/97)
* [https://thebritishacademy.ac.uk/fellows/musicology-ethnomusicology/](https://www.virustotal.com/gui/url/7ab5a710fbb9dd7b05774f1fe5a716001b36a551055f3ce4d399e77e2877c900) (0/97)
* [https://thebritishacademy.ac.uk/kinds-people-moving-targets/](https://www.virustotal.com/gui/url/6dc69c1d5643953eb65c30fe66a0a405bd0e84a2aa82ee1b77c3f5aefcccb138) (0/97)
* [https://thebritishacademy.ac.uk/node/4660/](https://www.virustotal.com/gui/url/9bf32ebd585eed4ae2e8f1b9dfa9bdf3b8c1db035b368feceec4d57bc54a2647) (0/96)

### Conclusion
Currently, no malicious activity or active compromise is detected across the monitored domain targets. Security operations teams should maintain routine logging on portal endpoints like [portal.thebritishacademy.ac.uk](https://www.virustotal.com/gui/domain/portal.thebritishacademy.ac.uk) and continue periodic hunting against document lure parameters.

---

## Target (DOMAIN): [biri.ac.uk](https://www.virustotal.com/gui/domain/biri.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://dev.digital.biri.ac.uk/](https://www.virustotal.com/gui/url/ef8eb066f44b16755a140b2ce58f20697ab2e6a1b29b3237b1f47550d4d3d4ee) *(Verdict: 0/92 malicious)*
  - [http://digital.biri.ac.uk/](https://www.virustotal.com/gui/url/f3e4d5c55ef355e2ac6cc4283d4754020dd06ceca2f44f0152f7f952f064fd47) *(Verdict: 0/94 malicious)*
  - [http://biri.ac.uk/](https://www.virustotal.com/gui/url/425f585fa65516b3c89903a470e03b6911202ad134d65642b412daa94f6ce9bb) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [62.1.171.122](https://www.virustotal.com/gui/ip-address/62.1.171.122) *(Date: 2025-07-27)*
  - [78.157.217.11](https://www.virustotal.com/gui/ip-address/78.157.217.11) *(Date: 2025-05-26)*
- **Subdomains**:
  - [digital.biri.ac.uk](https://www.virustotal.com/gui/domain/digital.biri.ac.uk)
---
## Target (DOMAIN): [britac.ac.uk](https://www.virustotal.com/gui/domain/britac.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://britac.ac.uk/](https://www.virustotal.com/gui/url/c3cb6d9fff4cc5f7f29215d5c94232bcc75416e2e2010829239a95c39ed59b9c) *(Verdict: 0/92 malicious)*
  - [http://britac3.britac.ac.uk/](https://www.virustotal.com/gui/url/dc1d25dd1ca8626bcc548bc6dfee1e3777a06727c8ebf8db68c59a7360b12460) *(Verdict: 0/92 malicious)*
  - [http://britac.ac.uk/](https://www.virustotal.com/gui/url/34768af1610d4234c57dac9191d194e4d59eee21822644d1dd5191f51373fa04) *(Verdict: 0/92 malicious)*
  - [http://britac.ac.uk/pubs/dialogus/winfal.html](https://www.virustotal.com/gui/url/02d9214faf374e73e3a87bdbab63e00ecb9bcd92f4dc8b14511dd92a2f700bb6) *(Verdict: 0/98 malicious)*
  - [http://britac.ac.uk/pubs/dialogus/polth.html](https://www.virustotal.com/gui/url/5f6190d3ad55dd4c2ff836969ab4fc58826373f5e3b5926647657cf1f6bf991c) *(Verdict: 0/98 malicious)*
  - [http://britac.ac.uk/pubs/dialogus/wwomen.html](https://www.virustotal.com/gui/url/f04262d3904ec3b9addfd3df5f4b79b9732de2e557853cac8b0d7c6c37d6501c) *(Verdict: 0/98 malicious)*
  - [http://mvw.britac.ac.uk/](https://www.virustotal.com/gui/url/b43db5aa51493bf002af7c3c95784737b57615e056cf3db4a8a36364cb01e591) *(Verdict: 0/97 malicious)*
  - [http://britac.ac.uk/funding/awards/grants/srg99_00.cfm](https://www.virustotal.com/gui/url/8ea22f02ed4a2f97e799d518ef409648eca7a0b91a6eab50ef6483c8502ca3d4) *(Verdict: 0/92 malicious)*
  - [http://britac.ac.uk/pubs/src/popper/part3b.html](https://www.virustotal.com/gui/url/09f49f1f10474abca376d43301f63414d965b48898b7c43db72000b8d4313d71) *(Verdict: 0/90 malicious)*
  - [https://britac.ac.uk/ba-leverhulme-small-research-grants](https://www.virustotal.com/gui/url/73c5103d3d0766267fd6a940caa33723076a7f52e971c168c4bd83919fa4f489) *(Verdict: 0/88 malicious)*
- **Communicating Malicious Files**:
  - [ab6778e0d19d (ab6778e0d19d...)](https://www.virustotal.com/gui/file/ab6778e0d19df847a9157d77874190bd029fcb84cf7d4fab7e614c031a928ecc) *(Verdict: 0/76 malicious)*
  - [/documents/25/Annual-Report-2003-2004.pdf (adacbe66f452...)](https://www.virustotal.com/gui/file/adacbe66f452451cfe50c0da1a29466aa8e0044b9e41d6650ea9c8f216a80602) *(Verdict: 0/74 malicious)*
- **IP / Domain Resolutions**:
  - [18.200.179.139](https://www.virustotal.com/gui/ip-address/18.200.179.139) *(Date: 2020-06-02)*
  - [176.34.176.53](https://www.virustotal.com/gui/ip-address/176.34.176.53) *(Date: 2019-11-13)*
  - [194.233.195.129](https://www.virustotal.com/gui/ip-address/194.233.195.129) *(Date: 2018-12-01)*
  - [194.176.69.87](https://www.virustotal.com/gui/ip-address/194.176.69.87) *(Date: 2016-04-27)*
  - [194.168.19.37](https://www.virustotal.com/gui/ip-address/194.168.19.37) *(Date: 2015-06-18)*
- **Subdomains**:
  - [mvw.britac.ac.uk](https://www.virustotal.com/gui/domain/mvw.britac.ac.uk)
  - [autodiscover.britac.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.britac.ac.uk)
  - [languagemap.britac.ac.uk](https://www.virustotal.com/gui/domain/languagemap.britac.ac.uk)
  - [blog.britac.ac.uk](https://www.virustotal.com/gui/domain/blog.britac.ac.uk)
  - [egap.britac.ac.uk](https://www.virustotal.com/gui/domain/egap.britac.ac.uk)
  - [email.britac.ac.uk](https://www.virustotal.com/gui/domain/email.britac.ac.uk)
  - [ols.britac.ac.uk](https://www.virustotal.com/gui/domain/ols.britac.ac.uk)
  - [proc.britac.ac.uk](https://www.virustotal.com/gui/domain/proc.britac.ac.uk)
  - [remote.britac.ac.uk](https://www.virustotal.com/gui/domain/remote.britac.ac.uk)
  - [britac3.britac.ac.uk](https://www.virustotal.com/gui/domain/britac3.britac.ac.uk)
  - [britac.ac.uk](https://www.virustotal.com/gui/domain/britac.ac.uk)
  - [www.britac.ac.uk](https://www.virustotal.com/gui/domain/www.britac.ac.uk)
---
## Target (DOMAIN): [britishacademy.ac.uk](https://www.virustotal.com/gui/domain/britishacademy.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [18.200.179.139](https://www.virustotal.com/gui/ip-address/18.200.179.139) *(Date: 2021-04-08)*
  - [176.34.176.53](https://www.virustotal.com/gui/ip-address/176.34.176.53) *(Date: 2019-08-24)*
- **Subdomains**:
  - [www.britishacademy.ac.uk](https://www.virustotal.com/gui/domain/www.britishacademy.ac.uk)
---
## Target (DOMAIN): [thebritishacademy.ac.uk](https://www.virustotal.com/gui/domain/thebritishacademy.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://thebritishacademy.ac.uk/](https://www.virustotal.com/gui/url/1c92c61128aa7903af7652603b4c68e22ee91e85ee8aec7b0b09b2e18007af8e) *(Verdict: 0/92 malicious)*
  - [https://thebritishacademy.ac.uk/](https://www.virustotal.com/gui/url/6e98ff7ce2dcf96dd59e21ac7a54d4624c569961775b85202725b53fdcc50d90) *(Verdict: 0/92 malicious)*
  - [https://www.thebritishacademy.ac.uk/](https://www.virustotal.com/gui/url/fc371712689bc84759503e1c2e935a21b75499792a31054d4984844c77465aab) *(Verdict: 0/92 malicious)*
  - [https://thebritishacademy.ac.uk/documents/287/Cognitive-Benefits-Language-Learning-Final-Report.pdf](https://www.virustotal.com/gui/url/87ff6c9a86c80aa846c8f219ab67a686f6aec830cd67d489d007b3a893384b0c) *(Verdict: 0/93 malicious)*
  - [http://portal.thebritishacademy.ac.uk/](https://www.virustotal.com/gui/url/4e3bc85ad5a00cee544b8b9e8528ef27c0a3d7cb2aeda528eeeeeb94d6ffb5a9) *(Verdict: 0/95 malicious)*
  - [http://www.thebritishacademy.ac.uk/](https://www.virustotal.com/gui/url/4e2cb9023a0812f3e8cd53732336ab2adb23524b646fa7b310c210eab26c214e) *(Verdict: 0/95 malicious)*
  - [https://thebritishacademy.ac.uk/policy-and-research/british-academy-shape-observatory/shape-in-numbers/](https://www.virustotal.com/gui/url/c9a0fc25e1efda195b42cadae07666eca941994243a646a0ffaafdf702585c6d) *(Verdict: 0/94 malicious)*
  - [https://thebritishacademy.ac.uk/social-sciences/](https://www.virustotal.com/gui/url/615a52db01e50b40f561d69a14bff6a5296037a26850c9992fa33e5054992c78) *(Verdict: 0/98 malicious)*
  - [http://thebritishacademy.ac.uk/pubs/dialogus/winfal.html](https://www.virustotal.com/gui/url/a9be4bbceb4e03857957846f3b7d7258dc36262e1a8eca46a7c2ab16f916f5db) *(Verdict: 0/98 malicious)*
  - [https://thebritishacademy.ac.uk/publications/stress-work/](https://www.virustotal.com/gui/url/453aff00641abdc08efd88972f522b81fb23d63335036f02f378a2cb23c783d2) *(Verdict: 0/98 malicious)*
  - [http://publications.thebritishacademy.ac.uk/](https://www.virustotal.com/gui/url/9604921dad316830e816e3d1bbaf3e18b4eca58cd873e463ab53611616cf324d) *(Verdict: 0/98 malicious)*
  - [https://thebritishacademy.ac.uk/publications/society-counts-quantitative-studies-social-sciences-and-humanities/](https://www.virustotal.com/gui/url/129a8ce63e4fcba66c3147fd0acb6dbb9d288828a51f3c12a70c38866cbc9d74) *(Verdict: 0/97 malicious)*
  - [https://thebritishacademy.ac.uk/fellows/musicology-ethnomusicology/](https://www.virustotal.com/gui/url/7ab5a710fbb9dd7b05774f1fe5a716001b36a551055f3ce4d399e77e2877c900) *(Verdict: 0/97 malicious)*
  - [https://thebritishacademy.ac.uk/kinds-people-moving-targets/](https://www.virustotal.com/gui/url/6dc69c1d5643953eb65c30fe66a0a405bd0e84a2aa82ee1b77c3f5aefcccb138) *(Verdict: 0/97 malicious)*
  - [https://thebritishacademy.ac.uk/node/4660/](https://www.virustotal.com/gui/url/9bf32ebd585eed4ae2e8f1b9dfa9bdf3b8c1db035b368feceec4d57bc54a2647) *(Verdict: 0/96 malicious)*
- **Communicating Malicious Files**:
  - [vnd.openxmlformats-officedocument.wordprocessingml.document;%20name="BA%20Fellowships%20ad.docx"&N=BA%20Fellowships%20ad.docx&attachment=q&XSS=3 (8519a9fb101a...)](https://www.virustotal.com/gui/file/8519a9fb101afb00efc4daf80f286ad5c5d55d5ee3eb938e4c7e5fa224e87564) *(Verdict: 0/76 malicious)*
  - [Building-future-pandemic-preparedness-summary-policy-synthesis-COVID-G7.pdf (85fbfd174009...)](https://www.virustotal.com/gui/file/85fbfd17400969fe153836e91208a12cc382e63ef03f0f9a07d84dd2c7be0f82) *(Verdict: 0/74 malicious)*
- **IP / Domain Resolutions**:
  - [18.200.179.139](https://www.virustotal.com/gui/ip-address/18.200.179.139) *(Date: 2020-05-28)*
  - [176.34.176.53](https://www.virustotal.com/gui/ip-address/176.34.176.53) *(Date: 2019-11-13)*
- **Subdomains**:
  - [brand.thebritishacademy.ac.uk](https://www.virustotal.com/gui/domain/brand.thebritishacademy.ac.uk)
  - [portal.thebritishacademy.ac.uk](https://www.virustotal.com/gui/domain/portal.thebritishacademy.ac.uk)
  - [giving.thebritishacademy.ac.uk](https://www.virustotal.com/gui/domain/giving.thebritishacademy.ac.uk)
  - [emailtest.thebritishacademy.ac.uk](https://www.virustotal.com/gui/domain/emailtest.thebritishacademy.ac.uk)
  - [collectionsindex.thebritishacademy.ac.uk](https://www.virustotal.com/gui/domain/collectionsindex.thebritishacademy.ac.uk)
  - [journal.thebritishacademy.ac.uk](https://www.virustotal.com/gui/domain/journal.thebritishacademy.ac.uk)
  - [thebritishacademy.ac.uk](https://www.virustotal.com/gui/domain/thebritishacademy.ac.uk)
  - [publications-dev.thebritishacademy.ac.uk](https://www.virustotal.com/gui/domain/publications-dev.thebritishacademy.ac.uk)
  - [collections.thebritishacademy.ac.uk](https://www.virustotal.com/gui/domain/collections.thebritishacademy.ac.uk)
  - [email.thebritishacademy.ac.uk](https://www.virustotal.com/gui/domain/email.thebritishacademy.ac.uk)
  - [archive.thebritishacademy.ac.uk](https://www.virustotal.com/gui/domain/archive.thebritishacademy.ac.uk)
  - [amp.thebritishacademy.ac.uk](https://www.virustotal.com/gui/domain/amp.thebritishacademy.ac.uk)
  - [languagemap.thebritishacademy.ac.uk](https://www.virustotal.com/gui/domain/languagemap.thebritishacademy.ac.uk)
  - [publications.thebritishacademy.ac.uk](https://www.virustotal.com/gui/domain/publications.thebritishacademy.ac.uk)
  - [www.thebritishacademy.ac.uk](https://www.virustotal.com/gui/domain/www.thebritishacademy.ac.uk)
---