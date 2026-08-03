# GTI Analysis Report
Generated on: 2026-07-31 13:18:38


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation of `mctimoney-college.ac.uk`

**Report Date:** July 31, 2026  
**Prepared By:** Senior Cyber Threat Intelligence Analyst  
**Target Assessed:** [mctimoney-college.ac.uk](https://www.virustotal.com/gui/domain/mctimoney-college.ac.uk)  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the domain [mctimoney-college.ac.uk](https://www.virustotal.com/gui/domain/mctimoney-college.ac.uk), an educational domain registered under the UK higher education namespace (`.ac.uk`). Aggregated telemetry across **91 security vendors** indicates a verdict of **UNDETECTED / CLEAN** with an overall severity rating of **NONE (0/91)**.

Analytic review of historical domain infrastructure, resolution history spanning from 2020 through 2024, associated subdomains, and communicating endpoints reveals an operational higher-education web footprint without active malicious indicators, malware distribution channels, or command-and-control (C2) infrastructure. 

While the direct threat vector score is currently zero, the presence of subdomains exposed to external services—such as legacy communications endpoints ([lync.mctimoney-college.ac.uk](https://www.virustotal.com/gui/domain/lync.mctimoney-college.ac.uk)), development environments ([dev.mctimoney-college.ac.uk](https://www.virustotal.com/gui/domain/dev.mctimoney-college.ac.uk)), and file transfer protocols ([ftp.mctimoney-college.ac.uk](https://www.virustotal.com/gui/domain/ftp.mctimoney-college.ac.uk))—represents an external attack surface that requires periodic threat surface management.

---

## II. Threat Actors and Campaigns

### Threat Actor & Campaign Analysis
Based on current global threat intelligence databases and VirusTotal telemetry, **no specific Threat Actors or active Cyber Campaigns** have been associated with [mctimoney-college.ac.uk](https://www.virustotal.com/gui/domain/mctimoney-college.ac.uk). 

### Threat Landscape Context
Although no threat attribution exists in the current dataset, academic domains (`.ac.uk`) are historically targeted by opportunistic and state-sponsored threat groups for:
1. **Credential Harvesting:** Targeting portals such as [my.mctimoney-college.ac.uk](https://www.virustotal.com/gui/domain/my.mctimoney-college.ac.uk), [webmail.mctimoney-college.ac.uk](https://www.virustotal.com/gui/domain/webmail.mctimoney-college.ac.uk), and [students.mctimoney-college.ac.uk](https://www.virustotal.com/gui/domain/students.mctimoney-college.ac.uk) via phishing attacks to gain initial access to academic networks.
2. **Infrastructure Exploitation:** Leveraging legacy services like [ftp.mctimoney-college.ac.uk](https://www.virustotal.com/gui/domain/ftp.mctimoney-college.ac.uk) or unpatched development servers like [dev.mctimoney-college.ac.uk](https://www.virustotal.com/gui/domain/dev.mctimoney-college.ac.uk) for unauthorized data staging or secondary payload hosting.
3. **Mail Spoofing/Abuse:** Utilizing third-party mail distribution gateways like [mg.mctimoney-college.ac.uk](https://www.virustotal.com/gui/domain/mg.mctimoney-college.ac.uk) (Mailgun service) if SPF/DKIM/DMARC policies are misconfigured.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Recommendations

1. **Attack Surface Management & Subdomain Decommissioning:**
   - Audit legacy infrastructure such as [lync.mctimoney-college.ac.uk](https://www.virustotal.com/gui/domain/lync.mctimoney-college.ac.uk), [lyncdiscover.mctimoney-college.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.mctimoney-college.ac.uk), and [sip.mctimoney-college.ac.uk](https://www.virustotal.com/gui/domain/sip.mctimoney-college.ac.uk). Decommission DNS records if Skype for Business / Lync services are no longer actively utilized.
   - Restrict access to [dev.mctimoney-college.ac.uk](https://www.virustotal.com/gui/domain/dev.mctimoney-college.ac.uk) via IP whitelisting or VPN to prevent public discovery of development builds.
   - Enforce secure protocol enforcement (SFTP/FTPS) and strict access controls on [ftp.mctimoney-college.ac.uk](https://www.virustotal.com/gui/domain/ftp.mctimoney-college.ac.uk).

2. **Mail Domain Protection:**
   - Ensure stringent SPF, DKIM, and DMARC (`p=reject`) policies are configured for transactional mail domains like [mg.mctimoney-college.ac.uk](https://www.virustotal.com/gui/domain/mg.mctimoney-college.ac.uk) and primary mail servers like [mailserver.mctimoney-college.ac.uk](https://www.virustotal.com/gui/domain/mailserver.mctimoney-college.ac.uk) to prevent domain spoofing.

3. **Infrastructure Monitoring:**
   - Monitor historical hosting IP addresses ([109.228.34.203](https://www.virustotal.com/gui/ip-address/109.228.34.203), [92.205.183.4](https://www.virustotal.com/gui/ip-address/92.205.183.4), [185.151.30.155](https://www.virustotal.com/gui/ip-address/185.151.30.155), [151.106.39.176](https://www.virustotal.com/gui/ip-address/151.106.39.176), [212.48.74.120](https://www.virustotal.com/gui/ip-address/212.48.74.120)) for unexpected change in hosting providers or DNS hijacking attempts.

### Draft Detection Syntax (YARA)

Because no malicious files were identified within the target dataset, the following proactive YARA rule is established for threat hunting to detect unauthorized phishing landing pages or rogue scripts attempting to spoof [mctimoney-college.ac.uk](https://www.virustotal.com/gui/domain/mctimoney-college.ac.uk) authentication portals:

```yara
rule Hunt_Academic_Portal_Phishing_LandingPage {
    meta:
        description = "Proactive threat hunting rule to detect spoofed login portals targeting McTimoney College domain infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
        reference = "mctimoney-college.ac.uk"
    strings:
        $domain = "mctimoney-college.ac.uk" ascii wide nocase
        $login_pwd = "type=\"password\"" ascii wide nocase
        $login_form = "<form" ascii wide nocase
        $phish_pattern1 = "my.mctimoney-college.ac.uk" ascii wide nocase
        $phish_pattern2 = "webmail.mctimoney-college.ac.uk" ascii wide nocase
        $ext_post = "action=\"http" ascii wide nocase
    condition:
        uint16(0) == 0x3C21 or uint16(0) == 0x6874 // Check for HTML ('<!' or 'ht')
        and $domain
        and $login_form
        and $login_pwd
        and (1 of ($phish_pattern*))
        and $ext_post
}
```

### Network Blocklist Candidates

*   **Malicious IPs:** None identified. (All evaluated host resolutions show zero vendor flags).
*   **Malicious Domains:** None identified. (All subdomains show zero vendor flags).
*   **Recommended Monitoring/Allowlisting Scope:** The infrastructure listed below should be maintained on monitoring lists (and baseline allowlists) rather than active blocklists:
    *   Primary Domain: [mctimoney-college.ac.uk](https://www.virustotal.com/gui/domain/mctimoney-college.ac.uk)
    *   Key Service IPs: [109.228.34.203](https://www.virustotal.com/gui/ip-address/109.228.34.203), [92.205.183.4](https://www.virustotal.com/gui/ip-address/92.205.183.4), [185.151.30.155](https://www.virustotal.com/gui/ip-address/185.151.30.155), [151.106.39.176](https://www.virustotal.com/gui/ip-address/151.106.39.176), [212.48.74.120](https://www.virustotal.com/gui/ip-address/212.48.74.120)

---

## IV. Key Threats Identified

Evaluation of target data indicates **zero high-severity, medium-severity, or low-severity threats**.

| Risk Severity | Object / File / Hash | Category | Detections | Assessment |
| :--- | :--- | :--- | :--- | :--- |
| **CRITICAL** | None | N/A | 0 / 0 | No active malware or exploit kits found. |
| **HIGH** | None | N/A | 0 / 0 | No C2 infrastructure or phishing pages found. |
| **MEDIUM** | None | N/A | 0 / 0 | No suspicious staging scripts or binaries found. |
| **LOW / INFORMATIONAL** | Subdomain Exposure | Attack Surface | 0 / 91 | Exposure of legacy and service subdomains (FTP, Dev, Lync). |

---

## V. Undetected / Benign Observations

All evaluated endpoints, subdomains, URLs, and historical IP resolutions associated with [mctimoney-college.ac.uk](https://www.virustotal.com/gui/domain/mctimoney-college.ac.uk) were determined to be benign and undetected by security engines.

### 1. Evaluated Web Endpoints & URLs (All 0 Detection Flags)
The following web resources were evaluated across security vendors (ranging from 0/92 to 0/98 detection rates) and confirmed as legitimate institutional pages:
*   [https://mctimoney-college.ac.uk/](https://www.virustotal.com/gui/url/a51d2f67ec9a3476202e522d14bcb7ecd3f68f7ebe800f98fe3bd13980943b6a) – Primary landing page.
*   [http://mctimoney-college.ac.uk/](https://www.virustotal.com/gui/url/41b057283896b87ed8768c899b491d8f0c6f6f57bfbe62ea545cd682e22ce2be) – Standard HTTP redirect page.
*   [https://my.mctimoney-college.ac.uk/](https://www.virustotal.com/gui/url/6de99b048474326c942a9e17ad796df22d5a25df71645b9a43a575e47a8221e8) – Institutional user/student portal.
*   [https://mctimoney-college.ac.uk/locations/hong-kong/](https://www.virustotal.com/gui/url/146a000fd3be2b12c94a9a5c910058bfe6ff4ac36a44352c6ead86e46e1755b0) – Regional location resource.
*   [https://mctimoney-college.ac.uk/locations/ireland/](https://www.virustotal.com/gui/url/3ff143405238932ea6d9d5a611a8475b61339043d5691db3c4fb673f71baf801) – Regional location resource.
*   [https://mctimoney-college.ac.uk/study/undergraduate/graduate-certificate-in-animal-therapy/](https://www.virustotal.com/gui/url/ca4d90b4ec55e279501b0fefcb33793cb44e51665b29c9009553e4a14082ff9e) – Academic course information.
*   [https://mctimoney-college.ac.uk/apply/information-for-students/](https://www.virustotal.com/gui/url/d88ca10912b370248e16bea477ee16a448ffa921747c0009d19941cab180cdd6) – Student admissions portal.
*   [https://mctimoney-college.ac.uk/about/](https://www.virustotal.com/gui/url/fe3e4086a1d6d7dc3d2471c7997352ddcb8ad66747937fc5da395259bccd5945) – Institutional overview page.

### 2. Discovered Subdomain Infrastructure
Analysis identified 15 subdomains that reflect normal organizational operations:
*   **Web & Portal Services:** [www.mctimoney-college.ac.uk](https://www.virustotal.com/gui/domain/www.mctimoney-college.ac.uk), [mctimoney-college.ac.uk](https://www.virustotal.com/gui/domain/mctimoney-college.ac.uk), [my.mctimoney-college.ac.uk](https://www.virustotal.com/gui/domain/my.mctimoney-college.ac.uk), [students.mctimoney-college.ac.uk](https://www.virustotal.com/gui/domain/students.mctimoney-college.ac.uk), [alumni.mctimoney-college.ac.uk](https://www.virustotal.com/gui/domain/alumni.mctimoney-college.ac.uk), [chiropractic.mctimoney-college.ac.uk](https://www.virustotal.com/gui/domain/chiropractic.mctimoney-college.ac.uk), [go.mctimoney-college.ac.uk](https://www.virustotal.com/gui/domain/go.mctimoney-college.ac.uk).
*   **Email & Gateway Services:** [mg.mctimoney-college.ac.uk](https://www.virustotal.com/gui/domain/mg.mctimoney-college.ac.uk) (Mailgun transactional mail service), [webmail.mctimoney-college.ac.uk](https://www.virustotal.com/gui/domain/webmail.mctimoney-college.ac.uk), [mailserver.mctimoney-college.ac.uk](https://www.virustotal.com/gui/domain/mailserver.mctimoney-college.ac.uk).
*   **Development & File Services:** [dev.mctimoney-college.ac.uk](https://www.virustotal.com/gui/domain/dev.mctimoney-college.ac.uk), [ftp.mctimoney-college.ac.uk](https://www.virustotal.com/gui/domain/ftp.mctimoney-college.ac.uk).
*   **Unified Communications (VoIP/Lync):** [lync.mctimoney-college.ac.uk](https://www.virustotal.com/gui/domain/lync.mctimoney-college.ac.uk), [lyncdiscover.mctimoney-college.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.mctimoney-college.ac.uk), [sip.mctimoney-college.ac.uk](https://www.virustotal.com/gui/domain/sip.mctimoney-college.ac.uk).

### 3. Historical IP Resolutions
The domain resolves to several historical host IP addresses. None of these IP addresses exhibit current malicious flags:
*   [109.228.34.203](https://www.virustotal.com/gui/ip-address/109.228.34.203) (Observed: 2024-03-19)
*   [92.205.183.4](https://www.virustotal.com/gui/ip-address/92.205.183.4) (Observed: 2023-07-12)
*   [185.151.30.155](https://www.virustotal.com/gui/ip-address/185.151.30.155) (Observed: 2023-06-29)
*   [151.106.39.176](https://www.virustotal.com/gui/ip-address/151.106.39.176) (Observed: 2022-08-03)
*   [212.48.74.120](https://www.virustotal.com/gui/ip-address/212.48.74.120) (Observed: 2020-10-02)

**Conclusion:** [mctimoney-college.ac.uk](https://www.virustotal.com/gui/domain/mctimoney-college.ac.uk) presents a benign intelligence profile. Regular threat hunting and attack surface auditing should be maintained as standard security posture management.

---

## Target (DOMAIN): [mctimoney-college.ac.uk](https://www.virustotal.com/gui/domain/mctimoney-college.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://mctimoney-college.ac.uk/locations/hong-kong/](https://www.virustotal.com/gui/url/146a000fd3be2b12c94a9a5c910058bfe6ff4ac36a44352c6ead86e46e1755b0) *(Verdict: 0/92 malicious)*
  - [https://mctimoney-college.ac.uk/locations/ireland/](https://www.virustotal.com/gui/url/3ff143405238932ea6d9d5a611a8475b61339043d5691db3c4fb673f71baf801) *(Verdict: 0/92 malicious)*
  - [http://mctimoney-college.ac.uk/](https://www.virustotal.com/gui/url/41b057283896b87ed8768c899b491d8f0c6f6f57bfbe62ea545cd682e22ce2be) *(Verdict: 0/92 malicious)*
  - [https://mctimoney-college.ac.uk/](https://www.virustotal.com/gui/url/a51d2f67ec9a3476202e522d14bcb7ecd3f68f7ebe800f98fe3bd13980943b6a) *(Verdict: 0/92 malicious)*
  - [https://my.mctimoney-college.ac.uk/](https://www.virustotal.com/gui/url/6de99b048474326c942a9e17ad796df22d5a25df71645b9a43a575e47a8221e8) *(Verdict: 0/92 malicious)*
  - [https://mctimoney-college.ac.uk/study/undergraduate/graduate-certificate-in-animal-therapy/](https://www.virustotal.com/gui/url/ca4d90b4ec55e279501b0fefcb33793cb44e51665b29c9009553e4a14082ff9e) *(Verdict: 0/95 malicious)*
  - [https://mctimoney-college.ac.uk/apply/information-for-students/](https://www.virustotal.com/gui/url/d88ca10912b370248e16bea477ee16a448ffa921747c0009d19941cab180cdd6) *(Verdict: 0/98 malicious)*
  - [https://mctimoney-college.ac.uk/about/](https://www.virustotal.com/gui/url/fe3e4086a1d6d7dc3d2471c7997352ddcb8ad66747937fc5da395259bccd5945) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [109.228.34.203](https://www.virustotal.com/gui/ip-address/109.228.34.203) *(Date: 2024-03-19)*
  - [92.205.183.4](https://www.virustotal.com/gui/ip-address/92.205.183.4) *(Date: 2023-07-12)*
  - [185.151.30.155](https://www.virustotal.com/gui/ip-address/185.151.30.155) *(Date: 2023-06-29)*
  - [151.106.39.176](https://www.virustotal.com/gui/ip-address/151.106.39.176) *(Date: 2022-08-03)*
  - [212.48.74.120](https://www.virustotal.com/gui/ip-address/212.48.74.120) *(Date: 2020-10-02)*
- **Subdomains**:
  - [mctimoney-college.ac.uk](https://www.virustotal.com/gui/domain/mctimoney-college.ac.uk)
  - [mg.mctimoney-college.ac.uk](https://www.virustotal.com/gui/domain/mg.mctimoney-college.ac.uk)
  - [alumni.mctimoney-college.ac.uk](https://www.virustotal.com/gui/domain/alumni.mctimoney-college.ac.uk)
  - [go.mctimoney-college.ac.uk](https://www.virustotal.com/gui/domain/go.mctimoney-college.ac.uk)
  - [chiropractic.mctimoney-college.ac.uk](https://www.virustotal.com/gui/domain/chiropractic.mctimoney-college.ac.uk)
  - [students.mctimoney-college.ac.uk](https://www.virustotal.com/gui/domain/students.mctimoney-college.ac.uk)
  - [my.mctimoney-college.ac.uk](https://www.virustotal.com/gui/domain/my.mctimoney-college.ac.uk)
  - [webmail.mctimoney-college.ac.uk](https://www.virustotal.com/gui/domain/webmail.mctimoney-college.ac.uk)
  - [ftp.mctimoney-college.ac.uk](https://www.virustotal.com/gui/domain/ftp.mctimoney-college.ac.uk)
  - [mailserver.mctimoney-college.ac.uk](https://www.virustotal.com/gui/domain/mailserver.mctimoney-college.ac.uk)
  - [dev.mctimoney-college.ac.uk](https://www.virustotal.com/gui/domain/dev.mctimoney-college.ac.uk)
  - [lync.mctimoney-college.ac.uk](https://www.virustotal.com/gui/domain/lync.mctimoney-college.ac.uk)
  - [lyncdiscover.mctimoney-college.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.mctimoney-college.ac.uk)
  - [sip.mctimoney-college.ac.uk](https://www.virustotal.com/gui/domain/sip.mctimoney-college.ac.uk)
  - [www.mctimoney-college.ac.uk](https://www.virustotal.com/gui/domain/www.mctimoney-college.ac.uk)
---