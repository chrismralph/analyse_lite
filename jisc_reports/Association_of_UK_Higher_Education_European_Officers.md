# GTI Analysis Report
Generated on: 2026-07-31 12:47:22


## Executive AI Risk Report (Gemini)
# Threat Intelligence Executive Risk Report

## I. Executive Summary

This Executive Risk Report presents a strategic and tactical analysis of threat intelligence telemetry associated with the domain [heuro.ac.uk](https://www.virustotal.com/gui/domain/heuro.ac.uk). Based on automated security vendor assessments, historical DNS resolutions, and endpoint URL evaluations conducted via VirusTotal and Google Threat Intelligence (GTI), the target domain currently presents a **NONE / UNDETECTED** threat severity profile. Zero out of 91 security vendors flagged the domain as malicious or suspicious.

The infrastructure is associated with Higher Education European Officers (HEURO), a UK academic network entity operating on the `.ac.uk` top-level domain. Telemetry reveals a standard web application deployment running on a WordPress Content Management System (CMS), historically bound to IP address [185.151.30.172](https://www.virustotal.com/gui/ip-address/185.151.30.172). Analysis of associated endpoints—including public PDF uploads, registration portals, and conference details—revealed consistent clean verdicts across all scanning engines (0 malicious flags across 87–97 engines).

While no immediate malicious indicators, malicious file payloads, or active Command and Control (C2) operations were identified, public-facing CMS platforms (particularly WordPress environments hosting user-accessible `/wp-content/uploads/` directories) remain frequent targets for opportunistic exploitation, web shell placement, and phishing lures. Continued proactive monitoring and routine web application hardening are recommended.

---

## II. Threat Actors and Campaigns

Based on current threat intelligence telemetry, no specific **Threat Actors** or adversary groups (e.g., APT activity, cybercrime syndicates) have been attributed to [heuro.ac.uk](https://www.virustotal.com/gui/domain/heuro.ac.uk) or its resolved IP infrastructure [185.151.30.172](https://www.virustotal.com/gui/ip-address/185.151.30.172). Furthermore, there is no evidence indicating that this infrastructure is currently participating in active malware distribution, phishing campaigns, or coordinated denial-of-service operations.

### Strategic Context & Attack Surface Considerations
Although no specific campaign signatures match this domain, infrastructure belonging to the academic sector (`.ac.uk`) and utilizing common publishing paths (e.g., `/wp-content/uploads/`) is routinely evaluated by threat actors for:
* **Strategic Web Compromise (Watering Hole Attacks):** Leveraging academic trust to host malicious PDF lures or drive-by download vectors.
* **Credential Harvesting:** Exploiting administrative or user registration gateways like [https://heuro.ac.uk/registration-waiting-approval/](https://www.virustotal.com/gui/url/55e7d77a966e6cdde1ade5a482954693e1532a4d433aadfded61b7fb4fefc210) via vulnerability exploitation in underlying plugins.

At present, telemetry confirms no alignment with known active threat actor campaigns.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps

1. **WordPress CMS Hardening:**
   * Audit all plugins and core software associated with [heuro.ac.uk](https://www.virustotal.com/gui/domain/heuro.ac.uk) to mitigate vulnerability risks common to WordPress sites.
   * Restrict execution of PHP and executable scripts within the `/wp-content/uploads/` directory to prevent potential web shell deployment.

2. **Access Control & Endpoint Monitoring:**
   * Secure administrative endpoints such as [https://heuro.ac.uk/registration-waiting-approval/](https://www.virustotal.com/gui/url/55e7d77a966e6cdde1ade5a482954693e1532a4d433aadfded61b7fb4fefc210) behind Multi-Factor Authentication (MFA) and rate-limiting rules.

3. **Proactive Scanning:**
   * Implement continuous integration checks for hosted document uploads (e.g., [https://heuro.ac.uk/wp-content/uploads/HEURO-Bonn-Overseas-Mission-Programme-Final.pdf](https://www.virustotal.com/gui/url/d4a243a791c9590e29a181fd33b705b3c3bd34835f5be62562faf622165e99e7) and [https://heuro.ac.uk/wp-content/uploads/Newcomers-event-Programme-2022.pdf](https://www.virustotal.com/gui/url/3c27a8bc973ceb247fa07fb077c2f838043869628a9745bb052b0bddd431977c)) to detect weaponized PDF objects (embedded JavaScript, auto-open actions) prior to public availability.

### YARA Detection Syntax
To proactively detect potential weaponization of PDF documents or unauthorized script executions within educational portals hosting similar content, the following YARA rule is provided for file-based hunting:

```yara
rule Suspicious_PDF_Embedded_Actions {
    meta:
        description = "Detects PDF files containing suspicious auto-execution or embedded JavaScript streams often used in maldoc campaigns"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
        reference = "Internal Threat Intelligence Threat Hunting"

    strings:
        $pdf_header = "%PDF-"
        $js1 = "/JavaScript" ascii wide nocase
        $js2 = "/JS" ascii wide nocase
        $action1 = "/AA" ascii wide nocase
        $action2 = "/OpenAction" ascii wide nocase
        $embed = "/EmbeddedFile" ascii wide nocase

    condition:
        $pdf_header at 0 and
        (any of ($js*) and any of ($action*)) or
        ($embed and any of ($action*))
}
```

### Network Blocklist Candidates
* **Active Malicious Blocking Candidates:** None. (No malicious IPs or domains were identified in this telemetry dataset).
* **Infrastructure Monitoring Targets (Allowlist / Observe List):**
  * **Domain:** [heuro.ac.uk](https://www.virustotal.com/gui/domain/heuro.ac.uk)
  * **IP Address:** [185.151.30.172](https://www.virustotal.com/gui/ip-address/185.151.30.172)

---

## IV. Key Threats Identified

The threat landscape evaluation categorizes findings by risk level based on multi-engine analysis:

### Critical Severity
* *No threats detected.*

### High Severity
* *No threats detected.*

### Medium Severity
* *No threats detected.*

### Low / Potential Exposure Risks
* **Exposed Web Directories & Registration Gateways:**
  * Endpoint: [https://heuro.ac.uk/registration-waiting-approval/](https://www.virustotal.com/gui/url/55e7d77a966e6cdde1ade5a482954693e1532a4d433aadfded61b7fb4fefc210)
  * Severity: Low (Informational)
  * Risk Factor: Public exposure of registration workflow endpoints can allow unauthenticated threat actors to perform automated reconnaissance, account enumeration, or test registration bypass vulnerabilities.

* **Public Document Upload Storage:**
  * Endpoints:
    * [https://heuro.ac.uk/wp-content/uploads/HEURO-Bonn-Overseas-Mission-Programme-Final.pdf](https://www.virustotal.com/gui/url/d4a243a791c9590e29a181fd33b705b3c3bd34835f5be62562faf622165e99e7)
    * [https://heuro.ac.uk/wp-content/uploads/Newcomers-event-Programme-2022.pdf](https://www.virustotal.com/gui/url/3c27a8bc973ceb247fa07fb077c2f838043869628a9745bb052b0bddd431977c)
  * Severity: Low (Informational)
  * Risk Factor: Unrestricted directory upload structures, if misconfigured, can lead to arbitrary file upload vulnerabilities.

*Note: No specific malicious file hashes (MD5, SHA-1, SHA-256) were flagged in the dataset.*

---

## V. Undetected/Benign Observations

All analyzed URLs, endpoints, and structural subdomains returned clean security vendor assessments, corroborating that [heuro.ac.uk](https://www.virustotal.com/gui/domain/heuro.ac.uk) currently represents benign operational infrastructure.

### Detailed Endpoint Assessment

| Endpoint URL | Vendor Detection Verdict | Functional Assessment |
| :--- | :--- | :--- |
| [https://heuro.ac.uk/](https://www.virustotal.com/gui/url/8521b14714a2a85159a1bcd7603336c705fb5a69fafcfaa6f4e976354250f770) | **0/94 Malicious** | Primary landing domain for Higher Education European Officers. Standard benign response. |
| [https://heuro.ac.uk/about-us/](https://www.virustotal.com/gui/url/e356ca5e277dd55312c5f06a50ee652a46e8b3d4121657b24efd60a0dfd423cc) | **0/97 Malicious** | Static organizational informational page. No dynamic scripting anomalies. |
| [https://heuro.ac.uk/event/heuro-annual-conference-2022/](https://www.virustotal.com/gui/url/41da9993a43efbe6151ada843a26e974deac54d9fa36fd14d66e2388692f9d4e) | **0/87 Malicious** | Legacy conference event page. No embedded exploit payloads or redirects detected. |
| [https://heuro.ac.uk/registration-waiting-approval/](https://www.virustotal.com/gui/url/55e7d77a966e6cdde1ade5a482954693e1532a4d433aadfded61b7fb4fefc210) | **0/93 Malicious** | Standard user registration portal response page. |
| [https://heuro.ac.uk/wp-content/uploads/HEURO-Bonn-Overseas-Mission-Programme-Final.pdf](https://www.virustotal.com/gui/url/d4a243a791c9590e29a181fd33b705b3c3bd34835f5be62562faf622165e99e7) | **0/92 Malicious** | Legitimate PDF document detailing overseas mission programming. |
| [https://heuro.ac.uk/wp-content/uploads/Newcomers-event-Programme-2022.pdf](https://www.virustotal.com/gui/url/3c27a8bc973ceb247fa07fb077c2f838043869628a9745bb052b0bddd431977c) | **0/90 Malicious** | Legitimate PDF document containing event schedule information. |

### Infrastructure & Subdomain Details
* **Domain:** [heuro.ac.uk](https://www.virustotal.com/gui/domain/heuro.ac.uk)
* **IP Resolution:** [185.151.30.172](https://www.virustotal.com/gui/ip-address/185.151.30.172) (Recorded resolution date: March 7, 2021). Hosting provider aligns with standard UK educational/web hosting infrastructure.
* **Subdomains:** Standard domain identity maintained with no malicious subdomains identified.

### Conclusion
The target domain [heuro.ac.uk](https://www.virustotal.com/gui/domain/heuro.ac.uk) displays a clean security baseline with no indication of active compromise or weaponization. Regular vulnerability scanning and standard CMS security maintenance are recommended to preserve this posture.

---

## Target (DOMAIN): [heuro.ac.uk](https://www.virustotal.com/gui/domain/heuro.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://heuro.ac.uk/wp-content/uploads/HEURO-Bonn-Overseas-Mission-Programme-Final.pdf](https://www.virustotal.com/gui/url/d4a243a791c9590e29a181fd33b705b3c3bd34835f5be62562faf622165e99e7) *(Verdict: 0/92 malicious)*
  - [https://heuro.ac.uk/about-us/](https://www.virustotal.com/gui/url/e356ca5e277dd55312c5f06a50ee652a46e8b3d4121657b24efd60a0dfd423cc) *(Verdict: 0/97 malicious)*
  - [https://heuro.ac.uk/](https://www.virustotal.com/gui/url/8521b14714a2a85159a1bcd7603336c705fb5a69fafcfaa6f4e976354250f770) *(Verdict: 0/94 malicious)*
  - [https://heuro.ac.uk/wp-content/uploads/Newcomers-event-Programme-2022.pdf](https://www.virustotal.com/gui/url/3c27a8bc973ceb247fa07fb077c2f838043869628a9745bb052b0bddd431977c) *(Verdict: 0/90 malicious)*
  - [https://heuro.ac.uk/event/heuro-annual-conference-2022/](https://www.virustotal.com/gui/url/41da9993a43efbe6151ada843a26e974deac54d9fa36fd14d66e2388692f9d4e) *(Verdict: 0/87 malicious)*
  - [https://heuro.ac.uk/registration-waiting-approval/](https://www.virustotal.com/gui/url/55e7d77a966e6cdde1ade5a482954693e1532a4d433aadfded61b7fb4fefc210) *(Verdict: 0/93 malicious)*
- **IP / Domain Resolutions**:
  - [185.151.30.172](https://www.virustotal.com/gui/ip-address/185.151.30.172) *(Date: 2021-03-07)*
- **Subdomains**:
  - [heuro.ac.uk](https://www.virustotal.com/gui/domain/heuro.ac.uk)
---