# GTI Analysis Report
Generated on: 2026-07-31 12:56:13


## Executive AI Risk Report (Gemini)
# Executive Threat Intelligence Report

## I. Executive Summary

This report delivers a threat intelligence assessment of the domain [cambridgeislamiccollege.ac.uk](https://www.virustotal.com/gui/domain/cambridgeislamiccollege.ac.uk). Threat telemetry aggregated from VirusTotal and Global Threat Intelligence (GTI) indicates that this domain has been assessed as **SUSPICIOUS** with a **MEDIUM** overall severity rating (7/91 security vendors flagging the primary domain as malicious). 

A deeper analysis of the communicating infrastructure reveals clear patterns of a compromised web server hosting unauthorized phishing assets. Specifically, threat actors have leveraged a user directory (`~meocor5`) on a WordPress installation to deploy a cPanel Webmail phishing interface embedded within a theme subdirectory path (`/wp-content/themes/tempera/logo/cpwebmail/index.php`). The presence of an educational domain (`.ac.uk`) hosting credential harvesting mechanisms presents significant security risks, including web reputation abuse, social engineering efficacy enhancement, and potential credential theft targeting organizational email users.

---

## II. Threat Actors and Campaigns

### Campaign Analysis: Compromised CMS Webmail Credential Harvesting
While no specific named Advanced Persistent Threat (APT) group is explicitly attributed in the raw telemetry, the Indicators of Compromise (IOCs) align with common cybercrime tactics involved in **automated CMS exploitation and credential harvesting campaigns**.

* **Campaign Tactics, Techniques, and Procedures (TTPs)**:
  * **Initial Access & Exploitation (T1190)**: Threat actors likely exploited vulnerabilities in out-of-date WordPress plugins/themes (specifically the *Tempera* theme) or leveraged stolen cPanel user credentials for the account `meocor5`.
  * **Resource Hijacking & Hosting (T1584.004)**: The attacker repurposed legitimate educational infrastructure ([cambridgeislamiccollege.ac.uk](https://www.virustotal.com/gui/domain/cambridgeislamiccollege.ac.uk)) to evade standard reputation-based email filters and secure web gateways (SWGs).
  * **Credential Harvesting (T1056.003)**: Deployment of a fake cPanel Webmail login portal (`cpwebmail/index.php`) designed to capture and exfiltrate user email credentials.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Host Incident Response & Cleanup (Immediate)**:
   * Isolate and review the user account directory `~meocor5` on the web server hosted at IP [216.194.175.235](https://www.virustotal.com/gui/ip-address/216.194.175.235).
   * Purge the unauthorized phishing directory located at `/wp-content/themes/tempera/logo/cpwebmail/` and audit the entire WordPress installation for web shells or backdoors.
   * Update the WordPress core, active themes (including *Tempera*), and all plugins to their latest secure versions.
   * Reset credentials for cPanel user `meocor5` and associated database accounts.

2. **Network Perimeter & Gateway Controls**:
   * Block outbound traffic to the flagged sub-paths and communication endpoints at the Secure Web Gateway (SWG) and Proxy level.
   * Deploy Web Application Firewall (WAF) rules preventing directory traversal and execution of PHP scripts within theme image/logo upload folders.

### YARA Rule Signature

```yara
rule Webmail_Phishkit_In_WP_Theme
{
    meta:
        description = "Detects cPanel Webmail credential harvesting kits deployed inside WordPress theme directories"
        author = "Senior Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "High"
        reference = "cambridgeislamiccollege.ac.uk compromise"

    strings:
        $wp_dir = "wp-content/themes" ascii wide nocase
        $cpanel_tag = "cpwebmail" ascii wide nocase
        $phish_form = "<form" ascii wide nocase
        $login_field = "user" ascii wide nocase
        $pass_field = "pass" ascii wide nocase

    condition:
        all of ($wp_dir, $cpanel_tag, $phish_form) and ($login_field or $pass_field)
}
```

### Network Blocklist Candidates

#### Malicious IPs:
* [216.194.175.235](https://www.virustotal.com/gui/ip-address/216.194.175.235)

#### Malicious & Suspicious Domains:
* [cambridgeislamiccollege.ac.uk](https://www.virustotal.com/gui/domain/cambridgeislamiccollege.ac.uk)
* [www.cambridgeislamiccollege.ac.uk](https://www.virustotal.com/gui/domain/www.cambridgeislamiccollege.ac.uk)

#### High-Risk URLs:
* [http://cambridgeislamiccollege.ac.uk/~meocor5/wp-content/themes/tempera/logo/cpwebmail/index.php](https://www.virustotal.com/gui/url/041d938e95cb380be23628a62c501ef4d6ec58b27af3cf20d6590a4f15be7483) *(Verdict: 9/94 malicious)*
* [http://cambridgeislamiccollege.ac.uk/~meocor5/*](https://www.virustotal.com/gui/url/91a6c37d6a60dcb07db94f7db287020cb165efc8b427922485962cccff71b373) *(Verdict: 9/98 malicious)*
* [http://cambridgeislamiccollege.ac.uk/~meocor5](https://www.virustotal.com/gui/url/279000c22f9092c1a745f9201a3adc2e9004cb25d965e79ba4755c9d0181d8c7) *(Verdict: 9/94 malicious)*
* [http://cambridgeislamiccollege.ac.uk/](https://www.virustotal.com/gui/url/0af5e6756188ac63977a0f4ad20cdd752879b7c9837707197c20be22303d775e) *(Verdict: 8/92 malicious)*
* [https://cambridgeislamiccollege.ac.uk/](https://www.virustotal.com/gui/url/84038c42241fb460b39e2c4dbd7b33b92776163015fa927c652e9e3ffcb0dde4) *(Verdict: 7/92 malicious)*

---

## IV. Key Threats Identified

The infrastructure has been categorized into distinct threat levels based on engine detections and structural location within the URI paths:

### High Severity: Active Phishing Endpoints
* **[http://cambridgeislamiccollege.ac.uk/~meocor5/wp-content/themes/tempera/logo/cpwebmail/index.php](https://www.virustotal.com/gui/url/041d938e95cb380be23628a62c501ef4d6ec58b27af3cf20d6590a4f15be7483)**
  * **Vendor Detections**: 9/94 Vendors
  * **Analysis**: This file represents the direct threat vector. Threat actors constructed a fake cPanel Webmail portal inside the standard WordPress theme asset path `/wp-content/themes/tempera/logo/` to bypass basic security scanners.

* **[http://cambridgeislamiccollege.ac.uk/~meocor5/*](https://www.virustotal.com/gui/url/91a6c37d6a60dcb07db94f7db287020cb165efc8b427922485962cccff71b373)** and **[http://cambridgeislamiccollege.ac.uk/~meocor5](https://www.virustotal.com/gui/url/279000c22f9092c1a745f9201a3adc2e9004cb25d965e79ba4755c9d0181d8c7)**
  * **Vendor Detections**: 9/98 and 9/94 Vendors
  * **Analysis**: Parent directory paths housing compromised assets and phishing components associated with the user profile `~meocor5`.

### Medium Severity: Compromised Main Domain Endpoints
* **[http://cambridgeislamiccollege.ac.uk/](https://www.virustotal.com/gui/url/0af5e6756188ac63977a0f4ad20cdd752879b7c9837707197c20be22303d775e)** *(8/92)* & **[https://cambridgeislamiccollege.ac.uk/](https://www.virustotal.com/gui/url/84038c42241fb460b39e2c4dbd7b33b92776163015fa927c652e9e3ffcb0dde4)** *(7/92)*
  * **Analysis**: The root URL endpoints display security flags due to domain-level association with the underlying active phishing paths. While the root domain itself may host legitimate content, the presence of active malicious sub-directories affects the domain's overall reputation.

---

## V. Undetected/Benign Observations

* **Domain Infrastructure**: 
  * The root domain [cambridgeislamiccollege.ac.uk](https://www.virustotal.com/gui/domain/cambridgeislamiccollege.ac.uk) and its subdomain [www.cambridgeislamiccollege.ac.uk](https://www.virustotal.com/gui/domain/www.cambridgeislamiccollege.ac.uk) are legitimate web properties belonging to an academic institution. 
  * Resolution data linking the domain to IP address [216.194.175.235](https://www.virustotal.com/gui/ip-address/216.194.175.235) shows historical hosting records dating back to 2019. 

* **Assessment Summary**:
  * The domain is not an infrastructure explicitly built by malicious actors for attack purposes (such as a typosquatted domain), but rather a legitimate entity suffering from a localized web asset breach.
  * Security teams should avoid permanent global blocks on the root domain if legitimate business or academic communication is required, but must strictly enforce URI-level blocking for `/~meocor5/` paths until verification of site remediation is obtained.

---

## Target (DOMAIN): [cambridgeislamiccollege.ac.uk](https://www.virustotal.com/gui/domain/cambridgeislamiccollege.ac.uk)
- **Verdict**: 7/91 security vendors flagged this.
- **Assessment Verdict**: SUSPICIOUS
- **Severity**: MEDIUM

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://cambridgeislamiccollege.ac.uk/](https://www.virustotal.com/gui/url/84038c42241fb460b39e2c4dbd7b33b92776163015fa927c652e9e3ffcb0dde4) *(Verdict: 7/92 malicious)*
  - [http://cambridgeislamiccollege.ac.uk/](https://www.virustotal.com/gui/url/0af5e6756188ac63977a0f4ad20cdd752879b7c9837707197c20be22303d775e) *(Verdict: 8/92 malicious)*
  - [http://cambridgeislamiccollege.ac.uk/~meocor5/*](https://www.virustotal.com/gui/url/91a6c37d6a60dcb07db94f7db287020cb165efc8b427922485962cccff71b373) *(Verdict: 9/98 malicious)*
  - [http://cambridgeislamiccollege.ac.uk/~meocor5](https://www.virustotal.com/gui/url/279000c22f9092c1a745f9201a3adc2e9004cb25d965e79ba4755c9d0181d8c7) *(Verdict: 9/94 malicious)*
  - [http://cambridgeislamiccollege.ac.uk/~meocor5/wp-content/themes/tempera/logo/cpwebmail/index.php](https://www.virustotal.com/gui/url/041d938e95cb380be23628a62c501ef4d6ec58b27af3cf20d6590a4f15be7483) *(Verdict: 9/94 malicious)*
- **IP / Domain Resolutions**:
  - [216.194.175.235](https://www.virustotal.com/gui/ip-address/216.194.175.235) *(Date: 2019-12-04)*
- **Subdomains**:
  - [cambridgeislamiccollege.ac.uk](https://www.virustotal.com/gui/domain/cambridgeislamiccollege.ac.uk)
  - [www.cambridgeislamiccollege.ac.uk](https://www.virustotal.com/gui/domain/www.cambridgeislamiccollege.ac.uk)
---