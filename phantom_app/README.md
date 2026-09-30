# Google Threat Intelligence (GTI / VirusTotal) Analyse-Lite for Splunk SOAR (Phantom)

This Splunk SOAR (Phantom) App packages the capabilities of **Analyse-Lite** into native, modular SOAR actions. It provides automated multi-type IOC analysis, Mandiant Threat Intelligence assessment verdicts, Threat Actor & Campaign attribution, communicating infrastructure pivots, MITRE ATT&CK hunting, AI Code Insights binary reverse-engineering, Gemini AI Executive Risk reporting, and VirusTotal Livehunt YARA ruleset deployment.

## App Actions Overview

| Action | Identifier | Description | Key Parameters |
| :--- | :--- | :--- | :--- |
| **Analyse IOC** | `analyse_ioc` | Universal multi-type triage action (File Hash, Domain, URL, IP, MITRE TTP, or Actor/Campaign) with optional Gemini AI synthesis | `ioc`, `ioc_type`, `include_relationships`, `generate_ai_report`, `deploy_yara` |
| **Analyse File** | `analyse_file` | File hash lookup or Phantom Vault binary upload with AI Code Insights de-obfuscation fallback | `file_hash`, `vault_id`, `run_code_insights`, `include_relationships` |
| **Analyse Domain** | `analyse_domain` | Domain reputation, Mandiant severity, DNS resolutions, communicating files, and favicon lookalike pivots | `domain`, `include_relationships` |
| **Analyse URL** | `analyse_url` | URL scanning/reputation, contacted domains/IPs, and serving host | `url`, `include_relationships` |
| **Analyse IP** | `analyse_ip` | IP reputation, passive DNS history, communicating files, and GTI score | `ip`, `include_relationships` |
| **Hunt TTP** | `hunt_ttp` | Searches for malicious binaries utilizing a MITRE ATT&CK technique and aggregates active behavioral network IOCs | `mitre_ttp` (e.g. `T1059.001`) |
| **Harvest Threat Actor** | `harvest_threat_actor` | Pulls live threat streams (hashes, domains, IPs) from GTI collections for specific threat actors or campaigns | `actor_or_target` (e.g. `APT29`, `Scattered Spider`) |
| **Deploy YARA Rule** | `deploy_yara_rule` | Automatically deploys a YARA hunting ruleset to VirusTotal Livehunt (`POST /hunting_rulesets`) | `ruleset_name`, `rules_content` |
| **Test Connectivity** | `test_connectivity` | Validates API credentials against the GTI endpoint (`/users/current`) | *(Asset Config)* |

## Installation in Splunk SOAR

1. Build the App package tarball:
   ```bash
   tar -czvf phantom_analyse_lite.tgz analyse_lite.json analyse_lite_connector.py analyse_lite_consts.py analyse_lite_view.html requirements.txt
   ```
2. In Splunk SOAR (Phantom):
   - Navigate to **Home > Apps > Install App**.
   - Upload `phantom_analyse_lite.tgz`.
3. Configure the Asset:
   - Navigate to **Apps > Unconfigured Apps > Google Threat Intelligence Analyse-Lite > Add Asset**.
   - Provide your **Google Threat Intelligence / VirusTotal v3 API Key**.
   - *(Optional)* Provide your **Google Gemini API Key** for automated AI Risk Reports & YARA generation.
   - Click **Test Connectivity** to verify authentication.

## Playbook Example Use Cases

### 1. Phishing & Malicious URL Triage
- Trigger on container artifact containing `destinationAddress` or `requestURL`.
- Action: `analyse_url` or `analyse_ioc(ioc=requestURL, generate_ai_report=True)`.
- Playbook filters on `action_result.data.*.gti_verdict == "MALICIOUS"`.
- Adds network blocklist candidates to perimeter firewalls.

### 2. Suspicious Email Attachment Binary Analysis
- Trigger on container artifact with a file attachment.
- Action: `analyse_file(vault_id=vault_id, run_code_insights=True)`.
- Extracts Mandiant severity and AI reverse-engineered behavioral description.
- Automatically generates and deploys YARA rules if malicious behavior is detected.

### 3. Threat Actor Intelligence Harvesting & Hunting
- Trigger on Threat Actor alert (e.g., `APT29` or `UNC3944`).
- Action: `harvest_threat_actor(actor_or_target="APT29")`.
- Iterates over `action_result.data.*.harvested_ioc_stream.hashes` and queries internal SIEM/EDR for sightings.
