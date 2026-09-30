# Analyse Lite: Security Operations Use Cases

> [!TIP]
> **Native Execution:** The workflows described below can be executed using the standalone `analyse_lite.py` script OR natively within the master toolkit via `python3 -m gti analyse`.
>
> 📖 **Full Documentation:** For complete technical specifications, CLI flags, architectural diagrams, and automation recipes, refer to the [Google Threat Intelligence: Analyse Lite Guide](file:///Users/chrismralph/github/google/gti/docs/gti_analyse_lite.md).

The `analyse-lite` tool has been engineered to drastically reduce the friction between collecting raw indicator data and presenting actionable, executive-level Threat Intelligence. 

Below are the primary operational use cases demonstrating how analysts can utilize the tool to optimize their workflows.

## 1. Automated Bulk IoC Extraction & Enrichment
**The Scenario:** A Tier 1 analyst receives an unstructured threat report, a memory dump, or a messy CSV (e.g., `2026-03-24_ZEISS-IoC.csv`) filled with thousands of lines of log data, text, and mixed file hashes. Extracting the real IoCs by hand is tedious and error-prone.

**The Solution:** The analyst feeds the raw file directly into `analyse-lite`.
```bash
python3 analyse_lite.py --hash-file messy_logs.csv
```
**How it works under the hood:**
- **Regex Extraction:** The script scans every line of the document and perfectly isolates any valid MD5, SHA-1, and SHA-256 strings, ignoring all surrounding garbage text.
- **Mathematical Deduplication:** It drops the identified hashes into an in-memory Set; if the messy file contains 4,000 lines but only 12 unique indicators, exactly 12 lookups are staged.
- **Asynchronous Execution:** It utilizes a `ThreadPoolExecutor` to simultaneously hit the VT API, parsing the 12 hashes in seconds rather than processing them sequentially.

## 2. Zero-Click Executive Briefing Generation (Gemini AI)
**The Scenario:** Incident Response has isolated 15 novel malware payloads during an active containment. The CISO requests an immediate situational briefing on what the payloads do, who they belong to, and the overall consensus risk. 

**The Solution:** The analyst generates a synthesized Markdown report utilizing the integrated Gemini Flash (`gemini-flash-latest`) pipeline.
```bash
python3 analyse_lite.py --hash-file payloads.txt --report --gemini
```
**How it works under the hood:**
- **Relationship Mapping:** As `analyse-lite` looks up the hashes, any file flagged as `MALICIOUS` triggers automatic secondary queries. The tool traverses the VirusTotal STIX graph to pull down any documented **Threat Actors** and **Campaigns** associated with the binaries.
- **Deep-Linking:** Found entities are woven into the Markdown report with direct GUI URL links (`/gui/collection/threat-actor--<id>`), giving leadership immediate one-click visual proof.
- **AI Synthesis:** The entire aggregated intelligence context is silently handed to Google's `gemini-flash-latest` model, which enforces an explicit, 5-part hierarchical brief:
  1. Executive Summary
  2. Threat Actors & Campaigns
  3. Actionable Mitigation Summary
  4. Key Threats Identified
  5. Undetected/Benign Observations
  This brief is then injected securely at the top of the generated Markdown file.

## 3. High-Velocity Quota Management & Caching
**The Scenario:** A Threat Hunting team is periodically rescanning a master list of 500 historical indicators. Re-querying them every day would burn through their organizational API quota or trigger rate limiting.

**The Solution:** The tool relies on intelligent local caching logic housed in the project `./cache/` directory.
```bash
python3 analyse_lite.py --hash-file master_list.txt 
```
**How it works under the hood:**
- **Cache Hits:** If a hash was previously queried, `analyse-lite` instantly retrieves the JSON or PNG screenshot locally from `./cache/`, resulting in **zero** network calls and zero API quota consumption.
- **Dynamic Directory Initialization:** If `./cache/` does not exist, `analyse-lite` creates it automatically on demand (`os.makedirs(CACHE_DIR, exist_ok=True)`).
- **Enforced Refreshes:** If the SOC wants to know if a generic trojan from last month has recently been attributed to a specific APT, they add the `--force` flag. This bypasses the local cache, forcing a fresh API pull to identify new relationships and Threat Actor associations.

## 4. Headless Automation via NDJSON
**The Scenario:** A Security Engineering team wants to integrate GTI analysis directly into a SOAR playbook (like Splunk SOAR or Cortex XSOAR) without dealing with CLI prompts or verbose logging.

**The Solution:** Executing the script with silent machine-readable outputs.
```bash
python3 analyse_lite.py --hash-file automated_feed.txt --raw > results.ndjson
```
**How it works under the hood:**
- All human-readable terminal updates (`sys.stderr`) are suppressed.
- The output `stdout` is exclusively formatted as single-line JSON objects, making it perfectly tailored for programmatic ingestion (`jq`), dashboard data lakes, or subsequent automation pipelines.

## 5. Impersonation Brand-Protection & Favicon Visual Pivoting
**The Scenario:** A threat analyst discovers a suspicious URL targeting customers (`flyadeal.lovable.app`). They want to find other lookalike pages sharing the same visual branding (favicon MD5 or perceptual dhash).

**The Solution:** Run bulk analysis on the target.
```bash
python3 analyse_lite.py flyadeal.lovable.app --report --pdf
```
**How it works under the hood:**
- **Favicon Hash Extraction:** The tool retrieves the target's favicon metadata, extracting the cryptographic MD5 and difference hash (`dhash`).
- **Visual Similarity Search:** The script automatically runs a secondary search query in VT Intelligence (`main_icon_dhash:DHash OR main_icon_md5:MD5`) and collects lookalike hostnames.
- **Visual Presentation:** The lookalike hosts are compiled and listed in the visual relationship tables in the generated PDF report.

## 6. MITRE ATT&CK TTP Behavior Pivoting
**The Scenario:** During threat hunting, the SOC spots activity matching MITRE TTP `T1055` (Process Injection). The hunter wants to know which active threat actors are utilizing this technique, extract their binaries, and compile a list of their C2 servers (contacted domains/IPs).

**The Solution:**
```bash
python3 analyse_lite.py T1055 --report
```
**How it works under the hood:**
- **Pivoting to Active Files:** The tool runs a query (`entity:file tag:T1055 p:5+`) to retrieve high-confidence files tagged with Process Injection.
- **C2 Harvesting:** It scans the retrieved files and pulls down their contacted domains and contacted IP addresses.
- **Telemetry Convergence:** All discovered C2 targets are merged into the report summary as malicious network indicators to block.

## 7. Threat Actor Campaign & Industry Indicator Harvesting
**The Scenario:** An analyst needs to pull all active campaigns and indicators (hashes, domains, IPs) associated with threat actor group `APT41` or sector targeting `industry:financial-services` to update internal SIEM watchlists.

**The Solution:**
```bash
python3 analyse_lite.py actor:APT41 --report
python3 analyse_lite.py industry:financial-services --report
```
**How it works under the hood:**
- **VT v3 Collections Lookup:** The script queries VirusTotal Collections (`GET /collections?filter=<query>`) to locate corresponding threat actor and industry targeting collections.
- **Direct Relationship Extraction:** It queries collection sub-endpoints (`/files`, `/domains`, `/ip_addresses`) to extract active indicators of compromise (IOCs).
- **List Consolidation:** The harvested IOC stream is outputted in structured blocks (Hashes, Domains, IPs) ready for immediate SIEM export.

## 8. Visual Screenshot Verification in PDF Reports
**The Scenario:** Leadership wants a print-friendly visual PDF briefing of scanned phishing links, showing actual page screenshots for verification without having to manually visit dangerous hosts.

**The Solution:**
```bash
python3 analyse_lite.py --bulk-file phishing_urls.txt --report --pdf --gemini
```
**How it works under the hood:**
- **VT Screenshot API:** The tool queries `GET /urls/{url_id}/screenshot`. For domain-only inputs, it resolves and queries the `https://{domain}/` and `http://{domain}/` variations.
- **Local Caching:** Screenshots are downloaded as raw PNG files and cached locally to prevent redundant downloads.
- **ReportLab Dynamic Rendering:** The PDF compiler imports the cached images, automatically scales them proportionally to fit printable margins, and embeds them centered directly below each target analysis table.

## 9. Automated Livehunt YARA Rule Generation & Deployment
**The Scenario:** A SecOps team needs to create high-fidelity YARA detection rules for novel malware samples discovered during an incident and deploy them immediately to VirusTotal Livehunt for proactive monitoring across new file uploads.

**The Solution:** Run analysis with Gemini reporting and the `--deploy-yara` flag.
```bash
python3 analyse_lite.py --bulk-file novel_payloads.txt --report --gemini --deploy-yara
```
**How it works under the hood:**
- **AI Rule Synthesis:** Gemini (`gemini-flash-latest`) extracts cryptographic hashes and behavioral patterns from analyzed binaries to draft YARA detection rules within Section III (Actionable Summary) of the generated Markdown brief.
- **Automatic Indentation & Formatting:** The script automatically formats YARA code blocks (`format_yara_indentation`) with standard 4-space indentation for `meta:`, `strings:`, and `condition:` sections.
- **Styled PDF Rendering:** PDF compilation renders the YARA rules inside a dark IDE container (`#0f172a` dark background, `#334155` border) with monospaced Courier font and syntax color coding.
- **Regex Extraction & Deployment:** The script parses the Gemini Markdown output for ```yara code blocks, writes formatted rules locally to `gti_generated_rules.yar`, and invokes `POST /hunting_rulesets` to upload the ruleset to VirusTotal Livehunt.

## 10. Infrastructure Relationship Graphing & Deep-Link Reports
**The Scenario:** An Incident Response team is investigating a complex attack infrastructure involving domain names, IPs, and payload binaries. They require a complete breakdown of all communicating infrastructure (resolutions, contacted IPs/domains, parent binaries, lookalike favicons) formatted as executive reports with clickable GTI links.

**The Solution:** Use `--relationship-report` (or `-r` / `--relationships`).
```bash
python3 analyse_lite.py --bulk-file incident_iocs.txt --relationship-report --gemini
```
**How it works under the hood:**
- **Recursive Traversal:** `analyse-lite` automatically triggers graph traversal queries (`/communicating_files`, `/contacted_domains`, `/contacted_ips`, `/resolutions`, `/urls`) for all scanned targets.
- **Hyperlinked Intelligence:** Every identified entity is hyperlinked directly to its VirusTotal GUI portal representation (`https://www.virustotal.com/gui/...`).
- **Paired Export:** Automatically enables both Markdown (`--report`) and PDF (`--pdf`) compilation, generating a comprehensive intelligence brief detailing communicating infrastructure alongside Gemini risk synthesis.

## 11. Air-Gapped & High-Security Enclave Triage via Cache Portability
**The Scenario:** Security teams operating in air-gapped critical infrastructure enclaves (SCADA/ICS) need full intelligence reporting without outbound Internet connections.

**The Solution:**
```bash
# 1. On connected staging host: Pre-fetch and cache intelligence
python3 analyse_lite.py --bulk-file critical_iocs.txt --gemini

# 2. Transfer ./cache/ folder across data diode into air-gapped network

# 3. Inside air-gapped network: Generate reports 100% offline
python3 analyse_lite.py --report --pdf
```

## 12. Proactive Enterprise Data Leak Hunting & Saudi Energy HSE Triage
**The Scenario:** A Digital Threat Monitoring (DTM) team wants to proactively hunt across global incoming document uploads from Saudi submitters (`submitter:SA`) within the last 30 days, specifically analyzing degraded PDF scans, spreadsheets, and Office files for leaked **Saudi Energy (SE)** / **Saudi Electricity Company (SEC)** / **Ministry of Energy** internal documents, **ISMS / HSE commitment rosters**, and unredacted employee PII.

**The Solution:** Execute a VirusTotal Intelligence search query directly with `--search` and enable the specialized `--saudi-energy` prompt mode alongside `--gemini` (or supply a custom prompt with `--prompt`).
```bash
# Execute search and run specialized Saudi Energy / Data Leak AI triage with Gemini
python3 analyse_lite.py --search "submitter:SA (type:doc or type:docx or type:xls or type:xlsx or type:ppt or type:pptx or type:pdf) fs:30d+" --saudi-energy --gemini --pdf

# Or provide a custom prompt focus with Gemini
python3 analyse_lite.py --search "submitter:SA (type:doc or type:docx or type:xls or type:xlsx or type:ppt or type:pptx or type:pdf) fs:30d+" --prompt "Specifically look for Saudi Energy, ISMS logos, and employee rosters" --gemini --pdf

# Search and enrich metadata without AI synthesis
python3 analyse_lite.py --search "submitter:SA (type:doc or type:docx or type:xls or type:xlsx or type:ppt or type:pptx or type:pdf) fs:30d+" --report
```
**How it works under the hood:**
- **VTI Intelligence Search Ingestion:** `analyse-lite` calls `GET /intelligence/search` with the user's search query, automatically paging through results up to `--limit` (default: 20).
- **Concurrent Indicator Enrichment:** All matched files/hashes are concurrently staged into `ThreadPoolExecutor` workers, retrieving vendor verdicts, Mandiant GTI assessments, crowdsourced YARA matches, and Code Insights.
- **Multimodal & Degraded Document Evaluation:** The Gemini prompt evaluates metadata, Arabic titles/tags, scanner tool signatures (`Adobe Photoshop`, Canon, Ricoh), and OCR failure characteristics.
- **Actionable Remediation & Takedown:** The report outlines VT Enterprise Privacy Takedown procedures, employee credential hardening measures, and automatically synthesizes 4-space formatted YARA rules for VT Livehunt continuous monitoring.

