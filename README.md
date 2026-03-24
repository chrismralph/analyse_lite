# Analyse Lite (GTI Standalone Analysis Tool)

Analyse Lite is a standalone version of the `gti analyse` command from the modular Google Threat Intelligence (GTI) toolkit. It allows for independent analysis of files and domains using the VirusTotal / Google Threat Intelligence APIs without requiring the full toolkit installation.

## Features
- **Standalone Execution**: Run independently outside the main GTI CLI structure.
- **File & Domain Analysis**: Supports both file hashes (via binary submission) and domain re-analysis.
- **Code Insights**: Automatically retrieves and displays AI-powered code insights for submitted binaries.
- **Smart Caching**: Local caching of results to reduce API calls and improve performance.
- **Flexible Authentication**: Supports `GTI_API_KEY` environment variable, credential files, or interactive prompts.

## Installation

Ensure you have Python 3.8+ installed, then install the required dependencies:
```bash
pip install -r requirements.txt
```

## Authentication

Analyse Lite requires a valid GTI/VirusTotal API key. The tool will check for credentials in the following order:
1.  **Environment Variable**: `GTI_API_KEY`
2.  **CLI Flag**: `--key <your_key>`
3.  **Credential File**: `~/.api-credentials/googleti-api-credentials.json`
4.  **Interactive Prompt**: If no key is found, the tool will natively prompt you.

## Usage

### Basic Usage
```bash
# Analyse a domain
python3 analyse_lite.py google.com

# Analyse a file
python3 analyse_lite.py /path/to/malicious_file.exe
```

### Advanced Flags
- `--key`: Provide API key directly.
- `--raw`: Output raw JSON/NDJSON (useful for piping to `jq`).
- `--report`: Generate an aggregated markdown report from the existing cache.
- `--report-path <path>`: Specify a custom path for the generated report (default: `gti_analysis_report.md`).
- `--debug`: Enable verbose debug logging.
- `--no-cache`: Ignore locally cached results and fetch fresh data.
- `--force`: Force a new analysis even if recent results exist on the server.

## How It Works
1.  **Target Identification**: Heuristically determines if the input is a domain or a file path.
2.  **Lookup/Cache Check**: Checks local cache and existing server-side reports to avoid redundant submissions.
3.  **Analysis Submission**: If needed, submits the binary for AI Code Insights or triggers domain re-analysis.
4.  **Polling & Retrieval**: Automatically polls for completion and retrieves the final assessment, including security vendor verdicts and tags.
