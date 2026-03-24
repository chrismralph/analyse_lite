#!/usr/bin/env python3
"""
Standalone GTI File/Domain Analysis Tool (analyse-lite)

This script provides a lightweight, standalone interface for analyzing files and domains 
using the Google Threat Intelligence (GTI) API (VirusTotal v3). It includes features 
for local caching, automated report generation, and AI-powered code insights.

Usage:
    python3 analyse_lite.py <target> [options]
"""

import sys
import argparse
import base64
import requests
import hashlib
import os
import json
import time
from datetime import datetime
from pathlib import Path
from getpass import getpass

# --- CONSTANTS ---
# Base URL for the VirusTotal v3 API
BASE_URL = "https://www.virustotal.com/api/v3"

# Default filename for the credentials stored locally
CREDENTIALS_FILE = "googleti-api-credentials.json"

# Default directory for storing API credentials
DEFAULT_CREDENTIALS_DIR = ".api-credentials"

# Directory where analysis results are cached to minimize API calls
CACHE_DIR = os.path.expanduser("~/.gti_tool/cache/analyse")


# --- UTILITIES ---

def get_yes_no(question, default="yes"):
    """
    Prompts the user for a yes/no answer via standard error.
    
    Args:
        question (str): The question to display to the user.
        default (str): The default answer if the user presses Enter ('yes', 'no', or None).
        
    Returns:
        bool: True for yes/y, False for no/n.
    """
    valid = {"yes": True, "y": True, "ye": True, "no": False, "n": False}
    if default == "yes":
        prompt = " [Y/n] "
    elif default == "no":
        prompt = " [y/N] "
    else:
        prompt = " [y/n] "

    while True:
        sys.stderr.write(f"{question}{prompt}")
        choice = input().lower()
        if default is not None and choice == '':
            return valid[default]
        elif choice in valid:
            return valid[choice]
        else:
            sys.stderr.write("Please respond with 'yes' or 'no' (or 'y' or 'n').\n")


def display_json(data, raw=False):
    """
    Displays the provided data as a formatted JSON string to standard output.
    
    Args:
        data (dict/list): The data to be displayed.
        raw (bool): If True, outputs compact JSON (NDJSON style for lists).
    """
    if raw:
        # Extract data field if it's a standard VT response wrapper
        target = data.get('data') if isinstance(data, dict) and 'data' in data else data
        if isinstance(target, list):
            for item in target:
                print(json.dumps(item))
        else:
            print(json.dumps(data))
    else:
        # Pretty print with indentation
        print(json.dumps(data, indent=2))


# --- AUTHENTICATION ---

def load_credentials(credentials_dir=DEFAULT_CREDENTIALS_DIR, api_key_override=None):
    """
    Loads API credentials from override, environment, or local file. 
    Prompts user if no key is found.
    
    Args:
        credentials_dir (str): Relative or absolute path to the credentials folder.
        api_key_override (str): An API key provided directly via CLI.
        
    Returns:
        str: The validated GTI/VT API key.
    """
    # 1. Check CLI Override
    if api_key_override:
        return api_key_override.strip()

    # 2. Check Environment Variable
    env_key = os.environ.get("GTI_API_KEY")
    if env_key:
        return env_key.strip()

    # 3. Check Local Credentials File
    home_dir = Path.home()
    full_creds_dir = Path(credentials_dir) if os.path.isabs(credentials_dir) else home_dir / credentials_dir
    credentials_path = full_creds_dir / CREDENTIALS_FILE

    try:
        if credentials_path.exists():
            with open(credentials_path, 'r') as f:
                creds = json.load(f)
                return creds['googleti_api_key'].strip()
    except (FileNotFoundError, KeyError, json.JSONDecodeError):
        pass

    # 4. Interactive Prompt fallback
    if get_yes_no("API Key not found in environment or credentials file. Enter one now?"):
        googleti_api_key = getpass("Enter Google Threat Intelligence API key: ").strip()
        if googleti_api_key:
            # Create directory and save for future use
            full_creds_dir.mkdir(parents=True, exist_ok=True)
            with open(credentials_path, "w") as f:
                json.dump({'googleti_api_key': googleti_api_key}, f)
            try:
                credentials_path.chmod(0o600)  # Restrict permissions
                sys.stderr.write(f"Securely saved credentials to {credentials_path}\n")
            except Exception:
                pass
            return googleti_api_key

    # Exit if no credentials obtained
    sys.exit("API credentials are required. Set GTI_API_KEY or provide --key.")


# --- CACHING LOGIC ---

def get_cache_path(target_id):
    """
    Generates the absolute path for a cached JSON result.
    
    Args:
        target_id (str): The unique identifier (file hash or domain).
        
    Returns:
        str: Absolute path to the cache file.
    """
    os.makedirs(CACHE_DIR, exist_ok=True)
    return os.path.join(CACHE_DIR, f"{target_id}.json")


def load_cache(target_id):
    """
    Loads a cached analysis result if it exists.
    
    Args:
        target_id (str): The unique identifier for the target.
        
    Returns:
        dict: The cached data, or None if not found/corrupt.
    """
    path = get_cache_path(target_id)
    if os.path.exists(path):
        try:
            with open(path, 'r') as f:
                return json.load(f)
        except Exception:
            pass
    return None


def save_cache(target_id, data):
    """
    Saves analysis data to the local cache.
    
    Args:
        target_id (str): The unique identifier for the target.
        data (dict): The analysis result to save.
    """
    path = get_cache_path(target_id)
    try:
        with open(path, 'w') as f:
            json.dump(data, f, indent=4)
    except Exception:
        pass


# --- CORE API INTERACTION ---

def poll_analysis(analysis_id, api_key, debug=False, raw=False, timeout=60):
    """
    Polls the VT API for the completion of an analysis task.
    
    Args:
        analysis_id (str): The ID of the analysis to check.
        api_key (str): GTI API Key.
        debug (bool): Enable debug logging.
        raw (bool): Silent polling for machine-readable output.
        timeout (int): Maximum seconds to poll.
        
    Returns:
        dict: The completed analysis data, or None on failure/timeout.
    """
    headers = {"X-Apikey": api_key, "Accept": "application/json"}
    url = f"{BASE_URL}/analyses/{analysis_id}"
    start_time = datetime.now()

    if not raw:
        sys.stderr.write(f"Waiting for analysis to complete (ID: {analysis_id})...")
        sys.stderr.flush()

    while (datetime.now() - start_time).total_seconds() < timeout:
        try:
            resp = requests.get(url, headers=headers)
            if resp.status_code == 200:
                result = resp.json()
                status = result.get("data", {}).get("attributes", {}).get("status")
                
                if status == "completed":
                    if not raw: sys.stderr.write(" Done!\n")
                    display_json(result, raw=raw)
                    return result
                
                # Still in progress
                if not raw:
                    sys.stderr.write(".")
                    sys.stderr.flush()
                time.sleep(5)
            else:
                if not raw: sys.stderr.write(f"\nPolling failed: HTTP {resp.status_code}\n")
                return None
        except Exception as e:
            if not raw: sys.stderr.write(f"\nError during polling: {e}\n")
            return None
            
    if not raw: sys.stderr.write(f"\nPolling timed out after {timeout}s.\n")
    return None


def analyse_domain(domain, api_key, debug=False, raw=False):
    """
    Triggers a re-analysis for a domain.
    
    Args:
        domain (str): The domain to analyze.
        api_key (str): GTI API Key.
        
    Returns:
        dict: The analysis result.
    """
    headers = {"X-Apikey": api_key, "Accept": "application/json"}
    url = f"{BASE_URL}/domains/{domain}/analyse"
    
    if debug: sys.stderr.write(f"DEBUG: POST {url}\n")
    try:
        resp = requests.post(url, headers=headers)
        if resp.status_code == 200:
            result = resp.json()
            analysis_id = result.get("data", {}).get("id")
            if analysis_id:
                # Domains require polling for the latest results
                return poll_analysis(analysis_id, api_key, debug=debug, raw=raw)
            else:
                display_json(result, raw=raw)
                return result
        else:
            sys.stderr.write(f"FAILED: HTTP {resp.status_code} - {resp.text}\n")
            return None
    except Exception as e:
        sys.stderr.write(f"ERROR: {e}\n")
        return None


# --- REPORT GENERATION ---

def generate_report(cache_dir, output_file, target_id=None):
    """
    Aggregates cached JSON analyses into a formatted Markdown report.
    
    Args:
        cache_dir (str): Path to the cache directory.
        output_file (str): Path to save the Markdown report.
        target_id (str): If provided, filters the report to only this target.
    """
    if not os.path.exists(cache_dir):
        sys.stderr.write(f"Error: Cache directory {cache_dir} does not exist.\n")
        return

    report_lines = []
    # Dynamic header based on whether we filtered or aggregated
    title = "GTI Analysis Report" if target_id else "Aggregated GTI Analysis Report"
    report_lines.append(f"# {title}")
    report_lines.append(f"Generated on: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")

    # Filter files in cache
    files = [f for f in os.listdir(cache_dir) if f.endswith('.json')]
    if target_id:
        target_filename = f"{target_id}.json"
        if target_filename in files:
            files = [target_filename]
        else:
            sys.stderr.write(f"Warning: No cached results found for target '{target_id}'. Aggregating all results instead.\n")
            # Falls through to use all files
    
    if not files:
        report_lines.append("No cached reports found.")
    else:
        for filename in files:
            path = os.path.join(cache_dir, filename)
            try:
                with open(path, 'r') as f:
                    data = json.load(f)
                
                # Extract descriptive fields
                analysis_file_hash = data.get("file_hash")
                names = data.get("names", [])
                
                # Determine the primary title for the section
                primary_title = names[0] if names else analysis_file_hash or filename.replace('.json', '')
                
                verdict = data.get("verdict", "Unknown")
                
                # GTI Assessment Details
                assessment = data.get("gti_assessment", {})
                severity = "N/A"
                assess_verdict = "N/A"
                if isinstance(assessment, dict):
                    severity = assessment.get("severity", {}).get("value", "N/A")
                    assess_verdict = assessment.get("verdict", {}).get("value", "N/A")
                
                # Strip enum prefixes for readability
                severity = severity.replace("SEVERITY_", "")
                assess_verdict = assess_verdict.replace("VERDICT_", "")
                
                # Extract AI Code Insight summary
                insights = data.get("code_insights", {})
                summary = "No insights found."
                if isinstance(insights, dict):
                    summary = insights.get("summary", "No summary found.")
                elif isinstance(insights, str):
                     summary = insights

                summary = summary.strip()

                # Build Markdown section
                report_lines.append(f"## Target: `{primary_title}`")
                if analysis_file_hash:
                    report_lines.append(f"- **Hash**: `{analysis_file_hash}`")
                
                report_lines.append(f"- **Verdict**: {verdict}")
                if isinstance(assessment, dict) and assess_verdict != "N/A":
                    report_lines.append(f"- **Assessment Verdict**: {assess_verdict}")
                
                report_lines.append(f"- **Severity**: {severity}")
                if summary:
                    report_lines.append(f"- **Analysis Summary**:\n  {summary}\n")
                report_lines.append("---")
                
            except Exception as e:
                report_lines.append(f"## File: `{filename}`")
                report_lines.append(f"- **Error**: Failed to parse - {str(e)}\n")
                report_lines.append("---")

    # Write final report to disk
    with open(output_file, 'w') as f:
        f.write('\n'.join(report_lines))

    sys.stderr.write(f"\n✅ Report generated successfully at: {output_file}\n")


# --- MAIN EXECUTION ---

def main():
    """
    Main entry point for command-line execution.
    Handles argument parsing, target identification, and workflow dispatching.
    """
    parser = argparse.ArgumentParser(description="Standalone GTI File/Domain Analysis Tool")
    parser.add_argument("target", nargs='?', help="Domain or file path to analyse")
    parser.add_argument("--key", help="GTI API Key (overrides env GTI_API_KEY)")
    parser.add_argument("--credspath", help="Path to credentials directory")
    parser.add_argument("--raw", action="store_true", help="Output raw NDJSON/compact JSON")
    parser.add_argument("--debug", action="store_true", help="Show debug information")
    parser.add_argument("--no-cache", action="store_true", help="Ignore local cache")
    parser.add_argument("--force", action="store_true", help="Force new analysis")
    parser.add_argument("--report", action="store_true", help="Generate an aggregated markdown report from cache")
    parser.add_argument("--report-path", help="Path to save the generated report (default: <target>_analysis_report.md or gti_analysis_report.md)")
    args = parser.parse_args()

    # Determine default report path based on target if not manually specified
    if not args.report_path:
        if args.target:
            # Create a sanitized filename component from the target
            clean_target = os.path.basename(args.target).replace("/", "_").replace("\\", "_")
            args.report_path = f"{clean_target}_analysis_report.md"
        else:
            args.report_path = "gti_analysis_report.md"

    # CASE: Generate report only (no new analysis)
    if args.report and not args.target:
        generate_report(CACHE_DIR, args.report_path)
        return

    # Ensure a target was provided if we aren't just generating an aggregated report
    if not args.target:
        parser.print_help()
        sys.exit(1)

    # Load authentication
    api_key = load_credentials(
        credentials_dir=args.credspath if args.credspath else DEFAULT_CREDENTIALS_DIR,
        api_key_override=args.key
    )

    # Heuristic detection of target type
    is_file = os.path.exists(args.target)
    is_domain = not is_file and "." in args.target and "/" not in args.target and "\\" not in args.target

    # FLOW: Domain Analysis
    if is_domain:
        if args.debug: sys.stderr.write(f"DEBUG: Treating '{args.target}' as a domain.\n")
        
        target_id = args.target # Domains use their name as the ID
        result = None
        
        # 1. Attempt Cache Load
        if not args.no_cache:
            result = load_cache(target_id)
            if result:
                if args.debug: sys.stderr.write(f"DEBUG: Found cached results for {target_id}\n")
                result["_source"] = "local_cache"
                display_json(result, raw=args.raw)
        
        # 2. Trigger API Analysis if needed
        if not result or args.force:
            result = analyse_domain(args.target, api_key, debug=args.debug, raw=args.raw)
            if result:
                # Append metadata for tracking
                if "analysis_date" not in result:
                    result["analysis_date"] = datetime.now().isoformat()
                save_cache(target_id, result)
        
        # 3. Handle Reporting
        if result and args.report:
            generate_report(CACHE_DIR, args.report_path, target_id=target_id)
        return

    # FLOW: File Analysis
    # Read file content for hashing and submission
    try:
        with open(args.target, "rb") as f:
            file_content = f.read()
    except Exception as e:
        sys.stderr.write(f"Error reading file '{args.target}': {e}\n")
        sys.exit(1)

    # Generate SHA-256 for local cache lookup
    file_hash = hashlib.sha256(file_content).hexdigest()
    result = None
    
    # 1. Attempt Cache Load
    if not args.no_cache:
        result = load_cache(file_hash)
        if result:
            if args.debug: sys.stderr.write(f"DEBUG: Found cached results for {file_hash}\n")
            result["_source"] = "local_cache"
            display_json(result, raw=args.raw)
            if args.report:
                generate_report(CACHE_DIR, args.report_path, target_id=file_hash)
            return

    # Submission Setup
    headers = {"X-Apikey": api_key, "x-tool": "vt-ui-main-cli"}
    api_url = f"{BASE_URL}/codeinsights/analyse-binary"
    payload = {"data": {"code": base64.b64encode(file_content).decode("utf-8")}}
    
    # Baseline output structure
    final_output = {
        "file_hash": file_hash,
        "analysis_date": datetime.now().isoformat(),
        "verdict": "Unknown (Not found)",
        "code_insights": None,
        "tags": []
    }

    # 2. File Lookup (Metadata, Verdicts, Assessment)
    try:
        file_url = f"{BASE_URL}/files/{file_hash}"
        file_resp = requests.get(file_url, headers=headers)
        if file_resp.status_code == 200:
            file_data = file_resp.json().get("data", {}).get("attributes", {})
            
            # Aggregate analysis stats
            stats = file_data.get("last_analysis_stats", {})
            if stats:
                total = sum(stats.values())
                malicious = stats.get("malicious", 0)
                final_output["verdict"] = f"{malicious}/{total} security vendors flagged this file."
            
            final_output["tags"] = file_data.get("tags", [])
            
            # Carry over GTI assessment and file names
            for key in ["gti_assessment", "names"]:
                if key in file_data:
                    final_output[key] = file_data[key]
            
            # Look for existing AI Code Insights
            existing = file_data.get("codeinsights_reports") or file_data.get("codeinsights")
            if not existing:
                # Fallback to crowdsourced AI results
                for res in file_data.get("crowdsourced_ai_results", []):
                    if res.get("category") == "code_insight" and res.get("analysis"):
                        existing = {"summary": res["analysis"], "description": "Retrieved from AI Results"}
                        break
            
            # If insights exist and re-analysis not forced, we are done
            if existing and not args.force:
                final_output["code_insights"] = existing
                save_cache(file_hash, final_output)
                display_json(final_output, raw=args.raw)
                if args.report:
                    generate_report(CACHE_DIR, args.report_path, target_id=file_hash)
                return
    except Exception:
        # Silent fail on lookup; proceed to logic
        pass

    # 3. New Analysis Submission (AI Code Insights)
    if args.debug: sys.stderr.write(f"DEBUG: POST {api_url}\n")
    try:
        resp = requests.post(api_url, headers=headers, json=payload)
        if resp.status_code == 200:
            insight_data = resp.json().get("data")
            
            # Handle Base64-encoded JSON responses if applicable
            if isinstance(insight_data, str):
                try:
                    cleaned = insight_data.replace('-', '+').replace('_', '/')
                    cleaned += "=" * ((4 - len(cleaned) % 4) % 4)
                    insight_data = json.loads(base64.b64decode(cleaned).decode("utf-8"))
                except Exception: pass
            
            final_output["code_insights"] = insight_data
            
            # Finalize and cache
            save_cache(file_hash, final_output)
            display_json(final_output, raw=args.raw)
            
            if args.report:
                generate_report(CACHE_DIR, args.report_path, target_id=file_hash)
        else:
            sys.stderr.write(f"FAILED: HTTP {resp.status_code} - {resp.text}\n")
            # If we at least have lookup info, show that
            if final_output["verdict"] != "Unknown (Not found)":
                display_json(final_output, raw=args.raw)
            
            if args.report:
                generate_report(CACHE_DIR, args.report_path, target_id=file_hash)
            sys.exit(1)
    except Exception as e:
        sys.stderr.write(f"ERROR: {e}\n")
        sys.exit(1)


if __name__ == "__main__":
    main()
