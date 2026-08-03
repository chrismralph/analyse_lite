#!/usr/bin/env python3
"""
Batch Analysis Script for Jisc Domains using Analyse Lite (Asyncio Edition)

This script reads 'jiscDomains.txt' (or a specified CSV/text file), extracts organizations
with one or more domains, and runs 'analyse_lite.py' concurrently for multiple organizations
using asyncio, generating individual analysis reports named after each organization (Column 1).

Usage:
    # Dry run to preview organizations and domain counts
    python3 run_jisc_reports.py --dry-run --limit 5

    # Run batch analysis concurrently (default concurrency: 5)
    python3 run_jisc_reports.py --output-dir ./jisc_reports --concurrency 5

    # High-throughput batch processing with Gemini & PDF reports
    python3 run_jisc_reports.py --relationship-report --gemini --output-dir ./jisc_reports --concurrency 10
"""

import os
import sys
import csv
import re
import time
import argparse
import tempfile
import asyncio
from pathlib import Path


def sanitize_filename(name: str) -> str:
    """
    Sanitizes an organization name to create a valid, clean filename across all OSes.
    Replaces invalid characters with underscores and strips leading/trailing whitespace.
    """
    if not name:
        return "Unknown_Organization"
    # Replace characters invalid in filenames on Windows/macOS/Linux
    clean = re.sub(r'[\\/*?:"<>|]', '_', name)
    # Collapse multiple spaces or underscores
    clean = re.sub(r'[\s_]+', '_', clean).strip('_')
    return clean or "Unnamed_Organization"


def parse_jisc_domains(file_path: str):
    """
    Parses the jiscDomains.txt file (CSV format with multi-line quoted domain entries).
    
    Returns:
        List of tuples: (org_name, domain_list) for rows containing 1 or more domains.
    """
    records = []
    if not os.path.exists(file_path):
        raise FileNotFoundError(f"Input file not found: {file_path}")

    # Open with utf-8-sig to automatically strip Byte Order Marks (BOM) if present
    with open(file_path, mode='r', encoding='utf-8-sig', errors='ignore') as infile:
        reader = csv.reader(infile)
        
        # Verify/read header if present
        header = next(reader, None)
        org_idx = 0
        domains_idx = 1
        
        if header and len(header) >= 2:
            # Check if header matches expected names
            for idx, col in enumerate(header):
                col_clean = col.strip().lower()
                if "organisation" in col_clean or "organization" in col_clean or "owner" in col_clean:
                    org_idx = idx
                elif "domain" in col_clean:
                    domains_idx = idx

        for row_num, row in enumerate(reader, start=2):
            if not row or len(row) <= max(org_idx, domains_idx):
                continue
            
            org_name = row[org_idx].strip()
            raw_domains = row[domains_idx].strip()
            
            if not org_name:
                continue
                
            # Parse domains: could be separated by newlines, spaces, or commas
            if raw_domains:
                # Split on whitespace or commas
                tokens = re.split(r'[\s,]+', raw_domains)
                # Clean and validate domain tokens
                domain_list = []
                for t in tokens:
                    d = t.strip().lower()
                    # Basic domain format validation (contains a dot, no spaces)
                    if d and '.' in d and not d.startswith('#'):
                        domain_list.append(d)
                
                # Remove duplicates while preserving order
                seen = set()
                unique_domains = []
                for d in domain_list:
                    if d not in seen:
                        seen.add(d)
                        unique_domains.append(d)
                
                if unique_domains:
                    records.append((org_name, unique_domains))
                    
    return records


async def run_analyse_lite_for_org_async(
    org_name: str,
    domains: list,
    output_dir: str,
    analyse_script: str,
    extra_args: list,
    semaphore: asyncio.Semaphore,
    progress_counter: dict,
    total_count: int,
    lock: asyncio.Lock,
    delay: float = 0.0,
    skip_existing: bool = False,
    debug: bool = False
) -> bool:
    """
    Asynchronously executes analyse_lite.py for a single organization under a concurrency semaphore.
    """
    safe_name = sanitize_filename(org_name)
    report_md_path = os.path.join(output_dir, f"{safe_name}.md")
    report_pdf_path = os.path.join(output_dir, f"{safe_name}.pdf")

    # Check if report already exists and skip_existing is set
    if skip_existing and (os.path.exists(report_md_path) or os.path.exists(report_pdf_path)):
        async with lock:
            progress_counter["completed"] += 1
            progress_counter["success"] += 1
            current = progress_counter["completed"]
            print(f"[{current}/{total_count}] ⏩ Skipping '{org_name}' (Report exists: {safe_name}.md)", flush=True)
        return True

    cmd = [sys.executable, analyse_script]
    temp_bulk_file = None

    async with semaphore:
        if delay > 0:
            await asyncio.sleep(delay)

        async with lock:
            progress_counter["active"] += 1
            active = progress_counter["active"]
            max_c = semaphore._value + active  # total pool size
            print(f"▶️ [Active Tasks: {active}/{max_c}] Started '{org_name}' ({len(domains)} domain(s): {', '.join(domains[:2])}{'...' if len(domains)>2 else ''})", flush=True)

        try:
            if len(domains) == 1:
                # Single domain target
                cmd.extend([domains[0]])
            else:
                # Multiple domains: Create temporary bulk file
                fd, temp_bulk_file = tempfile.mkstemp(prefix="jisc_bulk_", suffix=".txt")
                with os.fdopen(fd, 'w', encoding='utf-8') as f:
                    for d in domains:
                        f.write(f"{d}\n")
                cmd.extend(["--bulk-file", temp_bulk_file])

            # Always request report generation and specify report path
            cmd.extend(["--report", "--report-path", report_md_path])

            # Append any extra flags
            if extra_args:
                cmd.extend(extra_args)

            if debug:
                print(f"DEBUG Command: {' '.join(cmd)}", flush=True)

            # Asynchronously spawn subprocess
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )

            stdout, stderr = await proc.communicate()
            stdout_str = stdout.decode('utf-8', errors='ignore') if stdout else ""
            stderr_str = stderr.decode('utf-8', errors='ignore') if stderr else ""

            async with lock:
                progress_counter["active"] -= 1
                progress_counter["completed"] += 1
                current = progress_counter["completed"]

                if proc.returncode == 0:
                    progress_counter["success"] += 1
                    print(f"[{current}/{total_count}] ✅ Success: '{org_name}' ({len(domains)} domains) -> {safe_name}.md", flush=True)
                    return True
                else:
                    progress_counter["failed"] += 1
                    print(f"[{current}/{total_count}] ❌ Error: '{org_name}' Exit Code {proc.returncode}", flush=True)
                    if stderr_str:
                        err_lines = [l for l in stderr_str.splitlines() if l.strip()]
                        for l in err_lines[-2:]:
                            print(f"     stderr: {l}", flush=True)
                    return False

        except Exception as exc:
            async with lock:
                progress_counter["active"] -= 1
                progress_counter["completed"] += 1
                progress_counter["failed"] += 1
                current = progress_counter["completed"]
                print(f"[{current}/{total_count}] ❌ Exception processing '{org_name}': {exc}", flush=True)
            return False

        finally:
            # Clean up temp file if created
            if temp_bulk_file and os.path.exists(temp_bulk_file):
                try:
                    os.remove(temp_bulk_file)
                except OSError:
                    pass


async def main_async():
    parser = argparse.ArgumentParser(
        description="Run analyse-lite concurrently for each organization in jiscDomains.txt using Asyncio."
    )
    parser.add_argument(
        "--input", "-i",
        default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "jiscDomains.txt"),
        help="Path to jiscDomains.txt file (default: jiscDomains.txt in script directory)"
    )
    parser.add_argument(
        "--output-dir", "-o",
        default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "jisc_reports"),
        help="Directory to save generated reports (default: ./jisc_reports)"
    )
    parser.add_argument(
        "--concurrency", "-c",
        type=int,
        default=5,
        help="Maximum number of reports to run concurrently (default: 5)"
    )
    parser.add_argument(
        "--limit", "-n",
        type=int,
        default=None,
        help="Limit execution to the first N organizations (useful for testing)"
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview organizations, domain counts, and output paths without running analysis"
    )
    parser.add_argument(
        "--skip-existing",
        action="store_true",
        help="Skip organizations whose report files already exist in the output directory"
    )
    parser.add_argument(
        "--delay",
        type=float,
        default=0.0,
        help="Delay in seconds between starting each organization task to avoid hitting API rate limits (default: 0.0s)"
    )
    parser.add_argument(
        "--key",
        help="GTI API Key (passed directly to analyse-lite)"
    )
    parser.add_argument(
        "--gemini",
        action="store_true",
        help="Enable Gemini AI Threat Risk synthesis in reports"
    )
    parser.add_argument(
        "--gemini-key",
        help="Gemini API Key (passed directly to analyse-lite)"
    )
    parser.add_argument(
        "--pdf",
        action="store_true",
        help="Generate PDF reports alongside Markdown reports"
    )
    parser.add_argument(
        "--relationship-report", "-r",
        action="store_true",
        help="Generate detailed relationship reports with communicating infrastructure & GTI links"
    )
    parser.add_argument(
        "--no-cache",
        action="store_true",
        help="Force fresh API lookups and bypass local cache"
    )
    parser.add_argument(
        "--debug",
        action="store_true",
        help="Show verbose debug information"
    )

    args = parser.parse_args()

    # Locate analyse_lite.py script
    script_dir = os.path.dirname(os.path.abspath(__file__))
    analyse_script = os.path.join(script_dir, "analyse_lite.py")
    if not os.path.exists(analyse_script):
        print(f"❌ Error: Could not find analyse_lite.py at '{analyse_script}'")
        sys.exit(1)

    # Parse organizations and domains
    print(f"🔍 Reading and parsing input file: '{args.input}'...")
    try:
        records = parse_jisc_domains(args.input)
    except Exception as e:
        print(f"❌ Error parsing input file: {e}")
        sys.exit(1)

    total_found = len(records)
    print(f"📊 Found {total_found} organizations containing 1 or more domains.")

    if args.limit:
        records = records[:args.limit]
        print(f"⚙️ Limited execution to first {len(records)} organization(s).")

    if not records:
        print("⚠️ No organizations with domains found to process.")
        return

    # Create output directory
    os.makedirs(args.output_dir, exist_ok=True)
    print(f"📁 Output directory: '{args.output_dir}'")
    print(f"⚡ Concurrency level: {args.concurrency} parallel report tasks")

    # Build extra args to pass to analyse_lite.py
    extra_args = []
    if args.key:
        extra_args.extend(["--key", args.key])
    if args.gemini:
        extra_args.append("--gemini")
    if args.gemini_key:
        extra_args.extend(["--gemini-key", args.gemini_key])
    if args.pdf:
        extra_args.append("--pdf")
    if args.relationship_report:
        extra_args.append("--relationship-report")
    if args.no_cache:
        extra_args.append("--no-cache")
    if args.debug:
        extra_args.append("--debug")

    # DRY RUN MODE
    if args.dry_run:
        print("\n--- DRY RUN PREVIEW ---")
        for idx, (org_name, domains) in enumerate(records, start=1):
            safe_name = sanitize_filename(org_name)
            out_file = os.path.join(args.output_dir, f"{safe_name}.md")
            print(f"[{idx}/{len(records)}] Org: '{org_name}' | Domains ({len(domains)}): {', '.join(domains[:3])}{'...' if len(domains)>3 else ''} -> Target: {out_file}")
        print(f"\nDry run complete. Total organizations to process: {len(records)}")
        return

    # ASYNC EXECUTION MODE
    print(f"\n🚀 Starting async batch processing of {len(records)} organization(s) with concurrency={args.concurrency}...\n")
    start_time = time.time()

    semaphore = asyncio.Semaphore(args.concurrency)
    lock = asyncio.Lock()
    progress_counter = {"completed": 0, "active": 0, "success": 0, "failed": 0}
    total_count = len(records)

    tasks = [
        run_analyse_lite_for_org_async(
            org_name=org_name,
            domains=domains,
            output_dir=args.output_dir,
            analyse_script=analyse_script,
            extra_args=extra_args,
            semaphore=semaphore,
            progress_counter=progress_counter,
            total_count=total_count,
            lock=lock,
            delay=args.delay,
            skip_existing=args.skip_existing,
            debug=args.debug
        )
        for org_name, domains in records
    ]

    await asyncio.gather(*tasks)

    elapsed = time.time() - start_time
    print(f"\n==========================================")
    print(f"🏁 Async Batch Processing Complete in {elapsed:.1f}s")
    print(f"   Successful: {progress_counter['success']}")
    print(f"   Failed:     {progress_counter['failed']}")
    print(f"   Total:      {total_count}")
    print(f"   Reports Saved To: '{args.output_dir}'")
    print(f"==========================================")


def main():
    try:
        asyncio.run(main_async())
    except KeyboardInterrupt:
        print("\n⚠️ Batch processing interrupted by user. Exiting...")
        sys.exit(130)


if __name__ == "__main__":
    main()
