#!/usr/bin/env python3
"""
Export an Aegis report template (.docx); exporting is not release approval.
Legacy narratives and images are unverified templates. Gate statuses are only
an offline review of explicitly collected execution declarations/artifact bytes.
"""

import argparse
import sys
import shutil
from pathlib import Path

# Ensure root directory is in sys.path
BASE_DIR = Path(__file__).parent.parent.resolve()
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from scripts.final_portfolio.builder import build_master_portfolio_document
from scripts.final_portfolio.report_status import load_report_status, summary_lines

DOWNLOADS_DIR = Path(r"C:\Users\user\Downloads")
DOWNLOADS_PROJECT_DIR = DOWNLOADS_DIR / "보안관제 프로젝트"
REPORTS_DIR = BASE_DIR / "docs" / "reports"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--registry', type=Path, help='Collected execution declarations for offline review; absent evidence is BLOCKED')
    args = parser.parse_args(argv)
    if sys.stdout.encoding and sys.stdout.encoding.lower() != 'utf-8':
        try:
            sys.stdout.reconfigure(encoding='utf-8')
        except Exception:
            pass

    print("==================================================")
    print(" Aegis SOC Report Template Export (not release approval)")
    print("==================================================")

    # 1. Build document in memory
    status = load_report_status(args.registry)
    doc = build_master_portfolio_document(args.registry)

    # 2. Define target export paths
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    DOWNLOADS_PROJECT_DIR.mkdir(parents=True, exist_ok=True)

    master_repo_path = REPORTS_DIR / "AEGIS_SOC_최종_기술포트폴리오_및_종합관제보고서.docx"
    master_download_path = DOWNLOADS_PROJECT_DIR / "AEGIS_SOC_최종_기술포트폴리오_및_종합관제보고서.docx"
    synced_portfolio_path = DOWNLOADS_PROJECT_DIR / "AEGIS_SOC_기술포트폴리오_및_면접방어가이드_최종본.docx"
    synced_rulebook_path = DOWNLOADS_PROJECT_DIR / "SOC_침해유형별_탐지대응룰북_및_종합관제보고서_한글가독성_전면개정본.docx"
    downloads_root_path = DOWNLOADS_DIR / "AEGIS_SOC_최종_기술포트폴리오_및_종합관제보고서.docx"

    # 3. Save master docx in repository
    print(f"\n[1/5] Saving master document to repository:\n  -> {master_repo_path}")
    doc.save(str(master_repo_path))
    size_mb = master_repo_path.stat().st_size / (1024 * 1024)
    print(f"  ✓ Size: {size_mb:.2f} MB ({master_repo_path.stat().st_size:,} bytes)")

    # 4. Copy to user download folder locations
    export_targets = [
        ("[2/5] Copying to '보안관제 프로젝트' Master file", master_download_path),
        ("[3/5] Synchronizing '보안관제 프로젝트' Portfolio file", synced_portfolio_path),
        ("[4/5] Synchronizing '보안관제 프로젝트' Rulebook file", synced_rulebook_path),
        ("[5/5] Copying to root Downloads directory", downloads_root_path),
    ]

    for label, target_path in export_targets:
        print(f"\n{label}:\n  -> {target_path}")
        shutil.copy2(master_repo_path, target_path)
        print(f"  ✓ Successfully deployed ({target_path.stat().st_size:,} bytes)")

    # 5. Summary metrics
    print("\n--------------------------------------------------")
    print("Report template export metadata (not runtime validation):")
    print(f"  • Total Paragraphs : {len(doc.paragraphs)}")
    print(f"  • Total Tables      : {len(doc.tables)}")
    print(f"  • Embedded Images   : {len(doc.inline_shapes)} (UNKNOWN provenance/template only)")
    for line in summary_lines(status):
        print(f"  • {line}")
    print("==================================================")
    print("Template files exported. Tests/live pipeline/release approval were not verified by this export.")
    print("==================================================")


if __name__ == "__main__":
    main()
