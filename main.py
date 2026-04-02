"""
main.py
=======
Pipeline orchestrator – runs the full workflow in three stages:

  Stage 1 ─ saz_to_json        Convert .saz captures → JSON session files
  Stage 2 ─ analyze_dynamic    Detect dynamic values & correlations
  Stage 3 ─ extract_jmeter_data Extract JMeter-ready HTTP sampler data

Run:
    python main.py
"""

import os
import sys
import stat
import shutil
import time
from pathlib import Path

# ── Module imports ────────────────────────────────────────────────────────────
from saz_to_json import batch_convert_saz_files
from analyze_dynamic import analyze, discover_json_files
from extract_jmeter_data import main as extract_jmeter_main

# ── Base directory (always resolved relative to THIS file, not cwd) ───────────
BASE_DIR = Path(__file__).parent

# ── Pipeline settings (edit here to customise) ────────────────────────────────
SAZ_INPUT_FOLDER   = BASE_DIR / ".saz_Files"                      # folder containing .saz files
JSON_OUTPUT_FOLDER = BASE_DIR / "json(.saz)_Files"                # SAZ → JSON output folder
REPORT_OUTPUT      = BASE_DIR / "report.json"                     # correlation report path
GROUPED_FOLDER     = JSON_OUTPUT_FOLDER / "grouped"               # grouped sessions folder
JMETER_FOLDER      = JSON_OUTPUT_FOLDER / "JMeter Specific Data"  # JMeter output folder
URL_FILTER         = ["connexus.com", "pearson.com"]              # None = no filter

# ── Helpers ───────────────────────────────────────────────────────────────────

SEP  = "=" * 68
THIN = "-" * 68


def _banner(title: str) -> None:
    print(f"\n{SEP}")
    print(f"  {title}")
    print(SEP)


def _done(label: str, elapsed: float) -> None:
    print(f"\n  ✓ {label} completed in {elapsed:.1f}s")
    print(THIN)


def _abort(stage: str, err: Exception) -> None:
    print(f"\n  ✗ {stage} FAILED: {err}")
    print(THIN)
    sys.exit(1)


def _force_remove_readonly(target: Path) -> None:
    """
    Remove a file or folder tree on Windows even if files are read-only.
    Strips the read-only attribute from every file before deleting.
    """
    if target.is_file():
        target.chmod(stat.S_IWRITE)
        target.unlink()
    elif target.is_dir():
        for item in target.rglob("*"):
            if item.is_file():
                item.chmod(stat.S_IWRITE)
        shutil.rmtree(target)


def _cleanup_outputs() -> None:
    """
    Delete ALL previous output files/folders before a fresh run.
    Handles Windows read-only files gracefully.
    """
    targets = [
        JSON_OUTPUT_FOLDER,   # wipes all JSON + grouped + JMeter Specific Data
        REPORT_OUTPUT,        # wipes report.json
    ]
    cleaned_any = False
    for target in targets:
        try:
            if target.exists():
                kind = "folder" if target.is_dir() else "file"   # check BEFORE delete
                _force_remove_readonly(target)
                print(f"  🗑  Removed {kind:<6} : {target.name}")
                cleaned_any = True
            else:
                print(f"  –  Not found (skip) : {target.name}")
        except Exception as e:
            print(f"  ⚠  Could not remove '{target.name}': {e}")

    if not cleaned_any:
        print("  –  Nothing to clean – this looks like a first run.")


# ── Stage 1 – SAZ → JSON ──────────────────────────────────────────────────────

def stage_saz_to_json():
    """
    Convert all .saz files in SAZ_INPUT_FOLDER to JSON.
    Returns (stats, generated_files) where generated_files is the list
    of Path objects that were actually written in THIS run.
    """
    _banner("STAGE 1 – SAZ TO JSON CONVERSION")
    print(f"  Input  : {SAZ_INPUT_FOLDER}")
    print(f"  Output : {JSON_OUTPUT_FOLDER}")
    if URL_FILTER:
        print(f"  Filter : {URL_FILTER}")
    print()

    t0 = time.time()
    stats: dict = {}
    try:
        stats = batch_convert_saz_files(
            input_folder=SAZ_INPUT_FOLDER,
            output_folder=JSON_OUTPUT_FOLDER,
            url_filter=URL_FILTER,
        )
    except Exception as e:
        _abort("Stage 1 (saz_to_json)", e)
        return {}, []  # unreachable – _abort calls sys.exit(1)

    # Collect EXACTLY the files Stage 1 just wrote (no old/stale files)
    generated_files = [
        Path(f["output"])
        for f in stats.get("files", [])
        if f.get("status") == "success" and f.get("output")
    ]

    print(f"\n  Total    : {stats.get('total', 0)}")
    print(f"  Success  : {stats.get('success', 0)}")
    print(f"  Failed   : {stats.get('failed', 0)}")
    if generated_files:
        print(f"  Created  :")
        for gf in generated_files:
            print(f"    → {gf.name}")
    _done("Stage 1", time.time() - t0)
    return stats, generated_files


# ── Stage 2 – Dynamic Value & Correlation Analysis ────────────────────────────

def stage_analyze_dynamic(generated_files: list = None) -> bool:
    """
    Returns True if analysis ran, False if skipped.

    Uses EXACTLY the files Stage 1 just created (passed via generated_files).
    Falls back to auto-discovery only when generated_files is not supplied.
    This prevents stale/old JSON files from being picked up by accident.
    """
    _banner("STAGE 2 – DYNAMIC VALUE & CORRELATION ANALYSIS")

    file_a = file_b = None

    if generated_files and len(generated_files) >= 2:
        # ✔ Use precisely what Stage 1 produced – no stale files
        file_a, file_b = generated_files[0], generated_files[1]
        print(f"  Source : files produced by Stage 1")
    else:
        # Fallback: auto-discover (e.g. when Stage 2 is called standalone)
        try:
            file_a, file_b = discover_json_files(JSON_OUTPUT_FOLDER)
            print(f"  Source : auto-discovered from {JSON_OUTPUT_FOLDER.name}/")
        except FileNotFoundError:
            print(f"\n  ⚠  JSON folder not found : {JSON_OUTPUT_FOLDER}")
            print(f"  Skipping Stage 2 – place .saz files in "
                  f"'{SAZ_INPUT_FOLDER.name}/' and re-run.")
            print(THIN)
            return False
        except ValueError as e:
            print(f"\n  ⚠  {e}")
            print(f"  Skipping Stage 2 – need at least 2 JSON files in "
                  f"'{JSON_OUTPUT_FOLDER.name}/'.")
            print(THIN)
            return False

    print(f"  Run 1  : {file_a.name}")
    print(f"  Run 2  : {file_b.name}")
    print(f"  Report : {REPORT_OUTPUT.name}")
    print()

    t0 = time.time()
    try:
        analyze(
            file_a=file_a,
            file_b=file_b,
            output_report=REPORT_OUTPUT,
            verbose=True,
        )
    except Exception as e:
        _abort("Stage 2 (analyze_dynamic)", e)
        return False  # unreachable

    _done("Stage 2", time.time() - t0)
    return True


# ── Stage 3 – JMeter Data Extraction ─────────────────────────────────────────

def stage_extract_jmeter() -> None:
    _banner("STAGE 3 – JMETER DATA EXTRACTION")
    print(f"  Source : {GROUPED_FOLDER}")
    print(f"  Output : {JMETER_FOLDER}")
    print()

    t0 = time.time()
    try:
        extract_jmeter_main(
            grouped_root=GROUPED_FOLDER,
            output_root=JMETER_FOLDER,
            skip_options=True,
        )
    except Exception as e:
        _abort("Stage 3 (extract_jmeter_data)", e)
        return  # unreachable

    _done("Stage 3", time.time() - t0)


# ── Main orchestrator ─────────────────────────────────────────────────────────

def main() -> None:
    pipeline_start = time.time()

    print(f"\n{SEP}")
    print("  FULL PIPELINE ORCHESTRATOR")
    print("  SAZ → JSON → Dynamic Analysis → JMeter Data")
    print(SEP)

    # ── Pre-Stage: wipe ALL previous outputs for a guaranteed fresh run ───────
    _banner("PRE-STAGE – CLEANING PREVIOUS OUTPUTS")
    _cleanup_outputs()

    # ── Stage 1: .saz → JSON (returns the exact files it created) ─────────────
    stats, generated_files = stage_saz_to_json()

    # ── Stage 2: analysis using EXACTLY the files Stage 1 produced ────────────
    stage2_ran = stage_analyze_dynamic(generated_files=generated_files)

    # ── Stage 3: JMeter extraction ────────────────────────────────────────────
    if stage2_ran:
        stage_extract_jmeter()
    else:
        print(f"\n  ⚠  Stage 3 skipped – no grouped data to process.")
        print(f"  Add .saz files to '{SAZ_INPUT_FOLDER.name}/' and re-run the pipeline.\n")

    total = time.time() - pipeline_start
    print(f"\n{SEP}")
    print(f"  PIPELINE COMPLETE  –  total time: {total:.1f}s")
    print(f"  Outputs:")
    print(f"    JSON files   → {JSON_OUTPUT_FOLDER}/")
    print(f"    Groups       → {GROUPED_FOLDER}/")
    print(f"    Report       → {REPORT_OUTPUT}")
    print(f"    JMeter data  → {JMETER_FOLDER}/")
    print(SEP + "\n")


if __name__ == "__main__":
    main()
