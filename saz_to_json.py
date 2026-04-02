import zipfile
import json
import xml.etree.ElementTree as ET
from pathlib import Path
import os
import re


def normalize_url_filters(url_filter):
    if not url_filter:
        return []

    if isinstance(url_filter, str):
        filter_values = [value.strip() for value in url_filter.split(",")]
    else:
        filter_values = []
        for value in url_filter:
            if value is None:
                continue
            filter_values.extend(part.strip() for part in str(value).split(","))

    return [value.lower() for value in filter_values if value]


def parse_raw_request(raw_bytes):
    if not raw_bytes:
        return {}
    try:
        text = raw_bytes.decode("utf-8", errors="replace")
    except Exception:
        return {"raw": str(raw_bytes)}

    lines = text.split("\r\n") if "\r\n" in text else text.split("\n")
    if not lines:
        return {}

    request_line = lines[0]
    parts = request_line.split(" ", 2)
    method = parts[0] if len(parts) > 0 else ""
    url = parts[1] if len(parts) > 1 else ""
    http_version = parts[2] if len(parts) > 2 else ""
    headers = {}
    body_start = 1
    for i, line in enumerate(lines[1:], 1):
        if line == "":
            body_start = i + 1
            break
        if ":" in line:
            key, _, value = line.partition(":")
            headers[key.strip()] = value.strip()

    body = "\r\n".join(lines[body_start:]) if body_start < len(lines) else ""

    return {
        "method": method,
        "url": url,
        "http_version": http_version,
        "headers": headers,
        "body": body,
    }


def parse_raw_response(raw_bytes):
    if not raw_bytes:
        return {}

    try:
        text = raw_bytes.decode("utf-8", errors="replace")
    except Exception:
        return {"raw": str(raw_bytes)}

    lines = text.split("\r\n") if "\r\n" in text else text.split("\n")
    if not lines:
        return {}

    status_line = lines[0]
    parts = status_line.split(" ", 2)
    http_version = parts[0] if len(parts) > 0 else ""
    status_code = parts[1] if len(parts) > 1 else ""
    status_text = parts[2] if len(parts) > 2 else ""

    headers = {}
    body_start = 1
    for i, line in enumerate(lines[1:], 1):
        if line == "":
            body_start = i + 1
            break
        if ":" in line:
            key, _, value = line.partition(":")
            headers[key.strip()] = value.strip()

    body = "\r\n".join(lines[body_start:]) if body_start < len(lines) else ""

    return {
        "http_version": http_version,
        "status_code": status_code,
        "status_text": status_text,
        "headers": headers,
        "body": body,
    }


def parse_metadata_xml(xml_bytes):
    metadata = {
        "comment": "",
        "flags": {}
    }

    if not xml_bytes:
        return metadata

    try:
        text = xml_bytes.decode("utf-8", errors="replace")
        root = ET.fromstring(text)

        # Extract SessionComment — this is where Fiddler stores the comment
        comment_el = root.find("SessionComment")
        if comment_el is not None and comment_el.text:
            metadata["comment"] = comment_el.text.strip()

        # Extract all flags (key-value pairs Fiddler stores per session)
        flags_el = root.find("SessionFlags")
        if flags_el is not None:
            for flag in flags_el.findall("SessionFlag"):
                name = flag.get("N", "")
                value = flag.get("V", "")
                if name:
                    metadata["flags"][name] = value

            # Also check for comment inside flags (some Fiddler versions store it here)
            comment_flag = metadata["flags"].get("ui-comments", "")
            if comment_flag and not metadata["comment"]:
                metadata["comment"] = comment_flag

    except ET.ParseError as e:
        metadata["parse_error"] = str(e)

    return metadata


def parse_saz_to_json(saz_file_path, output_json_path=None, verbose=True, url_filter=None):

    normalized_filters = normalize_url_filters(url_filter)

    if output_json_path is None:
        output_json_path = Path(saz_file_path).stem + ".json"

    if not os.path.exists(saz_file_path):
        print(f"[ERROR] File not found: {saz_file_path}")
        raise FileNotFoundError(f"File not found: {saz_file_path}")

    sessions = []

    with zipfile.ZipFile(saz_file_path, "r") as saz:
        all_files = saz.namelist()

        # Find all session IDs by looking at request files (####_c.txt pattern)
        session_ids = set()
        for f in all_files:
            match = re.match(r"raw/(\d+)_c\.txt", f)
            if match:
                session_ids.add(match.group(1))

        if verbose:
            print(f"  Found {len(session_ids)} sessions in {Path(saz_file_path).name}")

        for sid in sorted(session_ids, key=lambda x: int(x)):
            request_file = f"raw/{sid}_c.txt"  # client request
            response_file = f"raw/{sid}_s.txt"  # server response
            metadata_file = f"raw/{sid}_m.xml"  # metadata with comment

            # Read request
            request_data = {}
            if request_file in all_files:
                raw_req = saz.read(request_file)
                request_data = parse_raw_request(raw_req)

            # Read response
            response_data = {}
            if response_file in all_files:
                raw_res = saz.read(response_file)
                response_data = parse_raw_response(raw_res)

            # Read metadata / comment
            metadata = {}
            if metadata_file in all_files:
                raw_meta = saz.read(metadata_file)
                metadata = parse_metadata_xml(raw_meta)
            else:
                metadata = {"comment": "", "flags": {}}

            # Apply URL filter if specified
            session_url = request_data.get("url", "")
            if normalized_filters and not any(filter_value in session_url.lower() for filter_value in normalized_filters):
                if verbose:
                    print(f"    Session {sid}: skipped (URL does not contain any of {normalized_filters})")
                continue

            session = {
                "session_id": int(sid),
                "comment": metadata.get("comment", ""),
                "flags": metadata.get("flags", {}),
                "request": request_data,
                "response": response_data,
            }

            sessions.append(session)

            if verbose:
                comment_display = metadata.get("comment", "") or "(no comment)"
                method = request_data.get('method', '?')
                url = request_data.get('url', '?')[:60]
                print(f"    Session {sid}: {method} {url}  | comment: {comment_display}")

    output = {
        "source_file": os.path.basename(saz_file_path),
        "total_sessions": len(sessions),
        "sessions": sessions
    }

    with open(output_json_path, "w", encoding="utf-8") as f:
        json.dump(output, f, indent=2, ensure_ascii=False)

    if verbose:
        print(f"  ✓ Converted {len(sessions)} sessions → {output_json_path}")

    return output


def batch_convert_saz_files(input_folder='.saz_Files', output_folder='json(.saz)_Files', verbose=True, url_filter=None):

    # Create input folder if it doesn't exist
    input_path = Path(input_folder)
    if not input_path.exists():
        if verbose:
            print(f"Creating input folder: {input_folder}")
        input_path.mkdir(parents=True, exist_ok=True)
        if verbose:
            print(f"Please place your .saz files in the '{input_folder}' folder and run again.")
        return {
            'total': 0,
            'success': 0,
            'failed': 0,
            'files': []
        }

    # Create output folder if it doesn't exist
    output_path = Path(output_folder)
    output_path.mkdir(parents=True, exist_ok=True)

    # Find all .saz files in input folder
    saz_files = list(input_path.glob('*.saz'))

    if not saz_files:
        if verbose:
            print(f"No .saz files found in '{input_folder}' folder.")
        return {
            'total': 0,
            'success': 0,
            'failed': 0,
            'files': []
        }

    if verbose:
        print(f"\n{'=' * 60}")
        print(f"Found {len(saz_files)} .saz file(s) to convert")
        print(f"Input folder:  {input_folder}")
        print(f"Output folder: {output_folder}")
        print(f"{'=' * 60}\n")

    stats = {
        'total': len(saz_files),
        'success': 0,
        'failed': 0,
        'files': []
    }

    # Process each .saz file
    for idx, saz_file in enumerate(saz_files, 1):
        if verbose:
            print(f"[{idx}/{len(saz_files)}] Processing: {saz_file.name}")

        try:
            # Generate output filename
            output_filename = saz_file.stem + '.json'
            output_filepath = output_path / output_filename

            # Convert the file
            parse_saz_to_json(str(saz_file), str(output_filepath), verbose=verbose, url_filter=url_filter)

            stats['success'] += 1
            stats['files'].append({
                'input': str(saz_file),
                'output': str(output_filepath),
                'status': 'success'
            })

        except Exception as e:
            if verbose:
                print(f"  ✗ Failed to convert {saz_file.name}: {str(e)}")
            stats['failed'] += 1
            stats['files'].append({
                'input': str(saz_file),
                'output': None,
                'status': 'failed',
                'error': str(e)
            })

    # Print summary
    if verbose:
        print(f"\n{'=' * 60}")
        print(f"CONVERSION SUMMARY")
        print(f"{'=' * 60}")
        print(f"Total files:      {stats['total']}")
        print(f"✓ Successful:     {stats['success']}")
        print(f"✗ Failed:         {stats['failed']}")
        print(f"{'=' * 60}\n")

        if stats['success'] > 0:
            print(f"JSON files saved to: {output_folder}/")

    return stats


# ── Entry point ───────────────────────────────────────────────────────────────
if __name__ == "__main__":
    import sys

    args = sys.argv[1:]

    # Extract optional --filter <value> from args
    url_filter = []
    cli_filters = []
    cleaned_args = []
    idx = 0
    while idx < len(args):
        if args[idx] == "--filter" and idx + 1 < len(args):
            cli_filters.append(args[idx + 1])
            idx += 2
            continue
        cleaned_args.append(args[idx])
        idx += 1

    args = cleaned_args
    if cli_filters:
        url_filter = cli_filters

    if args:
        if args[0] == '--batch':
            # Batch mode with custom folders
            input_folder = args[1] if len(args) > 1 else '.saz_Files'
            output_folder = args[2] if len(args) > 2 else 'json(.saz)_Files'
            batch_convert_saz_files(input_folder, output_folder, url_filter=url_filter)
        else:
            # Single file conversion
            saz_file = args[0]
            json_file = args[1] if len(args) > 1 else None
            parse_saz_to_json(saz_file, json_file, url_filter=url_filter)
    else:
        # Default: batch mode with default folders
        print("Running in batch mode (default)")
        print("Use: python saz_to_json.py <file.saz> [output.json] for single file conversion")
        print("Use: python saz_to_json.py --batch [input_folder] [output_folder] for custom folders")
        print("Use: python saz_to_json.py --filter connexus.com --filter pearson.com  to keep only matching sessions\n")
        batch_convert_saz_files(url_filter=url_filter)
