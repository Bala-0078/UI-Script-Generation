"""
extract_jmeter_data.py
======================
Reads grouped session JSON files from:
    json(.saz)_Files/grouped/<scenario>/<group>.json

Extracts JMeter-relevant HTTP Sampler data and writes output to:
    json(.saz)_Files/JMeter Specific Data/<scenario>/<group>.json

For every real HTTP request the following JMeter elements are extracted:
  ┌─────────────────────────────────────────────────────────────────┐
  │  HTTP Request Sampler  – method, protocol, server, port,        │
  │                          path, query params, body, content-type │
  │  HTTP Header Manager   – custom/application headers only        │
  │  Cookie Breakdown      – cookies parsed from Cookie header      │
  │  Response Assertion    – expected status code & message         │
  │  Think Time Hint       – estimated ms from Fiddler timestamps   │
  └─────────────────────────────────────────────────────────────────┘

CONNECT (TLS tunnel) and OPTIONS (CORS preflight) sessions are skipped
by default (configurable below).

Usage:
    python extract_jmeter_data.py
    python extract_jmeter_data.py --include-options   # keep OPTIONS
    python extract_jmeter_data.py --folder path/to/grouped
"""

import argparse
import json
import re
from datetime import datetime
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

# ── Paths ─────────────────────────────────────────────────────────────────────

DEFAULT_GROUPED_ROOT = Path("json(.saz)_Files/grouped")
DEFAULT_OUTPUT_ROOT  = Path("json(.saz)_Files/JMeter Specific Data")

# ── Filtering rules ───────────────────────────────────────────────────────────

# These HTTP methods are always skipped (Fiddler internals / noise)
SKIP_METHODS = {"CONNECT"}

# Headers that JMeter manages automatically – do NOT add to Header Manager
JMETER_AUTO_HEADERS = {
    "host",
    "user-agent",
    "accept",
    "accept-encoding",
    "accept-language",
    "content-length",
    "connection",
    "cache-control",
    "pragma",
    "upgrade-insecure-requests",
    "sec-fetch-dest",
    "sec-fetch-mode",
    "sec-fetch-site",
    "sec-fetch-user",
    "priority",
    # Conditional cache headers – usually handled by JMeter Cache Manager
    "if-modified-since",
    "if-none-match",
    "if-range",
}

# ── Utility helpers ───────────────────────────────────────────────────────────

def is_binary(text: str) -> bool:
    """Return True when text contains > 5 % replacement characters (gzip etc.)."""
    if not text:
        return False
    return text.count("\ufffd") > len(text) * 0.05


def detect_body_format(body: str, content_type: str) -> str:
    """Identify body encoding: json / xml / form / text / binary / none."""
    if not body:
        return "none"
    if is_binary(body):
        return "binary"
    ct = content_type.lower()
    b  = body.strip()
    if "json" in ct or b.startswith(("{", "[")):
        return "json"
    if "xml" in ct or "text/plain" in ct and b.startswith("<"):
        return "xml"
    if b.startswith("<") and b.endswith(">"):
        return "xml"
    if "form" in ct or (re.search(r'^\w+=', b) and "&" in b):
        return "form"
    if "text" in ct:
        return "text"
    return "raw"


def parse_url(url: str) -> dict:
    """Split a full URL into JMeter HTTP Request fields."""
    if not url.startswith("http"):
        return {}
    try:
        p = urlsplit(url)
        port = p.port
        if port is None:
            port = 443 if p.scheme == "https" else 80

        query_params: dict = {}
        for k, v in parse_qsl(p.query, keep_blank_values=True):
            if k in query_params:
                existing = query_params[k]
                if isinstance(existing, list):
                    existing.append(v)
                else:
                    query_params[k] = [existing, v]
            else:
                query_params[k] = v

        return {
            "protocol":    p.scheme,
            "server_name": p.hostname or "",
            "port":        str(port),
            "path":        p.path or "/",
            "query_params": query_params,
        }
    except Exception:
        return {}


def parse_cookies(cookie_header: str) -> dict:
    """Parse a Cookie: request header into {name: value} pairs."""
    _COOKIE_ATTRS = {"path", "domain", "expires", "max-age", "samesite",
                     "secure", "httponly", "version"}
    cookies: dict = {}
    for part in cookie_header.split(";"):
        part = part.strip()
        if "=" in part:
            name, _, val = part.partition("=")
            name = name.strip()
            val  = val.strip()
            if name.lower() not in _COOKIE_ATTRS:
                cookies[name] = val
    return cookies


def filter_headers(headers: dict, skip_cookies: bool = False) -> dict:
    """Return only the headers JMeter needs in its Header Manager."""
    result: dict = {}
    for k, v in (headers or {}).items():
        kl = k.lower()
        if kl in JMETER_AUTO_HEADERS:
            continue
        if skip_cookies and kl == "cookie":
            continue
        result[k] = v
    return result


def make_label(session: dict, parsed: dict) -> str:
    """Build a descriptive JMeter sampler label."""
    req     = session.get("request", {})
    method  = req.get("method", "")
    path    = parsed.get("path", "")
    comment = session.get("comment", "")
    sid     = session.get("session_id", "")
    if len(path) > 55:
        path = path[:55] + "…"
    return f"{comment} | {sid} | {method} {path}"


def parse_fiddler_time(time_str: str):
    """Parse Fiddler StartTime 'HH:MM:SS.mmm' → datetime (today's date)."""
    try:
        t = datetime.strptime(time_str.strip(), "%H:%M:%S.%f")
        return t
    except Exception:
        return None


# ── Per-session extraction ────────────────────────────────────────────────────

def extract_session(session: dict, skip_options: bool) -> dict | None:
    """
    Extract all JMeter-relevant data from one session.
    Returns None if the session should be skipped.
    """
    req    = session.get("request", {})
    res    = session.get("response", {})
    method = req.get("method", "").upper()
    url    = req.get("url", "")

    # ── Skip rules ────────────────────────────────────────────────────────────
    if method in SKIP_METHODS:
        return None                              # TLS CONNECT tunnel

    if skip_options and method == "OPTIONS":
        return None                              # CORS preflight

    if not url.startswith("http"):
        return None                              # non-HTTP (relative, CONNECT)

    parsed = parse_url(url)
    if not parsed:
        return None

    # ── Request body ─────────────────────────────────────────────────────────
    body         = req.get("body", "") or ""
    content_type = req.get("headers", {}).get("Content-Type", "")
    body_format  = detect_body_format(body, content_type)

    if body_format == "binary":
        body = None          # discard binary blobs (gzip HTML etc.)

    # ── Headers for JMeter Header Manager ────────────────────────────────────
    raw_headers     = req.get("headers", {}) or {}
    cookie_header   = raw_headers.get("Cookie", "")
    cookies         = parse_cookies(cookie_header) if cookie_header else {}
    jmeter_headers  = filter_headers(raw_headers, skip_cookies=False)

    # ── Authorization ─────────────────────────────────────────────────────────
    auth_header = raw_headers.get("Authorization", "")
    auth_type   = ""
    auth_token  = ""
    if auth_header:
        parts     = auth_header.split(" ", 1)
        auth_type = parts[0]
        auth_token = parts[1] if len(parts) > 1 else ""

    # ── Fiddler start-time (for think time estimation) ────────────────────────
    # StartTime appears in Fiddler-injected CONNECT response headers
    fiddler_start = session.get("response", {}).get("headers", {}).get("StartTime", "")

    return {
        "label":          make_label(session, parsed),
        "session_id":     session.get("session_id"),
        "comment":        session.get("comment", ""),

        # ── HTTP Request Sampler fields ───────────────────────────────────────
        "http_sampler": {
            "method":        method,
            "protocol":      parsed["protocol"],
            "server_name":   parsed["server_name"],
            "port":          parsed["port"],
            "path":          parsed["path"],
            "query_params":  parsed["query_params"],
            "body_format":   body_format,
            "body":          body,
            "content_type":  content_type,
            "follow_redirects": True,
            "keep_alive":       True,
            "use_multipart":    body_format == "form",
        },

        # ── HTTP Header Manager ───────────────────────────────────────────────
        "header_manager": jmeter_headers,

        # ── Cookie breakdown (helps set up JMeter Cookie Manager) ─────────────
        "cookies": cookies,

        # ── Authorization info ────────────────────────────────────────────────
        "authorization": {
            "type":     auth_type,
            "token":    auth_token[:80] + ("…" if len(auth_token) > 80 else ""),
        } if auth_header else None,

        # ── Response Assertion ────────────────────────────────────────────────
        "assertion": {
            "response_code":    res.get("status_code", ""),
            "response_message": res.get("status_text", ""),
        },

        # ── Think time hint (from Fiddler, if present) ────────────────────────
        "_fiddler_start_time": fiddler_start or None,
    }


# ── Think time calculator ─────────────────────────────────────────────────────

def attach_think_times(samplers: list) -> None:
    """
    Mutate each sampler in-place, adding think_time_ms where computable.
    Think time = gap between consecutive Fiddler start-times (ms).
    """
    times = []
    for s in samplers:
        t = parse_fiddler_time(s.get("_fiddler_start_time") or "")
        times.append(t)

    for i, sampler in enumerate(samplers):
        if i > 0 and times[i] and times[i - 1]:
            delta_ms = (times[i] - times[i - 1]).total_seconds() * 1000
            # Ignore negative or unrealistically large gaps (> 5 min)
            if 0 <= delta_ms <= 300_000:
                sampler["think_time_ms"] = round(delta_ms)
            else:
                sampler["think_time_ms"] = None
        else:
            sampler["think_time_ms"] = None

        # Remove internal field
        sampler.pop("_fiddler_start_time", None)


# ── JSON loader with auto-repair ─────────────────────────────────────────────

def _repair_json(text: str) -> str:
    """
    Best-effort repair of common JSON corruption found in SAZ exports.
    Currently handles: bare (unquoted) identifiers that appear between
    a JSON string value and the next comma, e.g.
        "x-processinfo": "firefox:26136",admin_test1,
    is repaired to:
        "x-processinfo": "firefox:26136",
    """
    # Remove bare-word identifiers sitting after a string-value comma pair
    # Pattern: "string_value", bare_word,   →  "string_value",
    repaired = re.sub(
        r'("(?:[^"\\]|\\.)*")\s*,\s*([A-Za-z_]\w*)\s*,',
        r'\1,',
        text,
    )
    return repaired


def load_json_file(path: Path) -> tuple:
    """
    Load a JSON file.  On failure, attempt auto-repair and retry.
    Returns (data_dict, warnings_list).
    """
    warnings: list = []
    with open(path, encoding="utf-8") as f:
        raw = f.read()

    try:
        return json.loads(raw), warnings
    except json.JSONDecodeError as first_err:
        warnings.append(f"JSON parse error on first attempt: {first_err}")
        repaired = _repair_json(raw)
        try:
            data = json.loads(repaired)
            warnings.append("Auto-repair succeeded (stripped stray bare-word tokens).")
            return data, warnings
        except json.JSONDecodeError as second_err:
            warnings.append(f"Auto-repair failed: {second_err}")
            return {}, warnings


# ── Group-file processor ──────────────────────────────────────────────────────

def process_group_file(json_path: Path, scenario_name: str,
                       output_dir: Path, skip_options: bool) -> dict:
    """
    Process one group JSON file (e.g. Login.json) and write output.
    Returns a summary dict for the scenario-level summary.
    """
    data, load_warnings = load_json_file(json_path)
    if load_warnings:
        for w in load_warnings:
            print(f"    ⚠  {json_path.name}: {w}")

    sessions   = data.get("sessions", [])
    group_name = json_path.stem

    # Counters
    n_connect = n_options = n_no_url = 0
    samplers: list = []

    for session in sessions:
        method = session.get("request", {}).get("method", "").upper()
        url    = session.get("request", {}).get("url", "")

        if method == "CONNECT":
            n_connect += 1
            continue
        if skip_options and method == "OPTIONS":
            n_options += 1
            continue
        if not url.startswith("http"):
            n_no_url += 1
            continue

        result = extract_session(session, skip_options)
        if result:
            samplers.append(result)

    attach_think_times(samplers)

    # Collect unique servers used in this group
    unique_servers = sorted({
        f"{s['http_sampler']['protocol']}://"
        f"{s['http_sampler']['server_name']}:"
        f"{s['http_sampler']['port']}"
        for s in samplers
    })

    # Collect all header keys used
    header_keys = sorted({
        k for s in samplers for k in s["header_manager"].keys()
    })

    # Collect all methods used
    methods_used = sorted({s["http_sampler"]["method"] for s in samplers})

    output = {
        "scenario":   scenario_name,
        "group":      group_name,
        "source_file": str(json_path),

        # ── Statistics ────────────────────────────────────────────────────────
        "statistics": {
            "total_sessions":      len(sessions),
            "actionable_requests": len(samplers),
            "skipped_connect":     n_connect,
            "skipped_options":     n_options,
            "skipped_no_url":      n_no_url,
        },

        # ── JMeter Test Plan hints ─────────────────────────────────────────────
        "jmeter_hints": {
            "unique_servers":       unique_servers,
            "http_request_defaults": _suggest_defaults(unique_servers),
            "header_keys_used":     header_keys,
            "methods_used":         methods_used,
            "has_auth_headers":     any(s["authorization"] for s in samplers),
            "has_cookies":          any(s["cookies"] for s in samplers),
            "has_post_body":        any(
                s["http_sampler"]["body"] for s in samplers
            ),
        },

        # ── HTTP Samplers ─────────────────────────────────────────────────────
        "http_samplers": samplers,
    }

    output_dir.mkdir(parents=True, exist_ok=True)
    out_path = output_dir / f"{group_name}.json"
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(output, f, indent=2, ensure_ascii=False)

    print(f"    ✓ {group_name}.json  "
          f"({len(samplers)} samplers  |  "
          f"{n_connect} CONNECT skipped  |  "
          f"{n_options} OPTIONS skipped)")
    return output


def _suggest_defaults(servers: list) -> dict:
    """
    Suggest HTTP Request Defaults values if all requests share one server.
    """
    if len(servers) == 1:
        try:
            p = urlsplit(servers[0])
            return {
                "protocol":    p.scheme,
                "server_name": p.hostname or "",
                "port":        str(p.port or ""),
                "note": "Single server – safe to set as HTTP Request Defaults",
            }
        except Exception:
            pass
    return {
        "note": f"{len(servers)} different servers – set per-sampler or use variables"
    }


# ── Scenario-level summary ────────────────────────────────────────────────────

def write_scenario_summary(scenario_name: str, group_outputs: list,
                            output_dir: Path) -> None:
    """Write _summary.json for the whole scenario."""
    all_servers: set = set()
    all_header_keys: set = set()
    total_sessions = 0
    total_samplers = 0
    groups_summary = []

    for g in group_outputs:
        stats = g["statistics"]
        hints = g["jmeter_hints"]
        total_sessions += stats["total_sessions"]
        total_samplers += stats["actionable_requests"]
        all_servers.update(hints["unique_servers"])
        all_header_keys.update(hints["header_keys_used"])
        groups_summary.append({
            "group":               g["group"],
            "total_sessions":      stats["total_sessions"],
            "actionable_requests": stats["actionable_requests"],
            "skipped_connect":     stats["skipped_connect"],
            "skipped_options":     stats["skipped_options"],
            "has_auth":            hints["has_auth_headers"],
            "has_cookies":         hints["has_cookies"],
            "has_post_body":       hints["has_post_body"],
        })

    summary = {
        "scenario": scenario_name,

        "totals": {
            "total_sessions":      total_sessions,
            "actionable_requests": total_samplers,
        },

        "groups": groups_summary,

        "jmeter_test_plan_guide": {
            "thread_group_name":    scenario_name,
            "all_servers":          sorted(all_servers),
            "http_request_defaults": _suggest_defaults(sorted(all_servers)),
            "all_header_keys_seen": sorted(all_header_keys),
            "recommended_elements": _recommend_elements(group_outputs),
        },
    }

    out_path = output_dir / "_summary.json"
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2, ensure_ascii=False)
    print(f"  ✓ _summary.json  (totals: {total_sessions} sessions, "
          f"{total_samplers} actionable requests)")


def _recommend_elements(group_outputs: list) -> list:
    """Return a list of JMeter element recommendations based on the data."""
    recs: list = []
    has_auth    = any(g["jmeter_hints"]["has_auth_headers"] for g in group_outputs)
    has_cookies = any(g["jmeter_hints"]["has_cookies"]      for g in group_outputs)
    has_post    = any(g["jmeter_hints"]["has_post_body"]     for g in group_outputs)
    servers     = {
        s for g in group_outputs for s in g["jmeter_hints"]["unique_servers"]
    }

    recs.append("HTTP Request Defaults – set base URL / server")

    if len(servers) == 1:
        recs.append("HTTP Request Defaults – single server detected, "
                    "configure protocol/host/port globally")

    if has_cookies:
        recs.append("HTTP Cookie Manager – cookies detected in requests")

    if has_auth:
        recs.append("HTTP Header Manager (Thread Group level) – "
                    "Authorization header detected; use correlation variable")

    if has_post:
        recs.append("HTTP Request Body – POST/PUT bodies detected; "
                    "review body_format field for JSON/XML/form handling")

    recs.append("Response Assertion – use assertion.response_code per sampler")
    recs.append("Gaussian Random Timer – add think time between samplers")
    recs.append("CSV Data Set Config – parameterize credentials/user-data fields")
    recs.append("Regular Expression / JSON Extractor – handle correlations "
                "(see report.json from analyze_dynamic.py)")

    return recs


# ── Main ──────────────────────────────────────────────────────────────────────

def main(grouped_root: Path = DEFAULT_GROUPED_ROOT,
         output_root:  Path = DEFAULT_OUTPUT_ROOT,
         skip_options: bool = True) -> None:

    grouped_root = Path(grouped_root)
    output_root  = Path(output_root)

    if not grouped_root.exists():
        print(f"\n  ✗ Grouped folder not found: {grouped_root}")
        return

    scenario_dirs = sorted(d for d in grouped_root.iterdir() if d.is_dir())
    if not scenario_dirs:
        print(f"\n  ✗ No scenario sub-folders found in: {grouped_root}")
        return

    SEP  = "=" * 68
    THIN = "-" * 68
    print(f"\n{SEP}")
    print("  JMETER DATA EXTRACTION")
    print(SEP)
    print(f"  Source  : {grouped_root}")
    print(f"  Output  : {output_root}")
    print(f"  Scenarios found : {len(scenario_dirs)}")
    print(f"  Skip OPTIONS    : {skip_options}")
    print(THIN)

    for scenario_dir in scenario_dirs:
        scenario_name = scenario_dir.name
        print(f"\n  Scenario : {scenario_name}")
        print(f"  {THIN[:50]}")

        json_files = sorted(scenario_dir.glob("*.json"))
        if not json_files:
            print("    ⚠  No JSON files found – skipping")
            continue

        output_scenario_dir = output_root / scenario_name
        group_outputs: list = []

        for json_file in json_files:
            result = process_group_file(
                json_file, scenario_name, output_scenario_dir, skip_options
            )
            group_outputs.append(result)

        write_scenario_summary(scenario_name, group_outputs, output_scenario_dir)

    print(f"\n{SEP}")
    print(f"  ✓ All done!  Output folder → {output_root}")
    print(SEP + "\n")


# ── CLI ───────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Extract JMeter-specific data from grouped SAZ JSON files.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Use default folders (grouped → JMeter Specific Data):
  python extract_jmeter_data.py

  # Include OPTIONS (CORS preflight) requests:
  python extract_jmeter_data.py --include-options

  # Use a custom grouped folder:
  python extract_jmeter_data.py --folder path/to/grouped

  # Custom output folder:
  python extract_jmeter_data.py --output path/to/output
        """,
    )
    parser.add_argument(
        "--folder", type=Path, default=DEFAULT_GROUPED_ROOT,
        help=f"Path to the grouped folder (default: {DEFAULT_GROUPED_ROOT})"
    )
    parser.add_argument(
        "--output", type=Path, default=DEFAULT_OUTPUT_ROOT,
        help=f"Output root folder (default: {DEFAULT_OUTPUT_ROOT})"
    )
    parser.add_argument(
        "--include-options", action="store_true",
        help="Include OPTIONS (CORS preflight) requests in the output"
    )
    args = parser.parse_args()

    main(
        grouped_root=args.folder,
        output_root=args.output,
        skip_options=not args.include_options,
    )

