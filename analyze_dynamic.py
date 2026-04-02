"""
analyze_dynamic.py
==================
Analyzes two SAZ-converted JSON runs to:
  1. DETECT DYNAMIC VALUES  – fields whose values change between run 1 and run 2
                              at the same request/response position.
  2. FIND CORRELATIONS      – within run 1, trace each dynamic value from the
                              response that first produced it to every subsequent
                              request that consumed it.

Scalable for ANY website – all tunable values live in Config, not hardcoded.

Usage (default files embedded):
    python analyze_dynamic.py

Override files, save a report, or tune for a different website:
    python analyze_dynamic.py file1.json file2.json --output report.json
    python analyze_dynamic.py --config my_site_config.json
    python analyze_dynamic.py --volatile-param requestId --skip-header x-trace-id
    python analyze_dynamic.py --min-token 6 --max-token 500
"""

import argparse
import hashlib
import json
import re
import xml.etree.ElementTree as ET
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit


# ─── Config dataclass ─────────────────────────────────────────────────────────

@dataclass
class Config:
    """
    All tunable parameters in one place.
    Defaults are generic / standard – no site-specific values.
    Override via config file (--config), CLI flags, or directly in Python.
    """

    # Token length thresholds
    min_token_len: int = 8      # shorter values are too generic to track
    max_token_len: int = 1500   # longer values are likely binary noise

    # Fiddler-internal session flags – always run-specific, never correlatable
    # (these come from the SAZ format itself, not from any particular website)
    skip_fiddler_flags: set = field(default_factory=lambda: {
        "x-clientport", "x-egressport", "x-hostip", "x-clientip",
        "x-processinfo", "starttime", "endtime",
        "https-client-sessionid", "x-responsebodytransferlength",
        "x-serversocket",
    })

    # Query params that change every run but carry NO correlation value.
    # Only truly standard/protocol-level params here – NO site-specific ones.
    volatile_query_keys: set = field(default_factory=lambda: {
        # OAuth 2 PKCE – always different per run, not worth tracking
        "code_challenge", "code_challenge_method",
        # Common anti-cache / anti-replay params used across many frameworks
        "nonce", "ts", "_", "rand", "t", "nocache", "v",
    })

    # Request headers that are noise for dynamic-value comparison
    skip_request_headers: set = field(default_factory=lambda: {
        "content-length", "user-agent", "accept",
        "accept-encoding", "accept-language",
        "cache-control", "pragma",
    })

    # Response headers that are noise for dynamic-value comparison
    # (CDN / infrastructure headers that change per request but have no
    #  correlation value – add vendor-specific ones via config file)
    skip_response_headers: set = field(default_factory=lambda: {
        "date", "content-length", "etag", "last-modified",
        # AWS CloudFront / S3 – common CDN headers
        "x-amz-version-id", "x-amz-request-id",
        "x-amz-cf-id", "x-cache", "via",
        # Generic infrastructure
        "x-request-id", "x-correlation-id",
        "traceparent", "tracestate",
    })


# ─── Config file & CLI builder ────────────────────────────────────────────────

def load_config_file(path) -> dict:
    """Load an optional JSON config file and return it as a dict."""
    if path and Path(path).exists():
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    return {}


def build_config(config_file_data=None, args=None) -> Config:
    """
    Build a Config by merging: defaults → config file → CLI args.

    Config file keys (all optional):
        min_token_length        int
        max_token_length        int
        volatile_query_keys     list[str]
        skip_request_headers    list[str]
        skip_response_headers   list[str]
        skip_fiddler_flags      list[str]
    """
    cfg = Config()
    data = config_file_data or {}

    if data.get("min_token_length"):
        cfg.min_token_len = int(data["min_token_length"])
    if data.get("max_token_length"):
        cfg.max_token_len = int(data["max_token_length"])
    for k in data.get("volatile_query_keys", []):
        cfg.volatile_query_keys.add(k.lower())
    for h in data.get("skip_request_headers", []):
        cfg.skip_request_headers.add(h.lower())
    for h in data.get("skip_response_headers", []):
        cfg.skip_response_headers.add(h.lower())
    for f in data.get("skip_fiddler_flags", []):
        cfg.skip_fiddler_flags.add(f.lower())

    if args:
        if getattr(args, "min_token", None) is not None:
            cfg.min_token_len = args.min_token
        if getattr(args, "max_token", None) is not None:
            cfg.max_token_len = args.max_token
        for p in getattr(args, "volatile_param", []):
            cfg.volatile_query_keys.add(p.lower())
        for h in getattr(args, "skip_header", []):
            cfg.skip_response_headers.add(h.lower())

    return cfg


# ─── Default folder & auto-discovery ─────────────────────────────────────────

DEFAULT_JSON_FOLDER = Path("json(.saz)_Files")


def discover_json_files(folder: Path = DEFAULT_JSON_FOLDER) -> tuple:
    """
    Scan *folder* for JSON files and return the first two found
    (sorted by name for deterministic ordering).

    Raises FileNotFoundError  if the folder does not exist.
    Raises ValueError         if fewer than 2 JSON files are found.
    """
    folder = Path(folder)
    if not folder.exists():
        raise FileNotFoundError(f"JSON folder not found: {folder}")

    json_files = sorted(folder.glob("*.json"))

    if len(json_files) < 2:
        raise ValueError(
            f"Expected at least 2 JSON files in '{folder}', "
            f"found {len(json_files)}: {[f.name for f in json_files]}"
        )

    return json_files[0], json_files[1]


# ─── Body / text utilities ────────────────────────────────────────────────────

def strip_chunked(text: str) -> str:
    """Remove Transfer-Encoding: chunked size lines before JSON parsing."""
    chunk_line = re.compile(r'^[0-9a-fA-F]+\r?\n')
    return "\n".join(
        line for line in text.split("\n") if not chunk_line.match(line)
    ).strip()


def try_parse_json(text: str):
    """Return parsed JSON object/array or None on failure."""
    if not text:
        return None
    try:
        return json.loads(text)
    except Exception:
        try:
            return json.loads(strip_chunked(text))
        except Exception:
            return None


def flatten_json(obj, prefix="") -> dict:
    """Recursively flatten a JSON object to {dotted.path: str_value} pairs."""
    result = {}
    if isinstance(obj, dict):
        for k, v in obj.items():
            result.update(flatten_json(v, f"{prefix}.{k}" if prefix else k))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            result.update(flatten_json(v, f"{prefix}[{i}]"))
    elif isinstance(obj, (str, int, float)) and obj not in (True, False, None):
        result[prefix] = str(obj)
    return result


def try_parse_xml(text: str) -> dict:
    """
    Parse XML body (SOAP / XML REST) and flatten to {tag_path: text_value}.
    Returns empty dict on failure.
    """
    try:
        root = ET.fromstring(text.strip())
        return _flatten_xml(root)
    except Exception:
        return {}


def _flatten_xml(el, prefix="") -> dict:
    """Recursively flatten an XML element tree to {path: value}."""
    # Strip XML namespace if present: {http://…}tag → tag
    tag = el.tag.split("}")[-1] if "}" in el.tag else el.tag
    path = f"{prefix}.{tag}" if prefix else tag
    result = {}
    if el.text and el.text.strip():
        result[path] = el.text.strip()
    for attr, val in el.attrib.items():
        result[f"{path}[@{attr}]"] = val
    for child in el:
        result.update(_flatten_xml(child, path))
    return result


def parse_cookie_header(cookie_str: str) -> dict:
    """
    Parse Cookie / Set-Cookie header into {name: value} pairs.
    Skips cookie attributes (path, domain, expires, …).
    """
    _ATTR = {"path", "domain", "expires", "max-age", "samesite",
             "secure", "httponly", "version"}
    values = {}
    for part in cookie_str.split(";"):
        part = part.strip()
        if "=" in part:
            name, _, val = part.partition("=")
            name, val = name.strip(), val.strip()
            if name.lower() not in _ATTR and val:
                values[name] = val
    return values


def parse_form_body(body: str) -> dict:
    """URL-form-encoded body → {key: value}."""
    try:
        return dict(parse_qsl(body, keep_blank_values=True))
    except Exception:
        return {}


def is_binary(text: str) -> bool:
    """Heuristic: body is binary/gzip if > 5% replacement characters."""
    return text.count("\ufffd") > len(text) * 0.05


# ─── Session loading & matching ───────────────────────────────────────────────

def load_sessions(json_file_path) -> list:
    with open(json_file_path, encoding="utf-8") as f:
        data = json.load(f)
    return data.get("sessions", [])


def _norm_url(url: str, cfg: Config) -> str:
    """Normalise URL for session matching – strip cfg.volatile_query_keys."""
    if not url.startswith("http"):
        return url.lower()
    p = urlsplit(url)
    q = sorted(
        (k, v) for k, v in parse_qsl(p.query, keep_blank_values=True)
        if k.lower() not in cfg.volatile_query_keys
    )
    return urlunsplit((p.scheme.lower(), p.netloc.lower(), p.path, urlencode(q), ""))


def _session_key(session: dict, cfg: Config) -> tuple:
    req = session.get("request", {})
    return (req.get("method", "").upper(), _norm_url(req.get("url", ""), cfg))


def match_sessions(sessions1: list, sessions2: list, cfg: Config) -> list:
    """
    Pair sessions between run 1 and run 2 by (method, normalised URL).
    Returns [(s1, s2), …] preserving order of run 1.
    """
    map2 = defaultdict(list)
    for s in sessions2:
        map2[_session_key(s, cfg)].append(s)

    used = set()
    pairs = []
    for s1 in sessions1:
        for c in map2.get(_session_key(s1, cfg), []):
            if id(c) not in used:
                used.add(id(c))
                pairs.append((s1, c))
                break
    return pairs


# ─── Dynamic value detection ──────────────────────────────────────────────────

def _make_dynamic(location, field_name, s1, value_run1, value_run2):
    req = s1.get("request", {})
    return {
        "location":        location,
        "field":           field_name,
        "comment":         s1.get("comment", ""),
        "session_id_run1": s1.get("session_id"),
        "method":          req.get("method", ""),
        "url":             req.get("url", ""),
        "value_run1":      str(value_run1)[:300],
        "value_run2":      str(value_run2)[:300],
    }


def _compare_dicts(dict1, dict2, location, s1, cfg: Config, skip_keys=None):
    """Yield dynamic records for every key whose value differs."""
    skip = {k.lower() for k in (skip_keys or set())}
    for key in set(dict1) | set(dict2):
        if key.lower() in skip:
            continue
        v1 = str(dict1.get(key, ""))
        v2 = str(dict2.get(key, ""))
        if v1 != v2 and len(v1) >= cfg.min_token_len:
            yield _make_dynamic(location, key, s1, v1, v2)


def find_dynamic_values(pairs: list, cfg: Config) -> list:
    """
    Compare matched (run1, run2) session pairs field by field.
    Supports: request headers, URL query params, request body (JSON / form / XML),
              response headers, response body (JSON / XML).
    Returns a deduplicated list of dynamic field records.
    """
    seen    = set()
    results = []

    def _add(record):
        key = (record["location"], record["field"],
               record["method"], record["url"])
        if key not in seen:
            seen.add(key)
            results.append(record)

    for s1, s2 in pairs:
        req1 = s1.get("request", {})
        req2 = s2.get("request", {})
        res1 = s1.get("response", {})
        res2 = s2.get("response", {})

        # ── Request headers ──────────────────────────────────────────────────
        for rec in _compare_dicts(
            req1.get("headers", {}), req2.get("headers", {}),
            "request.headers", s1, cfg,
            skip_keys=cfg.skip_request_headers
        ):
            _add(rec)

        # ── Request URL query params ─────────────────────────────────────────
        u1, u2 = req1.get("url", ""), req2.get("url", "")
        if u1 != u2 and u1.startswith("http"):
            q1 = dict(parse_qsl(urlsplit(u1).query, keep_blank_values=True))
            q2 = dict(parse_qsl(urlsplit(u2).query, keep_blank_values=True))
            for rec in _compare_dicts(q1, q2, "request.url.query", s1, cfg,
                                      skip_keys=cfg.volatile_query_keys):
                _add(rec)

        # ── Request body (JSON / XML / form) ─────────────────────────────────
        b1 = req1.get("body", "") or ""
        b2 = req2.get("body", "") or ""
        ct = req1.get("headers", {}).get("Content-Type", "").lower()
        if b1 and b2 and b1 != b2 and not is_binary(b1):
            if "json" in ct or b1.strip().startswith(("{", "[")):
                j1, j2 = try_parse_json(b1), try_parse_json(b2)
                if j1 and j2:
                    for rec in _compare_dicts(
                        flatten_json(j1), flatten_json(j2),
                        "request.body(json)", s1, cfg
                    ):
                        _add(rec)
            elif "xml" in ct or b1.strip().startswith("<"):
                x1, x2 = try_parse_xml(b1), try_parse_xml(b2)
                if x1 and x2:
                    for rec in _compare_dicts(
                        x1, x2, "request.body(xml)", s1, cfg
                    ):
                        _add(rec)
            elif "form" in ct or ("=" in b1 and "&" in b1):
                for rec in _compare_dicts(
                    parse_form_body(b1), parse_form_body(b2),
                    "request.body(form)", s1, cfg
                ):
                    _add(rec)

        # ── Response headers ─────────────────────────────────────────────────
        for rec in _compare_dicts(
            res1.get("headers", {}), res2.get("headers", {}),
            "response.headers", s1, cfg,
            skip_keys=cfg.skip_fiddler_flags | cfg.skip_response_headers
        ):
            _add(rec)

        # ── Response body (JSON / XML; skip binary/gzip) ─────────────────────
        rb1 = res1.get("body", "") or ""
        rb2 = res2.get("body", "") or ""
        rct = res1.get("headers", {}).get("Content-Type", "").lower()
        if rb1 and rb2 and rb1 != rb2 and not is_binary(rb1):
            if "json" in rct:
                rj1, rj2 = try_parse_json(rb1), try_parse_json(rb2)
                if rj1 and rj2:
                    for rec in _compare_dicts(
                        flatten_json(rj1), flatten_json(rj2),
                        "response.body(json)", s1, cfg
                    ):
                        _add(rec)
            elif "xml" in rct or rb1.strip().startswith("<"):
                rx1, rx2 = try_parse_xml(rb1), try_parse_xml(rb2)
                if rx1 and rx2:
                    for rec in _compare_dicts(
                        rx1, rx2, "response.body(xml)", s1, cfg
                    ):
                        _add(rec)

    return results


# ─── Token extraction (for correlation search) ────────────────────────────────

def extract_tokens(df: dict, cfg: Config) -> list:
    """
    Extract the concrete token string(s) from a dynamic field record.
    Returns [(token_string, extraction_note), …].
    """
    val   = df.get("value_run1", "")
    loc   = df.get("location", "")
    fname = df.get("field", "").lower()
    tokens = []

    if not val or len(val) < cfg.min_token_len or len(val) > cfg.max_token_len:
        return tokens

    # Cookie / Set-Cookie – extract individual name→value pairs
    if "cookie" in fname:
        for name, cval in parse_cookie_header(val).items():
            if len(cval) >= cfg.min_token_len:
                tokens.append((cval, f"cookie[{name}]"))
        return tokens

    # Authorization Bearer token
    if fname == "authorization" and val.lower().startswith("bearer "):
        bearer = val.split(" ", 1)[1].strip()
        if len(bearer) >= cfg.min_token_len:
            tokens.append((bearer, "bearer_token"))
        return tokens

    # Location redirect – extract each meaningful query param value
    if fname == "location":
        try:
            for k, v in parse_qsl(urlsplit(val).query, keep_blank_values=True):
                if len(v) >= cfg.min_token_len:
                    tokens.append((v, f"redirect_param[{k}]"))
        except Exception:
            pass
        if not tokens:
            tokens.append((val, "location_url"))
        return tokens

    # URL query param
    if "url.query" in loc:
        tokens.append((val, f"query[{df['field']}]"))
        return tokens

    # Body field (JSON / XML / form)
    if "body" in loc:
        tokens.append((val, f"body_field[{df['field']}]"))
        return tokens

    # Default – whole value
    tokens.append((val, f"{loc}.{fname}"))
    return tokens


# ─── Text blobs for quick search ─────────────────────────────────────────────

def _request_blob(session: dict) -> str:
    req  = session.get("request", {})
    body = req.get("body", "") or ""
    if req.get("method") == "CONNECT":
        body = ""   # suppress TLS handshake noise
    parts = [req.get("url", "")]
    parts.extend(str(v) for v in (req.get("headers", {}) or {}).values())
    parts.append(body)
    return "\n".join(parts)


def _response_blob(session: dict) -> str:
    res  = session.get("response", {})
    body = res.get("body", "") or ""
    if is_binary(body):
        body = ""
    parts = list(str(v) for v in (res.get("headers", {}) or {}).values())
    parts.append(body)
    return "\n".join(parts)


def _find_field_in(obj, token: str, prefix=""):
    """Return the first dotted JSON path in obj whose string value contains token."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            p = f"{prefix}.{k}" if prefix else k
            hit = _find_field_in(v, token, p)
            if hit:
                return hit
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            hit = _find_field_in(v, token, f"{prefix}[{i}]")
            if hit:
                return hit
    elif isinstance(obj, str) and token in obj:
        return prefix
    return None


# ─── Correlation engine ───────────────────────────────────────────────────────

def find_correlations(sessions: list, dynamic_fields: list, cfg: Config) -> list:
    """
    For every token extracted from dynamic fields:
      SOURCE  – earliest response in the run that contains the token.
      USED IN – every subsequent request that contains the token.
    Returns a deduplicated list of correlation records.
    """
    seen_tokens  = set()
    correlations = []

    for df in dynamic_fields:
        for token, extraction_note in extract_tokens(df, cfg):
            token_hash = hashlib.sha256(token.encode()).hexdigest()
            if token_hash in seen_tokens:
                continue

            # Find source
            source = None
            for session in sessions:
                if token in _response_blob(session):
                    fp = _find_field_in(session.get("response", {}), token, "response")
                    source = {
                        "session_id": session.get("session_id"),
                        "comment":    session.get("comment", ""),
                        "method":     session.get("request", {}).get("method", ""),
                        "url":        session.get("request", {}).get("url", "")[:100],
                        "field":      fp or "response(unknown)",
                    }
                    break

            if not source:
                continue

            seen_tokens.add(token_hash)
            source_sid = source["session_id"]

            # Find destinations
            destinations = []
            for session in sessions:
                sid = session.get("session_id")
                if sid <= source_sid:
                    continue
                if token in _request_blob(session):
                    fp = _find_field_in(session.get("request", {}), token, "request")
                    destinations.append({
                        "session_id": sid,
                        "comment":    session.get("comment", ""),
                        "method":     session.get("request", {}).get("method", ""),
                        "url":        session.get("request", {}).get("url", "")[:100],
                        "field":      fp or "request(unknown)",
                    })

            correlations.append({
                "dynamic_field_location": df["location"],
                "dynamic_field_name":     df["field"],
                "extraction_note":        extraction_note,
                "token_preview":          token[:100] + ("..." if len(token) > 100 else ""),
                "token_length":           len(token),
                "source":                 source,
                "destinations":           destinations,
                "correlated":             bool(destinations),
            })

    return correlations


# ─── Grouping & verification ─────────────────────────────────────────────────

def group_sessions_by_comment(sessions: list) -> dict:
    """
    Split a session list into groups keyed by the 'comment' field.
    Sessions with an empty/missing comment go under the key '(no comment)'.
    Returns an OrderedDict preserving insertion order.
    """
    groups = defaultdict(list)
    for s in sessions:
        key = s.get("comment", "").strip() or "(no comment)"
        groups[key].append(s)
    return dict(groups)


def save_groups(sessions: list, source_file: Path,
                grouped_root: Path = None) -> Path:
    """
    Write one JSON file per comment-group under:
        <grouped_root>/<source_file_stem>/<Comment>.json

    Each file has the same top-level structure as the original:
        { "sessions": [ … ] }

    Returns the folder created for this file.
    """
    if grouped_root is None:
        grouped_root = source_file.parent / "grouped"

    folder = grouped_root / source_file.stem
    folder.mkdir(parents=True, exist_ok=True)

    groups = group_sessions_by_comment(sessions)
    for comment, grp_sessions in groups.items():
        # Make a safe filename from the comment
        safe_name = re.sub(r'[^\w\-. ]', '_', comment).strip()
        out_path = folder / f"{safe_name}.json"
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump({"sessions": grp_sessions}, f, indent=2, ensure_ascii=False)

    return folder


def verify_group_counts(sessions1: list, sessions2: list,
                        file_a: Path, file_b: Path) -> bool:
    """
    Compare total and per-group (comment) session counts between two runs.
    Prints a human-readable table and returns True if all counts match.
    """
    THIN = "-" * 72
    g1 = group_sessions_by_comment(sessions1)
    g2 = group_sessions_by_comment(sessions2)
    all_groups = sorted(set(g1) | set(g2))

    print(f"\n{THIN}")
    print("  REQUEST COUNT VERIFICATION")
    print(THIN)
    print(f"  {'Group':<25} {'Run 1':>8} {'Run 2':>8}  {'Match?':>8}")
    print(f"  {'-'*25} {'-'*8} {'-'*8}  {'-'*8}")

    all_match = True
    for grp in all_groups:
        c1 = len(g1.get(grp, []))
        c2 = len(g2.get(grp, []))
        match = "✓" if c1 == c2 else "✗ DIFF"
        if c1 != c2:
            all_match = False
        print(f"  {grp:<25} {c1:>8} {c2:>8}  {match:>8}")

    total1, total2 = len(sessions1), len(sessions2)
    t_match = "✓" if total1 == total2 else "✗ DIFF"
    if total1 != total2:
        all_match = False
    print(f"  {'TOTAL':<25} {total1:>8} {total2:>8}  {t_match:>8}")
    print(THIN)

    if all_match:
        print("  ✓ All group counts match between the two runs.\n")
    else:
        print("  ⚠  Count mismatch detected – analysis proceeds per group.\n")

    return all_match


# ─── Report ───────────────────────────────────────────────────────────────────

def print_report(dynamic_fields: list, correlations: list, file_a, file_b,
                 group_name: str = None):
    SEP  = "=" * 72
    THIN = "-" * 72

    group_label = f"  Group            : {group_name}\n" if group_name else ""
    print(f"\n{SEP}")
    print("  DYNAMIC VALUE & CORRELATION ANALYSIS")
    print(SEP)
    print(f"  Run 1 (baseline) : {file_a}")
    print(f"  Run 2 (compare)  : {file_b}")
    if group_label:
        print(group_label, end="")
    print(THIN)
    print(f"  Dynamic fields detected  : {len(dynamic_fields)}")
    corr_with_dest = sum(1 for c in correlations if c["correlated"])
    print(f"  Correlations found       : {len(correlations)}")
    print(f"  Correlated (source->dest): {corr_with_dest}")
    print(SEP)

    if not dynamic_fields:
        print("\n  No dynamic values detected.\n")
    else:
        print(f"\n{THIN}")
        print("  SECTION 1 - DYNAMIC VALUES")
        print("  (fields whose values differ between Run 1 and Run 2)")
        print(THIN)
        for i, df in enumerate(dynamic_fields, 1):
            print(f"\n  [{i:02d}] {df['location']}.{df['field']}")
            print(f"       Session : {df['session_id_run1']} | "
                  f"{df['comment']} | {df['method']} {df['url'][:65]}")
            print(f"       Run 1   : {df['value_run1'][:110]}")
            print(f"       Run 2   : {df['value_run2'][:110]}")

    if not correlations:
        print("\n  No correlations found.\n")
    else:
        print(f"\n{THIN}")
        print("  SECTION 2 - CORRELATIONS")
        print("  (how each dynamic value flows from a response into later requests)")
        print(THIN)
        for i, c in enumerate(correlations, 1):
            src  = c["source"]
            icon = "[+]" if c["correlated"] else "[ ]"
            print(f"\n  [{i:02d}] {icon} {c['dynamic_field_location']}.{c['dynamic_field_name']}"
                  f"  [{c['extraction_note']}]")
            print(f"       Token ({c['token_length']} chars) : {c['token_preview']}")
            print(f"       SOURCE  --> Session {src['session_id']} | "
                  f"{src['comment']} | {src['method']} {src['url'][:60]}")
            print(f"                   field: {src['field']}")
            if c["destinations"]:
                for dest in c["destinations"]:
                    print(f"       USED IN --> Session {dest['session_id']} | "
                          f"{dest['comment']} | {dest['method']} {dest['url'][:60]}")
                    print(f"                   field: {dest['field']}")
            else:
                print("       USED IN --> (not found in any subsequent request)")

    print(f"\n{SEP}\n")


def save_report(dynamic_fields, correlations, file_a, file_b, output_path,
                group_results: list = None):
    """
    Save report.json.
    If group_results is provided (per-group analysis), the top-level
    'correlations' key contains only the real (correlated) entries
    organised by group.  Otherwise falls back to flat list.
    """
    if group_results is not None:
        # Build a per-group section with only real correlations
        groups_out = {}
        total_real = 0
        for grp_name, _dyn, corrs in group_results:
            real = [c for c in corrs if c["correlated"]]
            total_real += len(real)
            if real:
                groups_out[grp_name] = real

        report = {
            "run1": str(file_a),
            "run2": str(file_b),
            "summary": {
                "groups_analysed":  len(group_results),
                "correlations_found": total_real,
            },
            "correlations_by_group": groups_out,
        }
    else:
        real_correlations = [c for c in correlations if c["correlated"]]
        report = {
            "run1": str(file_a),
            "run2": str(file_b),
            "summary": {
                "correlations_found": len(real_correlations),
            },
            "correlations": real_correlations,
        }

    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)
    print(f"  ✓ Correlations report saved → {output_path}")


# ─── Main API ─────────────────────────────────────────────────────────────────

def analyze(file_a=None, file_b=None,
            output_report=None, verbose=True, cfg: Config = None):
    if cfg is None:
        cfg = Config()

    # Auto-discover files from the default folder when not explicitly provided
    if file_a is None or file_b is None:
        discovered_a, discovered_b = discover_json_files()
        file_a = file_a or discovered_a
        file_b = file_b or discovered_b

    file_a = Path(file_a)
    file_b = Path(file_b)

    def _log(msg):
        if verbose:
            print(f"  {msg}")

    # ── Load sessions ────────────────────────────────────────────────────────
    _log(f"Loading run 1 : {file_a}")
    sessions1 = load_sessions(file_a)
    _log(f"Loading run 2 : {file_b}")
    sessions2 = load_sessions(file_b)

    # ── Group by comment & save group files ──────────────────────────────────
    _log("Grouping sessions by comment …")
    groups1 = group_sessions_by_comment(sessions1)
    groups2 = group_sessions_by_comment(sessions2)

    grouped_root = file_a.parent / "grouped"
    folder1 = save_groups(sessions1, file_a, grouped_root)
    folder2 = save_groups(sessions2, file_b, grouped_root)
    _log(f"Groups saved  → {folder1}")
    _log(f"Groups saved  → {folder2}")

    # ── Verify counts ────────────────────────────────────────────────────────
    verify_group_counts(sessions1, sessions2, file_a, file_b)

    # ── Per-group analysis ───────────────────────────────────────────────────
    all_groups   = sorted(set(groups1) | set(groups2))
    group_results = []   # list of (group_name, dynamic_fields, correlations)

    for grp in all_groups:
        g1 = groups1.get(grp, [])
        g2 = groups2.get(grp, [])

        if not g1 or not g2:
            _log(f"  Skipping group '{grp}' – "
                 f"missing in {'run1' if not g1 else 'run2'}")
            continue

        _log(f"  ── Group '{grp}' : {len(g1)} vs {len(g2)} sessions")

        pairs = match_sessions(g1, g2, cfg)
        _log(f"     Matched pairs : {len(pairs)}")

        dynamic_fields = find_dynamic_values(pairs, cfg)
        _log(f"     Dynamic fields : {len(dynamic_fields)}")

        correlations = find_correlations(g1, dynamic_fields, cfg)
        real = sum(1 for c in correlations if c["correlated"])
        _log(f"     Correlations   : {len(correlations)}  (real: {real})")

        print_report(dynamic_fields, correlations, file_a, file_b,
                     group_name=grp)
        group_results.append((grp, dynamic_fields, correlations))

    # ── Summary across all groups ────────────────────────────────────────────
    SEP  = "=" * 72
    THIN = "-" * 72
    print(f"\n{SEP}")
    print("  PER-GROUP SUMMARY")
    print(THIN)
    print(f"  {'Group':<25} {'Dynamic':>8} {'Corr':>6} {'Real':>6}")
    print(f"  {'-'*25} {'-'*8} {'-'*6} {'-'*6}")
    for grp, dyn, corrs in group_results:
        real = sum(1 for c in corrs if c["correlated"])
        print(f"  {grp:<25} {len(dyn):>8} {len(corrs):>6} {real:>6}")
    print(SEP)

    if output_report:
        save_report(None, None, file_a, file_b, output_report,
                    group_results=group_results)

    return group_results


# ─── CLI entry point ──────────────────────────────────────────────────────────

if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Detect dynamic values and correlations between two SAZ JSON runs.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Auto-discover two JSON files from the default folder:
  python analyze_dynamic.py

  # Use a different folder (picks the first two JSON files found):
  python analyze_dynamic.py --folder path/to/json_files

  # Explicitly name both files:
  python analyze_dynamic.py run1.json run2.json

  # Tune for a specific site:
  python analyze_dynamic.py --volatile-param requestId --skip-header x-trace-id

  # Use a site-specific config file:
  python analyze_dynamic.py --config my_site_config.json

  # Save full JSON report:
  python analyze_dynamic.py --output report.json
        """,
    )
    parser.add_argument(
        "file_a", nargs="?", type=Path, default=None,
        help="Run 1 JSON file (optional – auto-discovered from --folder if omitted)"
    )
    parser.add_argument(
        "file_b", nargs="?", type=Path, default=None,
        help="Run 2 JSON file (optional – auto-discovered from --folder if omitted)"
    )
    parser.add_argument(
        "--folder", "-f", type=Path, default=DEFAULT_JSON_FOLDER,
        help=f"Folder to scan for JSON files when no explicit files are given "
             f"(default: {DEFAULT_JSON_FOLDER})"
    )
    parser.add_argument(
        "--output", "-o", type=Path, default=None,
        help="Save full JSON report to this file"
    )
    parser.add_argument(
        "--config", "-c", type=Path, default=None,
        help="JSON config file with site-specific tuning rules"
    )
    parser.add_argument(
        "--volatile-param", action="append", default=[],
        metavar="PARAM",
        help="Query param to treat as volatile/ignore (repeatable)"
    )
    parser.add_argument(
        "--skip-header", action="append", default=[],
        metavar="HEADER",
        help="Response header to skip in comparison (repeatable)"
    )
    parser.add_argument(
        "--min-token", type=int, default=None,
        help=f"Minimum token length to track (default: {Config.min_token_len})"
    )
    parser.add_argument(
        "--max-token", type=int, default=None,
        help=f"Maximum token length to track (default: {Config.max_token_len})"
    )
    parser.add_argument(
        "--quiet", "-q", action="store_true",
        help="Suppress progress messages"
    )
    args = parser.parse_args()

    cfg = build_config(
        config_file_data=load_config_file(args.config),
        args=args,
    )

    # Resolve files: explicit args take priority, otherwise auto-discover from folder
    file_a = args.file_a
    file_b = args.file_b
    if file_a is None or file_b is None:
        discovered_a, discovered_b = discover_json_files(args.folder)
        file_a = file_a or discovered_a
        file_b = file_b or discovered_b
        if not args.quiet:
            print(f"  Auto-discovered files from '{args.folder}':")
            print(f"    Run 1 : {file_a.name}")
            print(f"    Run 2 : {file_b.name}")

    analyze(file_a, file_b, args.output, verbose=not args.quiet, cfg=cfg)
