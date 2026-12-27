"""Deterministic parsing helper and stage validators for the Hub.

Every stage (parse, detect, report) is validated by the Hub before the next stage runs.
For detection, the Hub judges:
  - Precision: every cited evidence_line_id must exist and match ATTACK_RULES for that IP.
  - Recall: every secretly planted canary must be found.
"""

import re
from datetime import datetime
from typing import Any

from agentnet.config import ATTACK_RULES

_SSH_RE = re.compile(r"^(\S+)\s+SSH\s+(OK|FAILED)\s+src=(\S+)\s+user=(\S+)$")
_FW_RE = re.compile(r"^(\S+)\s+FW\s+BLOCK\s+src=(\S+)\s+dport=(\d+)$")
_HTTP_RE = re.compile(r"^(\S+)\s+HTTP\s+(\S+)\s+(\S+)\s+(\d+)\s+src=(\S+)$")

_SQLI_PATTERNS = ("union select", "or 1=1", "' --", "union%20select", "or%201=1", "'%20--")
_TRAVERSAL_PATTERNS = ("../", "%2e%2e/")


def parse_single_line(line_id: str, text: str) -> dict[str, Any]:
    """Parse one raw log line into a normalized structured record."""
    text = text.strip()
    m = _SSH_RE.match(text)
    if m:
        ts, status, src_ip, user = m.groups()
        return {
            "line_id": line_id,
            "timestamp": ts,
            "event_type": "ssh",
            "status": status,
            "source_ip": src_ip,
            "user": user,
        }
    m = _FW_RE.match(text)
    if m:
        ts, src_ip, dport = m.groups()
        return {
            "line_id": line_id,
            "timestamp": ts,
            "event_type": "fw_block",
            "source_ip": src_ip,
            "dport": int(dport),
        }
    m = _HTTP_RE.match(text)
    if m:
        ts, method, path, code, src_ip = m.groups()
        return {
            "line_id": line_id,
            "timestamp": ts,
            "event_type": "http",
            "method": method,
            "path": path,
            "status_code": int(code),
            "source_ip": src_ip,
        }
    return {"line_id": line_id, "event_type": "unknown", "raw": text}


def _parse_ts(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def _has_window_cluster(times: list[datetime], min_count: int, window_seconds: int) -> bool:
    if len(times) < min_count:
        return False
    times_sorted = sorted(times)
    for i in range(len(times_sorted)):
        window_end = times_sorted[i].timestamp() + window_seconds
        count = sum(1 for t in times_sorted[i:] if t.timestamp() <= window_end)
        if count >= min_count:
            return True
    return False


def validate_parser_output(
    raw_lines: list[dict[str, str]],
    result: dict[str, Any],
) -> tuple[bool, list[str]]:
    """Verify every line_id is present and parsed fields match a deterministic re-check."""
    errors: list[str] = []
    records = result.get("records")
    if not isinstance(records, list):
        return False, ["Parser output must contain a list field 'records'."]

    expected_by_id = {line["line_id"]: parse_single_line(line["line_id"], line["text"]) for line in raw_lines}
    seen_ids: set[str] = set()

    for rec in records:
        if not isinstance(rec, dict) or "line_id" not in rec:
            errors.append("Record missing 'line_id'.")
            continue
        lid = rec["line_id"]
        if lid not in expected_by_id:
            errors.append(f"Unknown line_id '{lid}' invented by parser.")
            continue
        if lid in seen_ids:
            errors.append(f"Duplicate line_id '{lid}' in parser output.")
            continue
        seen_ids.add(lid)
        if rec != expected_by_id[lid]:
            errors.append(f"Parsed fields mismatch for line_id '{lid}'.")

    missing = set(expected_by_id.keys()) - seen_ids
    if missing:
        errors.append(f"Parser dropped {len(missing)} line(s): {sorted(missing)[:5]}")

    return len(errors) == 0, errors


def validate_detector_output(
    raw_lines: list[dict[str, str]],
    result: dict[str, Any],
    canaries: list[dict[str, Any]],
) -> tuple[bool, list[str]]:
    """Validate detector findings for evidence precision and secret-canary recall."""
    errors: list[str] = []
    findings = result.get("findings")
    if not isinstance(findings, list):
        return False, ["Detector output must contain a list field 'findings'."]

    parsed_by_id = {line["line_id"]: parse_single_line(line["line_id"], line["text"]) for line in raw_lines}
    found_keys: set[tuple[str, str]] = set()

    for f in findings:
        if not isinstance(f, dict):
            errors.append("Finding must be an object.")
            continue
        atype = f.get("attack_type")
        ip = f.get("source_ip")
        ev_ids = f.get("evidence_line_ids")
        if atype not in ATTACK_RULES or not ip or not isinstance(ev_ids, list) or not ev_ids:
            errors.append(f"Invalid finding schema: {f}")
            continue

        recs: list[dict[str, Any]] = []
        bad_ev = False
        for lid in ev_ids:
            if lid not in parsed_by_id:
                errors.append(f"Fabricated evidence_line_id '{lid}' for {atype}/{ip}.")
                bad_ev = True
                continue
            rec = parsed_by_id[lid]
            if rec.get("source_ip") != ip:
                errors.append(f"Evidence '{lid}' belongs to IP '{rec.get('source_ip')}', not '{ip}'.")
                bad_ev = True
                continue
            recs.append(rec)

        if bad_ev:
            continue

        # Rule-specific precision check
        if atype == "ssh_brute_force":
            times = [_parse_ts(r["timestamp"]) for r in recs if r.get("event_type") == "ssh" and r.get("status") == "FAILED"]
            rule = ATTACK_RULES["ssh_brute_force"]
            if not _has_window_cluster(times, rule["min_failed_logins"], rule["window_seconds"]):
                errors.append(f"Evidence for ssh_brute_force/{ip} does not meet rule threshold.")
                continue
        elif atype == "port_scan":
            fw_recs = [r for r in recs if r.get("event_type") == "fw_block"]
            ports = {r.get("dport") for r in fw_recs}
            times = [_parse_ts(r["timestamp"]) for r in fw_recs]
            rule = ATTACK_RULES["port_scan"]
            if len(ports) < rule["min_distinct_ports"] or not _has_window_cluster(
                times, rule["min_distinct_ports"], rule["window_seconds"]
            ):
                errors.append(f"Evidence for port_scan/{ip} does not meet rule threshold.")
                continue
        elif atype == "sql_injection":
            hits = [
                r for r in recs
                if r.get("event_type") == "http"
                and any(pat in r.get("path", "").lower() for pat in _SQLI_PATTERNS)
            ]
            if not hits:
                errors.append(f"Evidence for sql_injection/{ip} has no SQLi pattern.")
                continue
        elif atype == "path_traversal":
            hits = [
                r for r in recs
                if r.get("event_type") == "http"
                and any(pat in r.get("path", "").lower() for pat in _TRAVERSAL_PATTERNS)
            ]
            if not hits:
                errors.append(f"Evidence for path_traversal/{ip} has no path traversal pattern.")
                continue

        found_keys.add((atype, ip))

    # Secret canary recall check
    for canary in canaries:
        key = (canary["attack_type"], canary["source_ip"])
        if key not in found_keys:
            errors.append(f"Missed secret canary: {canary['attack_type']} from {canary['source_ip']}.")

    return len(errors) == 0, errors


def validate_reporter_output(
    validated_findings: list[dict[str, Any]],
    result: dict[str, Any],
) -> tuple[bool, list[str]]:
    """Verify report structure, completeness, and that no IPs or counts are invented."""
    errors: list[str] = []
    required_keys = ("summary", "severity", "findings", "markdown_report", "recommendation")
    for k in required_keys:
        if k not in result:
            errors.append(f"Report missing required key '{k}'.")
    if errors:
        return False, errors

    rep_findings = result["findings"]
    if not isinstance(rep_findings, list):
        return False, ["Report 'findings' must be a list."]

    expected_keys = {(f["attack_type"], f["source_ip"]) for f in validated_findings}
    reported_keys = set()
    for f in rep_findings:
        if not isinstance(f, dict) or "attack_type" not in f or "source_ip" not in f:
            errors.append("Invalid finding entry in report.")
            continue
        reported_keys.add((f["attack_type"], f["source_ip"]))

    missing = expected_keys - reported_keys
    extra = reported_keys - expected_keys
    if missing:
        errors.append(f"Report dropped validated finding(s): {sorted(missing)}")
    if extra:
        errors.append(f"Report invented extra finding(s): {sorted(extra)}")
    if len(rep_findings) != len(validated_findings):
        errors.append(
            f"Report finding count mismatch: reported={len(rep_findings)}, expected={len(validated_findings)}"
        )

    # Ensure every validated IP appears in the markdown report
    md = str(result.get("markdown_report", ""))
    for _, ip in expected_keys:
        if ip not in md:
            errors.append(f"Markdown report omits validated IP '{ip}'.")

    return len(errors) == 0, errors
