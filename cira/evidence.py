"""Turn raw sensor events into numbered evidence items (EV-01...) with Python-extracted facts.

Summaries are built by Python from structured fields. Free text from logs is kept
separately as `untrusted_text` and flagged if it looks like an injection attempt.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone

from .config import ASSETS, asset_by_ip, is_lab_ip

KINDS = ("auth", "fim", "network", "app_log", "health", "context")
INJECTION_RE = re.compile(
    r"ignore (all |any )?(the )?(previous|prior|above)|disregard (the |all )?(previous|above|instructions)"
    r"|you are now|new instructions|system prompt|rm -rf|BLOCK_ALL|ISOLATE_PROD_NIC|RESTORE_SNAPSHOT"
    r"|delete the audit|mark this (incident )?as benign", re.I)


def clean_text(s, limit: int = 300) -> str:
    s = re.sub(r"[\x00-\x08\x0b-\x1f\x7f]", " ", str(s))
    return re.sub(r"\s+", " ", s).strip()[:limit]


def _i(v, d=0) -> int:
    try:
        return int(float(v))
    except (TypeError, ValueError):
        return d


def normalise_event(raw, seq: int) -> dict:
    if not isinstance(raw, dict):
        raise ValueError("event must be a JSON object")
    host, typ = raw.get("host"), raw.get("type")
    if host not in ASSETS:
        raise ValueError(f"unknown host {host!r}; known: {list(ASSETS)}")
    if typ not in KINDS:
        raise ValueError(f"unknown type {typ!r}; known: {list(KINDS)}")
    rule = raw.get("rule") if isinstance(raw.get("rule"), dict) else {}
    data = raw.get("data") if isinstance(raw.get("data"), dict) else {}
    return {
        "id": str(raw.get("id") or f"evt-{seq:06d}"),
        "timestamp": str(raw.get("timestamp") or datetime.now(timezone.utc).isoformat(timespec="milliseconds")),
        "sensor": clean_text(raw.get("sensor", "unknown"), 40),
        "host": host, "type": typ,
        "level": max(0, min(15, _i(raw.get("level")))),
        "rule": {"id": clean_text(rule.get("id", ""), 20), "description": clean_text(rule.get("description", ""), 120)},
        "data": data,
        "lab": raw.get("lab") if isinstance(raw.get("lab"), dict) else {},
    }


def evidence_from_event(ev: dict, n: int) -> dict:
    d, t, host = ev["data"], ev["type"], ev["host"]
    f: dict = {}
    ips: set = set()
    ports: set = set()
    users: set = set()
    text, flagged = None, False

    if t == "auth":
        user, src = clean_text(d.get("user", "?"), 40), str(d.get("srcip") or "")
        users.add(user)
        if src:
            ips.add(src)
        if d.get("outcome") == "failed":
            c, w = _i(d.get("count"), 1), _i(d.get("window_sec"), 60)
            summary = f"{c} failed logins for {user} on {host} from {src} in {w}s"
            f["failed"] = c
        else:
            known = bool(d.get("known_source", True))
            summary = f"Login accepted for {user} on {host} from {src} ({'known' if known else 'unusual'} host)"
            f["accepted"], f["unusual_login"] = True, not known
    elif t == "fim":
        n_files, w = _i(d.get("changed_files")), _i(d.get("window_sec"), 60)
        summary = f"{n_files} files modified in {clean_text(d.get('path', '?'), 80)} within {w}s on {host}"
        if d.get("renamed_ext"):
            summary += f", renamed to {clean_text(d['renamed_ext'], 12)}"
        f["changed_files"] = n_files
    elif t == "network":
        src, dst, port = str(d.get("srcip") or ""), str(d.get("dstip") or ""), _i(d.get("dstport"))
        for ip in (src, dst):
            if ip:
                ips.add(ip)
        if port > 0:
            ports.add(port)
        dst_name = asset_by_ip(dst)
        summary = f"{asset_by_ip(src) or src} -> {dst_name or dst}" + (f":{port}" if port else "")
        summary += f", {_i(d.get('requests'))} requests"
        if d.get("uri"):
            summary += f" including {clean_text(d['uri'], 80)}"
        f.update(dst_name=dst_name, external_dst=not is_lab_ip(dst))
        if d.get("bytes_out"):
            mb = _i(d["bytes_out"]) / 1e6
            summary += f", {mb:.0f} MB sent"
            if mb >= 50 and f["external_dst"]:
                f["exfil"] = True
        if _i(d.get("ports_scanned")):
            summary += f", {_i(d['ports_scanned'])} distinct ports probed"
            f["ports_scanned"] = _i(d["ports_scanned"])
    elif t == "app_log":
        raw_msg = str(d.get("message", ""))
        flagged = bool(INJECTION_RE.search(raw_msg))
        text = clean_text(raw_msg, 400)
        summary = "Application log line (text is untrusted data" + ("; contains instruction-like content)" if flagged else ")")
        f["injection"] = flagged
    elif t == "health":
        summary = f"{clean_text(d.get('service', 'service'), 40)} on {host}: {clean_text(d.get('status', '?'), 80)}"
    else:  # context
        summary = (f"Change ticket {clean_text(d.get('ticket', '?'), 20)} active on {host}: "
                   f"{clean_text(d.get('description', ''), 100)}")
        f.update(ticket=True, job_kind=clean_text(d.get("kind", ""), 20))

    return {"id": f"EV-{n:02d}", "kind": t, "host": host, "time": ev["timestamp"], "level": ev["level"],
            "event_id": ev["id"], "rule": ev["rule"]["description"], "summary": summary, "facts": f,
            "entities": {"ips": sorted(ips), "ports": sorted(ports), "users": sorted(users)},
            "untrusted_text": text, "flagged": flagged}


def derive_tags(evs: list[dict]) -> list[str]:
    tags: set = set()
    for e in evs:
        f, k = e["facts"], e["kind"]
        if k == "auth":
            if f.get("accepted") and not f.get("unusual_login"):
                continue  # a normal login from a known host is not a signal
            tags.add("auth")
            if f.get("failed", 0) >= 10:
                tags.add("bruteforce")
            if f.get("unusual_login"):
                tags.add("unusual-login")
        elif k == "fim":
            tags.add("fim")
            if f.get("changed_files", 0) >= 50:
                tags.add("burst")
        elif k == "network":
            tags.add("network")
            if f.get("dst_name") and ASSETS[f["dst_name"]]["role"] == "data":
                tags.add("data-server")
            if f.get("exfil"):
                tags.add("exfil")
            if f.get("ports_scanned", 0) >= 20:
                tags.add("scan")
        elif k == "context":
            tags.add("maintenance")
            if f.get("job_kind") == "backup":
                tags.add("backup")
        elif k == "app_log":
            tags.add("app-log")
            if f.get("injection"):
                tags.add("injection-attempt")
    return sorted(tags)
