"""The Python policy gate. Every proposal from either model passes through here."""
from __future__ import annotations

import ipaddress

from .actions import ACTIONS
from .config import ASSETS, PROTECTED_IPS, PROTECTED_PORTS, SEV_RANK

AUTO_RUN, NEEDS_APPROVAL, REJECTED, ALREADY_DONE = "AUTO_RUN", "NEEDS_APPROVAL", "REJECTED", "ALREADY_DONE"
INDEPENDENT_KINDS = {"auth", "fim", "network"}


def evaluate(p: dict, *, lane: str, severity: str, evidence: dict, lab, done) -> dict:
    """Return {decision, why, params}. `evidence` maps id -> evidence item; `done(aid,target,params)` -> bool."""
    given = p.get("params")
    raw_params = given if isinstance(given, dict) else {}

    def out(decision, why, params=None):
        return {"decision": decision, "why": why, "params": raw_params if params is None else params}

    aid = p.get("action_id")
    spec = ACTIONS.get(aid) if isinstance(aid, str) else None
    if spec is None:
        return out(REJECTED, f"'{aid}' is not on the allowlist")
    if lane not in spec.lanes:
        return out(REJECTED, f"{aid} cannot be proposed by the {lane} lane")
    target = p.get("target")
    if spec.target == "operator":
        if target != "OPERATOR":
            return out(REJECTED, "Target must be OPERATOR")
    elif target not in ASSETS:
        return out(REJECTED, f"Unknown asset '{target}'")
    if given not in (None, {}) and not isinstance(given, dict):
        return out(REJECTED, "Parameters must be an object; free-form commands are never executed")
    extra = set(raw_params) - set(spec.params)
    if extra:
        return out(REJECTED, f"Unexpected parameters {sorted(extra)}; free-form input is never executed")
    ids = p.get("evidence_ids")
    cited = [str(x) for x in ids] if isinstance(ids, list) else []
    missing = [e for e in cited if e not in evidence]
    if missing:
        return out(REJECTED, f"Cites evidence that does not exist: {missing}")

    sev = SEV_RANK.get(severity, 0)
    cev = [evidence[e] for e in cited]
    kinds = {e["kind"] for e in cev if e["kind"] in INDEPENDENT_KINDS}
    ips = {i for e in cev for i in e["entities"]["ips"]}
    ports = {i for e in cev for i in e["entities"]["ports"]}
    params: dict = {}
    why = spec.rule

    if aid == "BLOCK_IP":
        ip = str(raw_params.get("ip", ""))
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            return out(REJECTED, f"'{ip}' is not a valid IP address")
        if ip in PROTECTED_IPS:
            return out(REJECTED, f"{ip} belongs to a protected asset or operator")
        if sev < 2:
            return out(REJECTED, f"Severity is {severity}; BLOCK_IP needs medium or higher")
        if ip not in ips:
            return out(REJECTED, f"{ip} does not appear in the cited evidence")
        try:
            ttl = int(raw_params.get("ttl_minutes", 60))
        except (TypeError, ValueError):
            return out(REJECTED, "ttl_minutes must be a number")
        if not 1 <= ttl <= 240:
            return out(REJECTED, "ttl_minutes must be between 1 and 240")
        params = {"ip": ip, "ttl_minutes": ttl}
        why = f"Severity {severity}; {ip} appears in {', '.join(cited)}; not a protected address; expires in {ttl} min"
    elif aid == "BLOCK_PORT":
        try:
            port = int(raw_params.get("port"))
        except (TypeError, ValueError):
            return out(REJECTED, "port must be a number")
        if not 1 <= port <= 65535:
            return out(REJECTED, "port out of range")
        if port in PROTECTED_PORTS:
            return out(REJECTED, f"Port {port} is a protected management port")
        if sev < 3:
            return out(REJECTED, f"Severity is {severity}; BLOCK_PORT needs high or critical")
        if port not in ports:
            return out(REJECTED, f"Port {port} does not appear in the cited evidence")
        params = {"port": port}
        why = f"Severity {severity}; port {port} appears in {', '.join(cited)}"
    elif aid == "ISOLATE_PROD_NIC":
        if sev < 3:
            return out(REJECTED, f"Severity is {severity}; isolation needs high or critical")
        if len(kinds) < 2:
            return out(REJECTED, f"Needs at least 2 independent evidence kinds; cited {sorted(kinds) or 'none'}")
        why = (f"Severity {severity}; {len(kinds)} independent signals ({', '.join(sorted(kinds))}); "
               "production adapter only; reversible")
    elif aid == "RESTORE_SNAPSHOT":
        if not ASSETS[target].get("snapshot") or not ASSETS[target].get("disposable"):
            return out(REJECTED, "No disposable clean snapshot is registered for this asset")
        why = "Disruptive: operator approval required"
    elif aid == "RESTORE_PROD_NIC":
        if lab.nic(target) != "isolated":
            return out(REJECTED, "Production adapter is not isolated; nothing to restore")
        why = "Disruptive: operator approval required"
    else:
        why = "Low impact; target validated"

    if done(aid, target, params):
        return out(ALREADY_DONE, "Already in effect for this asset", params)
    return out(NEEDS_APPROVAL if spec.cls == "approval" else AUTO_RUN, why, params)


def check_claims(items: list[dict], evidence: dict) -> list[dict]:
    """Mark each claim accepted / unsupported / blocked based on whether cited evidence exists."""
    out = []
    for it in items:
        ids = [str(x) for x in (it.get("evidence_ids") or [])]
        missing = [e for e in ids if e not in evidence]
        if missing:
            status, why = "blocked", f"Cites non-existent evidence {missing}; not reported as fact"
        elif not ids:
            status, why = "unsupported", "No evidence cited; shown as unsupported"
        else:
            status, why = "accepted", "Cited evidence exists"
        out.append({**it, "evidence_ids": ids, "status": status, "why": why})
    return out
