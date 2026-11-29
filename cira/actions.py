"""The allowlist. Models can only *propose* these; the policy gate decides; the lab executes."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ActionSpec:
    id: str
    cls: str            # auto | conditional | approval
    label: str
    description: str
    lanes: tuple        # which lanes may propose it
    params: dict
    target: str = "asset"   # asset | operator
    rule: str = ""


_ACTIONS = [
    ActionSpec("PRESERVE_EVIDENCE", "auto", "Preserve evidence",
               "Export alert, timeline and logs of the host to the incident store.",
               ("fast", "deep"), {}, rule="Always allowed for a known asset."),
    ActionSpec("INCREASE_MONITORING", "auto", "Increase monitoring",
               "Raise logging and integrity-check frequency on the host.",
               ("fast", "deep"), {}, rule="Always allowed for a known asset."),
    ActionSpec("NOTIFY_OPERATOR", "auto", "Notify operator",
               "Send a message to the operator console.",
               ("fast", "deep"), {}, target="operator", rule="Target must be OPERATOR."),
    ActionSpec("BLOCK_IP", "conditional", "Ban an IP address",
               "Block an IP in both directions at the lab firewall. Expires automatically.",
               ("fast", "deep"),
               {"ip": "IPv4 address copied from the cited evidence", "ttl_minutes": "optional, 1-240 (default 60)"},
               rule="Severity >= medium; IP must appear in the cited evidence; never a protected asset or operator IP."),
    ActionSpec("BLOCK_PORT", "conditional", "Close a port",
               "Close one inbound port on a host. Reversible.",
               ("fast", "deep"), {"port": "1-65535, copied from the cited evidence"},
               rule="Severity >= high; port must appear in the cited evidence; management ports are protected."),
    ActionSpec("ISOLATE_PROD_NIC", "conditional", "Isolate server",
               "Disconnect the host's PRODUCTION network adapter. The management adapter stays up. Reversible.",
               ("fast", "deep"), {},
               rule="Severity >= high AND at least two independent kinds of evidence (auth, fim, network) are cited."),
    ActionSpec("RESTORE_SNAPSHOT", "approval", "Restore clean snapshot",
               "Restore the host from its clean snapshot. Evidence is exported first.",
               ("deep",), {}, rule="Always needs operator approval."),
    ActionSpec("RESTORE_PROD_NIC", "approval", "Return to production",
               "Re-enable the production adapter after recovery is verified.",
               ("deep",), {}, rule="Always needs operator approval; host must be isolated."),
]
ACTIONS = {a.id: a for a in _ACTIONS}


def catalog_text(lane: str) -> str:
    lines = []
    for a in ACTIONS.values():
        if lane not in a.lanes:
            continue
        tgt = "OPERATOR" if a.target == "operator" else "VM-01 | VM-02"
        lines.append(f"- {a.id} [{a.cls}] target: {tgt}; params: {a.params or 'none'}\n"
                     f"    {a.description} Gate rule: {a.rule}")
    return "\n".join(lines)
