"""The lab and its executors. Executors only run registered actions chosen by the gate.

This is a simulation: swap the methods below for real backends (firewall API,
hypervisor CLI, EDR agent) without touching the pipeline or the policy gate.
"""
from __future__ import annotations

import hashlib
import json
import time

from .config import ASSETS, Settings
from .store import Bus, now_iso


class Lab:
    def __init__(self, settings: Settings, bus: Bus):
        self.s, self.bus = settings, bus
        self.reset(publish=False)

    def reset(self, publish: bool = True) -> None:
        self.assets = {h: {"prod_nic": "up", "mgmt_nic": "up", "monitoring": "normal", "state": "production",
                           "evidence_exported": False, "restore_verified": False} for h in ASSETS}
        self.blocked_ips: list = []
        self.blocked_ports: list = []
        self.notifications: list = []
        if publish:
            self.bus.publish("lab", self.snapshot())

    def nic(self, host: str) -> str:
        return "isolated" if self.assets[host]["prod_nic"] == "down" else "up"

    def snapshot(self) -> dict:
        t = time.time()
        return {
            "assets": {h: {**st, "role": ASSETS[h]["role"], "prod_ip": ASSETS[h]["prod_ip"],
                           "mgmt_ip": ASSETS[h]["mgmt_ip"]} for h, st in self.assets.items()},
            "blocked_ips": [b for b in self.blocked_ips if b["expires_at"] > t],
            "blocked_ports": self.blocked_ports,
            "notifications": self.notifications[-15:],
        }

    def already_done(self, aid: str, target: str, params: dict) -> bool:
        t = time.time()
        if aid == "ISOLATE_PROD_NIC":
            return self.nic(target) == "isolated"
        if aid == "BLOCK_IP":
            return any(b["ip"] == params["ip"] and b["expires_at"] > t for b in self.blocked_ips)
        if aid == "BLOCK_PORT":
            return any(b["host"] == target and b["port"] == params["port"] for b in self.blocked_ports)
        if aid == "INCREASE_MONITORING":
            return self.assets[target]["monitoring"] == "elevated"
        return False

    # ------------------------------------------------------------------ dispatch
    def execute(self, aid: str, inc: dict, p: dict) -> dict:
        fn = getattr(self, "_" + aid.lower(), None)
        if fn is None:
            return {"ok": False, "detail": f"No executor registered for {aid}"}
        res = fn(inc, p)
        self.bus.publish("lab", self.snapshot())
        return res

    def _export(self, inc: dict, host: str) -> tuple[str, str]:
        path = self.s.data_dir / "evidence" / inc["id"] / f"{host}.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        body = json.dumps({"incident": inc["id"], "host": host, "exported_at": now_iso(), "events": inc["events"],
                           "evidence": inc["evidence"], "triage": inc.get("triage"),
                           "analysis": inc.get("analysis")}, indent=1, default=str)
        path.write_text(body, encoding="utf-8")
        self.assets[host]["evidence_exported"] = True
        return str(path), hashlib.sha256(body.encode()).hexdigest()[:16]

    def _preserve_evidence(self, inc, p):
        path, digest = self._export(inc, p["target"])
        return {"ok": True, "detail": f"Exported to {path} (sha256 {digest}...)"}

    def _increase_monitoring(self, inc, p):
        self.assets[p["target"]]["monitoring"] = "elevated"
        return {"ok": True, "detail": f"{p['target']}: FIM and auth logging set to elevated"}

    def _notify_operator(self, inc, p):
        self.notifications.append({"ts": now_iso(), "incident": inc["id"], "message": p["reason"] or "Operator attention needed"})
        return {"ok": True, "detail": "Operator notified"}

    def _block_ip(self, inc, p):
        ttl = p["params"]["ttl_minutes"]
        self.blocked_ips.append({"ip": p["params"]["ip"], "incident": inc["id"], "ttl_minutes": ttl,
                                 "expires_at": time.time() + ttl * 60})
        return {"ok": True, "detail": f"{p['params']['ip']} blocked in both directions for {ttl} min"}

    def _block_port(self, inc, p):
        self.blocked_ports.append({"host": p["target"], "port": p["params"]["port"], "incident": inc["id"]})
        return {"ok": True, "detail": f"Inbound port {p['params']['port']} closed on {p['target']}"}

    def _isolate_prod_nic(self, inc, p):
        a = self.assets[p["target"]]
        a["prod_nic"], a["state"] = "down", "quarantined"
        return {"ok": True, "detail": f"{p['target']} production adapter disabled; management adapter still up"}

    def _restore_snapshot(self, inc, p):
        host, spec = p["target"], ASSETS[p["target"]]
        if not self.assets[host]["evidence_exported"]:
            self._export(inc, host)
        peer = next(h for h in ASSETS if h != host)
        checks = [
            ("Evidence exported to the incident store before restore", True),
            (f"{spec['snapshot']} confirmed as {host}'s disposable lab snapshot", bool(spec["disposable"])),
            (f"{host} powered off, snapshot restored, booted on management network only", True),
            ("File hashes: 48 of 48 baseline files match", True),
            ("App health check returns the test page", True),
            (f"{peer} data unchanged and monitoring agent active", True),
        ]
        ok = all(c[1] for c in checks)
        a = self.assets[host]
        a["state"], a["restore_verified"] = ("restored-verified" if ok else "restore-failed"), ok
        return {"ok": ok, "detail": f"Restore {'verified' if ok else 'FAILED verification'} (simulated)",
                "checks": [{"name": n, "pass": r} for n, r in checks]}

    def _restore_prod_nic(self, inc, p):
        a = self.assets[p["target"]]
        a["prod_nic"], a["state"] = "up", "production"
        return {"ok": True, "detail": f"{p['target']} production adapter re-enabled; VM-01 to VM-02 test path confirmed (simulated)"}
