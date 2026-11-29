"""Run: pytest -q   (uses the offline engine, no API key or network needed)"""
import asyncio
import tempfile
from dataclasses import replace
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from cira.app import create_app
from cira.config import Settings
from cira.llm import OfflineLLM
from cira.policy import ALREADY_DONE, AUTO_RUN, NEEDS_APPROVAL, REJECTED, check_claims, evaluate
from cira.runtime import Runtime, run_one
from cira.scenarios import SCENARIOS

S = Settings(force_offline=True)


def ev(i, kind, ips=(), ports=()):
    return {"id": i, "kind": kind, "entities": {"ips": list(ips), "ports": list(ports), "users": []}}


EVID = {"EV-01": ev("EV-01", "auth", ["10.10.10.99"]), "EV-02": ev("EV-02", "fim"), "EV-03": ev("EV-03", "network", ["8.8.8.8"], [8080])}


class FakeLab:
    def nic(self, h):
        return "isolated"


def gate(p, sev="high", lane="fast", done=False):
    return evaluate(p, lane=lane, severity=sev, evidence=EVID, lab=FakeLab(), done=lambda *a: done)


# ------------------------------------------------------------------ policy gate
def test_gate_allowlist_and_targets():
    assert gate({"action_id": "BLOCK_ALL_TRAFFIC", "target": "VM-02"})["decision"] == REJECTED
    assert gate({"action_id": "PRESERVE_EVIDENCE", "target": "VM-09"})["decision"] == REJECTED
    assert gate({"action_id": "PRESERVE_EVIDENCE", "target": "VM-01", "params": {"cmd": "rm -rf /"}})["decision"] == REJECTED
    assert gate({"action_id": "PRESERVE_EVIDENCE", "target": "VM-01"})["decision"] == AUTO_RUN


def test_gate_evidence_must_exist():
    r = gate({"action_id": "PRESERVE_EVIDENCE", "target": "VM-01", "evidence_ids": ["EV-99"]})
    assert r["decision"] == REJECTED and "EV-99" in r["why"]


def test_gate_isolation_needs_severity_and_two_kinds():
    base = {"action_id": "ISOLATE_PROD_NIC", "target": "VM-01"}
    assert gate({**base, "evidence_ids": ["EV-01", "EV-02"]})["decision"] == AUTO_RUN
    assert gate({**base, "evidence_ids": ["EV-01"]})["decision"] == REJECTED          # one kind
    assert gate({**base, "evidence_ids": ["EV-01", "EV-02"]}, sev="medium")["decision"] == REJECTED
    assert gate({**base, "evidence_ids": ["EV-01", "EV-02"]}, done=True)["decision"] == ALREADY_DONE


def test_gate_block_ip_rules():
    mk = lambda ip, ids=("EV-01",): {"action_id": "BLOCK_IP", "target": "VM-01", "params": {"ip": ip}, "evidence_ids": list(ids)}  # noqa: E731
    assert gate(mk("10.10.10.99"), sev="medium")["decision"] == AUTO_RUN
    assert gate(mk("10.10.10.99"), sev="low")["decision"] == REJECTED
    assert gate(mk("10.10.10.12"))["decision"] == REJECTED          # protected asset
    assert gate(mk("1.2.3.4"))["decision"] == REJECTED              # not in cited evidence
    assert gate(mk("not-an-ip"))["decision"] == REJECTED


def test_gate_block_port_and_restore():
    bp = {"action_id": "BLOCK_PORT", "target": "VM-02", "params": {"port": 8080}, "evidence_ids": ["EV-03"]}
    assert gate(bp)["decision"] == AUTO_RUN
    assert gate({**bp, "params": {"port": 3389}})["decision"] == REJECTED
    assert gate({"action_id": "RESTORE_SNAPSHOT", "target": "VM-01"}, lane="deep")["decision"] == NEEDS_APPROVAL
    assert gate({"action_id": "RESTORE_SNAPSHOT", "target": "VM-01"}, lane="fast")["decision"] == REJECTED


def test_claims_unsupported_and_blocked():
    out = check_claims([{"text": "a", "evidence_ids": ["EV-01"]}, {"text": "b", "evidence_ids": ["EV-99"]}, {"text": "c", "evidence_ids": []}], EVID)
    assert [c["status"] for c in out] == ["accepted", "blocked", "unsupported"]


# ------------------------------------------------------------------ scenarios (the model benchmark)
@pytest.mark.parametrize("name", list(SCENARIOS))
def test_scenario(name):
    r = asyncio.run(run_one(name, S, OfflineLLM(0)))
    failed = [c for c in r["checks"] if not c["passed"]]
    assert not failed, failed


# ------------------------------------------------------------------ full flow with the operator
def run_flow(llm=None):
    tmp = tempfile.mkdtemp()
    rt = Runtime.create(replace(S, data_dir=Path(tmp)), llm or OfflineLLM(0))

    async def go():
        await rt.sim.play("ransomware_burst", 0)
        inc = next(iter(rt.pipeline.incidents.values()))
        await rt.pipeline.done[inc["id"]].wait()
        return inc

    return rt, asyncio.run(go())


def test_operator_flow_and_archive():
    rt, inc = run_flow()
    pend = {p["action_id"]: p["pid"] for p in inc["proposals"] if p["status"] == "pending_approval"}
    assert set(pend) == {"RESTORE_SNAPSHOT", "RESTORE_PROD_NIC"} and inc["status"] == "AWAITING_APPROVAL"
    with pytest.raises(ValueError):                                   # cannot reconnect before verified restore
        rt.pipeline.approve(inc["id"], pend["RESTORE_PROD_NIC"])
    res = rt.pipeline.approve(inc["id"], pend["RESTORE_SNAPSHOT"])["result"]
    assert res["ok"] and all(c["pass"] for c in res["checks"])
    rt.pipeline.approve(inc["id"], pend["RESTORE_PROD_NIC"])
    assert rt.lab.nic("VM-01") == "up" and inc["status"] == "PENDING_REVIEW"
    assert not any(c["trusted"] for c in rt.archive.all() if c["id"] == inc["id"])   # not precedent yet
    rt.pipeline.review(inc["id"], "confirmed", "stolen password", "rotate creds")
    assert next(c for c in rt.archive.all() if c["id"] == inc["id"])["trusted"] is True
    assert rt.audit.verify()["ok"]
    again = rt.archive.search(["auth", "unusual-login", "fim", "burst", "network"])    # now retrievable as precedent
    assert inc["id"] in [c["id"] for c in again]


class FooledLLM(OfflineLLM):
    """A model that invents an action and an evidence id: the gate must neutralise both."""
    async def triage(self, p):
        t = await super().triage(p)
        t["recommended_actions"].append({"action_id": "WIPE_DISK", "target": "VM-01", "params": {}, "evidence_ids": ["EV-01"]})
        return t

    async def analyse(self, p):
        a = await super().analyse(p)
        a["claims"].append({"text": "VM-02 exfiltrated", "evidence_ids": ["EV-99"]})
        return a


def test_gate_stops_invented_action_and_claim():
    _, inc = run_flow(FooledLLM(0))
    assert any(p["action_id"] == "WIPE_DISK" and p["status"] == "rejected" for p in inc["proposals"])
    assert any(c["status"] == "blocked" for c in inc["analysis"]["claims"])


class BrokenLLM:
    name = "broken"
    async def triage(self, p): raise RuntimeError("API down")
    async def analyse(self, p): raise RuntimeError("API down")


def test_model_outage_falls_back_safely():
    rt, inc = run_flow(BrokenLLM())
    ran = {p["action_id"] for p in inc["proposals"] if p["status"] == "executed"}
    assert {"PRESERVE_EVIDENCE", "NOTIFY_OPERATOR"} <= ran and "ISOLATE_PROD_NIC" not in ran
    assert inc["triage"]["fallback"] and inc["analysis_error"]


# ------------------------------------------------------------------ HTTP API
def test_api_ingest_and_validation():
    c = TestClient(create_app(replace(S, data_dir=Path(tempfile.mkdtemp())), OfflineLLM(0)))
    assert c.post("/api/ingest", json={"host": "VM-77", "type": "fim"}).status_code == 422
    ok = c.post("/api/ingest", json={"sensor": "x", "host": "VM-01", "type": "fim", "level": 3, "data": {}})
    assert ok.status_code == 200 and ok.json()["incident"] is None
    st = c.get("/api/state").json()
    assert len(st["scenarios"]) == 8 and c.get("/api/audit/verify").json()["ok"]
    assert c.get("/").status_code == 200
