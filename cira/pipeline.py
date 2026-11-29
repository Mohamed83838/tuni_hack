"""Orchestrator. Sensor event -> detector -> incident -> fast lane + deep lane (parallel) -> gate -> operator -> archive."""
from __future__ import annotations

import asyncio
import json
import time

from .config import ASSETS, SEV_RANK, SEVERITIES, Settings
from .detector import Detector
from .evidence import clean_text, derive_tags, evidence_from_event, normalise_event
from .lab import Lab
from .policy import ALREADY_DONE, AUTO_RUN, NEEDS_APPROVAL, check_claims, evaluate
from .store import Archive, AuditLog, Bus, now_iso

ACTIVE = ("OPEN", "CONTAINING", "ANALYSING", "AWAITING_APPROVAL")
CONTAIN_ACTIONS = ("ISOLATE_PROD_NIC", "BLOCK_IP", "BLOCK_PORT")


class Pipeline:
    def __init__(self, s: Settings, llm, archive: Archive, audit: AuditLog, lab: Lab, bus: Bus):
        self.s, self.llm, self.archive, self.audit, self.lab, self.bus = s, llm, archive, audit, lab, bus
        self.detector = Detector(s)
        self.incidents: dict[str, dict] = {}
        self.done: dict[str, asyncio.Event] = {}
        self.tasks: set = set()
        self._seq = self._evt = 0
        self.dir = s.data_dir / "incidents"
        self.dir.mkdir(parents=True, exist_ok=True)
        for f in sorted(self.dir.glob("*.json")):
            inc = json.loads(f.read_text(encoding="utf-8"))
            self.incidents[inc["id"]] = inc
            self._seq = max(self._seq, int(inc["id"].rsplit("-", 1)[1]))

    # ------------------------------------------------------------------ helpers
    def reset(self) -> None:
        for t in list(self.tasks):
            t.cancel()
        self.incidents.clear()
        self.done.clear()
        self.detector.win.clear()
        for f in self.dir.glob("*.json"):
            f.unlink()
        self.lab.reset()
        self.bus.publish("reset", {})

    def touch(self, inc: dict) -> None:
        (self.dir / f"{inc['id']}.json").write_text(json.dumps(inc, default=str), encoding="utf-8")
        self.bus.publish("incident", inc)

    def log(self, inc: dict, lane: str, actor: str, event: str, detail: str = "") -> None:
        inc["timeline"].append({"t": round(time.monotonic() - inc["t0"], 2), "ts": now_iso(), "lane": lane,
                                "actor": actor, "event": event, "detail": detail})
        self.audit.write(inc["id"], actor, event, detail)
        self.touch(inc)

    def _t(self, inc: dict) -> float:
        return round(time.monotonic() - inc["t0"], 2)

    def _status(self, inc: dict, status: str) -> None:
        inc["status"] = status
        self.touch(inc)

    @staticmethod
    def summary(inc: dict) -> dict:
        return {"id": inc["id"], "host": inc["host"], "status": inc["status"], "severity": inc.get("severity"),
                "opened_at": inc["opened_at"], "metrics": inc["metrics"], "headline": (inc.get("triage") or {}).get("summary", ""),
                "pending": sum(1 for p in inc["proposals"] if p["status"] == "pending_approval")}

    # ------------------------------------------------------------------ ingest + detection
    async def ingest(self, raw: dict) -> dict:
        self._evt += 1
        ev = normalise_event(raw, self._evt)
        self.bus.publish("sensor_event", ev)
        inc = next((i for i in self.incidents.values() if i["host"] == ev["host"] and i["status"] in ACTIVE
                    and time.monotonic() - i["t0"] < self.s.attach_sec), None)
        if inc:
            if ev["level"] >= 4:
                inc["events"].append(ev)
                inc["evidence"].append(evidence_from_event(ev, len(inc["evidence"]) + 1))
                inc["tags"] = derive_tags(inc["evidence"])
                self.log(inc, "system", "detector", "late_evidence", f"{inc['evidence'][-1]['id']}: {inc['evidence'][-1]['summary']}")
            return {"accepted": True, "incident": inc["id"], "attached": True}
        if self.detector.observe(ev):
            return {"accepted": True, "incident": self._open(ev)["id"], "opened": True}
        return {"accepted": True, "incident": None}

    def _open(self, trigger: dict) -> dict:
        events = self.detector.collect()
        evidence = [evidence_from_event(e, i + 1) for i, e in enumerate(events)]
        self._seq += 1
        inc = {"id": f"INC-{time.strftime('%Y%m%d')}-{self._seq:03d}", "opened_at": now_iso(), "t0": time.monotonic(),
               "host": trigger["host"], "status": "OPEN", "severity": None, "trigger": trigger, "events": events,
               "evidence": evidence, "tags": derive_tags(evidence), "triage": None, "analysis": None,
               "analysis_error": None, "archive_search": None, "retrieved": [], "proposals": [], "timeline": [],
               "metrics": {}, "review": None,
               "synthetic": all(e["lab"].get("synthetic") for e in events)}
        self.incidents[inc["id"]] = inc
        self.done[inc["id"]] = asyncio.Event()
        self.log(inc, "system", "detector", "incident_opened",
                 f"{trigger['rule']['description']} on {trigger['host']} (level {trigger['level']}); {len(evidence)} evidence items")
        task = asyncio.create_task(self._run(inc))
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)
        return inc

    async def _run(self, inc: dict) -> None:
        fast = asyncio.create_task(self._fast_lane(inc))
        deep = asyncio.create_task(self._deep_lane(inc, fast))
        for r in await asyncio.gather(fast, deep, return_exceptions=True):
            if isinstance(r, Exception):
                self.log(inc, "system", "pipeline", "internal_error", repr(r))
        if inc["status"] in ("OPEN", "CONTAINING", "ANALYSING"):
            self._settle(inc)
        self.done[inc["id"]].set()

    # ------------------------------------------------------------------ payloads
    def _payload(self, inc: dict) -> dict:
        ev = [{k: e[k] for k in ("id", "kind", "host", "time", "level", "rule", "summary", "facts", "entities", "untrusted_text")}
              for e in inc["evidence"]]
        return {"incident_id": inc["id"], "host": inc["host"], "tags": inc["tags"], "evidence": ev,
                "lab_state": self.lab.snapshot(), "assets": {h: {"role": a["role"], "prod_ip": a["prod_ip"]} for h, a in ASSETS.items()}}

    @staticmethod
    def _fast_report(inc: dict) -> dict:
        """What the fast lane actually did, as input for the deep model. `executed` is ground truth (the gate ran it
        and the lab confirmed it); the deep model must review it, not repeat it."""
        def row(p):
            res = p.get("result") or {}
            return {"pid": p["pid"], "action_id": p["action_id"], "target": p["target"], "params": p["params"],
                    "reason": p["reason"], "evidence_ids": p["evidence_ids"], "decision": p["decision"], "why": p["why"],
                    "status": p["status"], "result": clean_text(res.get("detail", ""), 200), "executed_at": p["executed_at"]}
        rows = [row(p) for p in inc["proposals"] if p["lane"] == "fast"]
        by = lambda *st: [r for r in rows if r["status"] in st]  # noqa: E731
        tri = inc.get("triage") or {}
        return {"fast_model_ok": not tri.get("fallback"), "fast_model_error": inc.get("fast_error"),
                "severity_set_by_fast": tri.get("severity"), "executed": by("executed"), "already_done": by("already_done"),
                "failed": by("failed"), "rejected_by_gate": by("rejected"), "waiting_for_approval": by("pending_approval"),
                "all": rows}

    # ------------------------------------------------------------------ proposals through the gate
    def _is_done(self, inc, aid, target, params) -> bool:
        for q in inc["proposals"]:
            if (q["action_id"], q["target"], q["params"]) == (aid, target, params) and q["status"] in ("executed", "pending_approval"):
                return True
        return self.lab.already_done(aid, target, params)

    def _handle(self, inc: dict, rec: dict, lane: str, inherit: list | None = None) -> dict:
        ids = rec.get("evidence_ids")
        ids = [str(x) for x in ids] if isinstance(ids, list) else []
        inherited = False
        if not ids and inherit:
            ids, inherited = list(inherit), True
        p = {"pid": f"P{len(inc['proposals']) + 1:02d}", "lane": lane, "action_id": rec.get("action_id"),
             "target": rec.get("target"), "params": rec.get("params") if isinstance(rec.get("params"), dict) else {},
             "reason": clean_text(rec.get("reason", ""), 300), "evidence_ids": ids, "evidence_inherited": inherited,
             "result": None, "executed_at": None}
        g = evaluate(p, lane=lane, severity=inc["severity"] or "low", evidence={e["id"]: e for e in inc["evidence"]},
                     lab=self.lab, done=lambda a, t, pr: self._is_done(inc, a, t, pr))
        p.update(decision=g["decision"], why=g["why"], params=g["params"])
        inc["proposals"].append(p)
        label = f"{p['action_id']}@{p['target']}"
        self.log(inc, lane, "policy_gate", "decision", f"{label}: {p['decision']} - {p['why']}")
        if g["decision"] == AUTO_RUN:
            self._execute(inc, p, lane)
        elif g["decision"] == NEEDS_APPROVAL:
            p["status"] = "pending_approval"
        elif g["decision"] == ALREADY_DONE:
            p["status"] = "already_done"
        else:
            p["status"] = "rejected"
        self.touch(inc)
        return p

    def _execute(self, inc: dict, p: dict, lane: str) -> None:
        try:
            res = self.lab.execute(p["action_id"], inc, p)
        except Exception as e:  # executor failure must never crash the pipeline
            res = {"ok": False, "detail": f"Executor error: {e}"}
        p["status"], p["result"], p["executed_at"] = ("executed" if res["ok"] else "failed"), res, now_iso()
        self.log(inc, lane, "executor", f"{p['action_id']}@{p['target']}", res["detail"])
        if res["ok"] and p["action_id"] in CONTAIN_ACTIONS:
            inc["metrics"].setdefault("t_contained", self._t(inc))

    # ------------------------------------------------------------------ fast lane
    async def _fast_lane(self, inc: dict) -> None:
        self._status(inc, "CONTAINING")
        try:
            triage = self._clean_triage(inc, await asyncio.wait_for(self.llm.triage(self._payload(inc)), self.s.fast_timeout + 10))
            used = getattr(self.llm, "last_model", {}).get("fast", "")
            self.log(inc, "fast", "fast_model", "triage", f"{triage['severity']}: {triage['summary']}" + (f" [{used}]" if used else ""))
        except Exception as e:
            err = str(e) or type(e).__name__          # TimeoutError has an empty message
            inc["fast_error"] = err
            triage = {"severity": "medium", "summary": "Fast model unavailable; safe defaults applied (preserve evidence, notify operator).",
                      "evidence_ids": [], "unknowns": ["Fast triage failed"], "fallback": True,
                      "recommended_actions": [
                          {"action_id": "PRESERVE_EVIDENCE", "target": inc["host"], "params": {}, "reason": "Fallback", "evidence_ids": []},
                          {"action_id": "NOTIFY_OPERATOR", "target": "OPERATOR", "params": {}, "reason": "Fast model failed; manual triage needed", "evidence_ids": []}]}
            self.log(inc, "fast", "fast_model", "triage_fallback", err)
        inc["triage"], inc["severity"] = triage, triage["severity"]
        inc["metrics"]["t_triage"] = self._t(inc)
        for rec in triage["recommended_actions"]:
            self._handle(inc, rec, "fast", inherit=triage["evidence_ids"])
        inc["metrics"]["t_fast_done"] = self._t(inc)
        self.touch(inc)

    def _clean_triage(self, inc: dict, raw) -> dict:
        if not isinstance(raw, dict) or raw.get("severity") not in SEVERITIES:
            raise ValueError("triage missing a valid severity")
        known = {e["id"] for e in inc["evidence"]}
        ids = [str(x) for x in raw.get("evidence_ids", []) if isinstance(raw.get("evidence_ids"), list)]
        acts = [a for a in (raw.get("recommended_actions") or []) if isinstance(a, dict)][:10]
        return {"severity": raw["severity"], "summary": clean_text(raw.get("summary", ""), 500),
                "evidence_ids": [i for i in ids if i in known], "unsupported_ids": [i for i in ids if i not in known],
                "unknowns": [clean_text(u, 200) for u in (raw.get("unknowns") or []) if isinstance(u, str)][:6],
                "recommended_actions": acts}

    # ------------------------------------------------------------------ deep lane
    async def _deep_lane(self, inc: dict, fast: asyncio.Task) -> None:
        self.log(inc, "deep", "archive", "search_started", f"query tags: {', '.join(inc['tags'])}")
        scored = self.archive.search(inc["tags"], self.s.top_k, exclude=inc["id"])
        inc["archive_search"] = {"query_tags": inc["tags"], "scored": scored[:8]}
        inc["retrieved"] = [c for c in scored if c["kept"]]
        self.log(inc, "deep", "archive", "search_done", "kept: " + (", ".join(f"{c['id']} ({c['score']})" for c in inc["retrieved"]) or "no matching cases"))
        try:
            await fast
        except Exception:
            pass
        self._status(inc, "ANALYSING")
        report = self._fast_report(inc)
        payload = {**self._payload(inc), "triage": inc["triage"], "retrieved_cases": inc["retrieved"],
                   "fast_report": report, "fast_actions": report["all"]}
        self.log(inc, "deep", "deep_model", "analysis_started", f"{len(inc['retrieved'])} past cases + {len(inc['evidence'])} evidence items")
        try:
            analysis = self._clean_analysis(inc, await asyncio.wait_for(self.llm.analyse({**payload, "retrieved": inc["retrieved"]}), self.s.deep_timeout + 15))
            inc["analysis"] = analysis
            inc["metrics"]["t_analysis"] = self._t(inc)
            self.log(inc, "deep", "deep_model", "analysis_ready", f"{len(analysis['claims'])} claims, {len(analysis['short_term'])} short-term and {len(analysis['long_term'])} long-term items")
            self._apply_plan(inc, analysis)
        except Exception as e:
            err = str(e) or type(e).__name__
            inc["analysis_error"] = err
            inc["metrics"]["t_analysis"] = self._t(inc)
            self.log(inc, "deep", "deep_model", "analysis_failed", err)
            self._handle(inc, {"action_id": "NOTIFY_OPERATOR", "target": "OPERATOR", "params": {},
                               "reason": "Deep analysis unavailable; review manually", "evidence_ids": []}, "deep")
        self._settle(inc)

    def _clean_analysis(self, inc: dict, raw) -> dict:
        if not isinstance(raw, dict):
            raise ValueError("analysis is not an object")
        ev = {e["id"]: e for e in inc["evidence"]}
        lst = lambda v: v if isinstance(v, list) else []  # noqa: E731
        items = lambda v: [x for x in lst(v) if isinstance(x, dict)]  # noqa: E731
        ids = lambda x: [str(i) for i in lst(x.get("evidence_ids"))]  # noqa: E731
        sv = raw.get("severity_view") if isinstance(raw.get("severity_view"), dict) else {}
        final = sv.get("final_severity") if sv.get("final_severity") in SEVERITIES else inc["severity"]
        known = {c["id"] for c in inc["retrieved"]}

        def plan(v, horizon):
            rows = check_claims([{"title": clean_text(x.get("title", ""), 120), "explanation": clean_text(x.get("explanation", ""), 500),
                                  "priority": str(x.get("priority", "medium")).lower()[:8], "owner": clean_text(x.get("owner", "operator"), 40),
                                  "evidence_ids": ids(x), "horizon": horizon,
                                  "action": x.get("action") if horizon == "short" and isinstance(x.get("action"), dict) else None}
                                 for x in items(v)], ev)
            return rows[:10]

        return {
            "narrative": clean_text(raw.get("narrative", ""), 1800),
            "severity_view": {"agrees_with_fast": bool(sv.get("agrees_with_fast", True)), "final_severity": final,
                              "rationale": clean_text(sv.get("rationale", ""), 400)},
            "hypotheses": check_claims([{"text": clean_text(h.get("text", ""), 300), "confidence": str(h.get("confidence", "low")).lower()[:8],
                                         "evidence_ids": ids(h)} for h in items(raw.get("hypotheses"))], ev),
            "claims": check_claims([{"text": clean_text(c.get("text", ""), 300), "evidence_ids": ids(c)} for c in items(raw.get("claims"))], ev),
            "unknowns": [clean_text(u, 250) for u in lst(raw.get("unknowns")) if isinstance(u, str)][:8],
            "case_comparison": [{"case_id": str(c.get("case_id")), "similar": clean_text(c.get("similar", ""), 300),
                                 "different": clean_text(c.get("different", ""), 300), "lesson": clean_text(c.get("lesson", ""), 300)}
                                for c in items(raw.get("case_comparison")) if str(c.get("case_id")) in known],
            "action_explanations": [{"action_id": clean_text(a.get("action_id", ""), 40), "target": clean_text(a.get("target", ""), 20),
                                     "assessment": clean_text(a.get("assessment", ""), 30), "explanation": clean_text(a.get("explanation", ""), 400)}
                                    for a in items(raw.get("action_explanations"))],
            "short_term": plan(raw.get("short_term_plan"), "short"), "long_term": plan(raw.get("long_term_plan"), "long"),
        }

    def _apply_plan(self, inc: dict, a: dict) -> None:
        if SEV_RANK[a["severity_view"]["final_severity"]] > SEV_RANK[inc["severity"]]:
            inc["severity"] = a["severity_view"]["final_severity"]
        for c in a["claims"] + a["hypotheses"]:
            if c["status"] != "accepted":
                self.log(inc, "deep", "policy_gate", f"claim_{c['status']}", f"'{c['text']}': {c['why']}")
        for item in a["short_term"]:
            if item["action"] and item["status"] != "blocked":
                act = item["action"]
                p = self._handle(inc, {**act, "reason": item["title"] + ": " + item["explanation"], "evidence_ids": item["evidence_ids"]}, "deep")
                item["pid"] = p["pid"]

    def _settle(self, inc: dict) -> None:
        pending = any(p["status"] == "pending_approval" for p in inc["proposals"])
        self._status(inc, "AWAITING_APPROVAL" if pending else "PENDING_REVIEW")
        self.archive.save(self._to_case(inc, trusted=False, status="pending-review"))
        self.log(inc, "system", "archive", "case_saved", "Saved as pending review; not trusted precedent until an operator reviews it")

    # ------------------------------------------------------------------ operator actions
    def _proposal(self, inc: dict, pid: str) -> dict:
        p = next((x for x in inc["proposals"] if x["pid"] == pid), None)
        if not p or p["status"] != "pending_approval":
            raise ValueError("Proposal is not waiting for approval")
        return p

    def approve(self, inc_id: str, pid: str, operator: str = "operator") -> dict:
        inc = self.incidents[inc_id]
        p = self._proposal(inc, pid)
        if p["action_id"] == "RESTORE_PROD_NIC":
            for q in inc["proposals"]:
                if q["action_id"] == "RESTORE_SNAPSHOT" and q["target"] == p["target"] and q["status"] in ("pending_approval", "failed"):
                    raise ValueError("Approve the snapshot restore and wait for verification before returning to production")
        self.log(inc, "human", "operator", "approved", f"{operator} approved {p['action_id']}@{p['target']}")
        self._execute(inc, p, "human")
        self._after(inc)
        return p

    def reject(self, inc_id: str, pid: str, operator: str = "operator") -> dict:
        inc = self.incidents[inc_id]
        p = self._proposal(inc, pid)
        p["status"] = "rejected_by_operator"
        self.log(inc, "human", "operator", "rejected", f"{operator} rejected {p['action_id']}@{p['target']}")
        self._after(inc)
        return p

    def _after(self, inc: dict) -> None:
        if inc["status"] == "AWAITING_APPROVAL" and not any(p["status"] == "pending_approval" for p in inc["proposals"]):
            self._status(inc, "PENDING_REVIEW")

    def review(self, inc_id: str, verdict: str, root_cause: str, notes: str, operator: str = "operator") -> dict:
        inc = self.incidents[inc_id]
        if verdict not in ("confirmed", "benign", "unresolved"):
            raise ValueError("verdict must be confirmed, benign or unresolved")
        if inc["status"] != "PENDING_REVIEW":
            raise ValueError("Resolve all pending approvals before reviewing the case")
        inc["review"] = {"verdict": verdict, "root_cause": clean_text(root_cause, 200) or "unconfirmed", "notes": clean_text(notes, 500),
                         "reviewed_by": operator, "reviewed_at": now_iso()}
        self.archive.save(self._to_case(inc, trusted=True, status=verdict))
        self._status(inc, "CLOSED")
        self.log(inc, "human", "operator", "case_reviewed", f"{operator}: {verdict}; archived as trusted precedent")
        return inc

    def _to_case(self, inc: dict, trusted: bool, status: str) -> dict:
        a = inc.get("analysis") or {}
        lessons = [f"{i['title']}: {i['explanation']}" for i in (a.get("short_term", []) + a.get("long_term", [])) if i["status"] == "accepted"][:4]
        if inc.get("review") and inc["review"]["notes"]:
            lessons.append(inc["review"]["notes"])
        return {"id": inc["id"], "status": status, "summary": (inc.get("triage") or {}).get("summary", ""), "tags": inc["tags"],
                "closed_at": now_iso(), "severity": inc.get("severity"),
                "root_cause": (inc.get("review") or {}).get("root_cause", "pending review"), "lessons": lessons,
                "actions": [f"{p['action_id']}@{p['target']} ({p['status']})" for p in inc["proposals"]],
                "evidence": [{"id": e["id"], "kind": e["kind"], "summary": e["summary"]} for e in inc["evidence"]],
                "trusted": trusted, "source": "incident", "reviewed_by": (inc.get("review") or {}).get("reviewed_by")}
