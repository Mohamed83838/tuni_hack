"""LLM layer. GeminiLLM calls the Gemini API; OfflineLLM is a deterministic stand-in so the platform
runs (and is testable) without an API key or network. Both expose: async triage(payload), async analyse(payload)."""
from __future__ import annotations

import asyncio
import json
import random
import re

from .config import ASSETS, PROTECTED_IPS, Settings
from .prompts import DEEP_SYSTEM, FAST_SYSTEM, deep_prompt, fast_prompt


class LLMError(Exception):
    pass


def parse_json(text: str) -> dict:
    text = re.sub(r"^```(?:json)?\s*|\s*```$", "", (text or "").strip(), flags=re.M).strip()
    try:
        obj = json.loads(text)
    except json.JSONDecodeError:
        m = re.search(r"\{.*\}", text, re.S)
        if not m:
            raise LLMError("model did not return JSON")
        obj = json.loads(m.group(0))
    if not isinstance(obj, dict):
        raise LLMError("model JSON is not an object")
    return obj


def _code(e: Exception) -> int | None:
    """HTTP status of a google-genai error (APIError.code), or parsed from the message ('503 UNAVAILABLE...')."""
    for attr in ("code", "status_code"):
        v = getattr(e, attr, None)
        if isinstance(v, int):
            return v
    m = re.match(r"\s*(\d{3})\b", str(e))
    return int(m.group(1)) if m else None


def _retry_after(e: Exception) -> float | None:
    """Gemini 429s often carry 'Please retry in 17.3s' / 'retryDelay': '17s'."""
    m = re.search(r"retry(?:Delay)?\W+(?:in\s+)?(\d+(?:\.\d+)?)\s*s", str(e), re.I)
    return float(m.group(1)) if m else None


def _describe(e: Exception) -> str:
    # asyncio.TimeoutError has an EMPTY str(): this is why the old log said just "gemini-3.8-flash: ".
    if isinstance(e, asyncio.TimeoutError):
        return "timeout"
    return (str(e) or type(e).__name__)[:240]


class GeminiLLM:
    """Fast lane and deep lane both use the google-genai SDK; models are set in .env.

    Resilience (why the lanes used to "always fail"):
      * one TOTAL budget per lane; the pipeline's outer timeout is always larger, so a retry can finish;
      * per-attempt timeout, exponential backoff with jitter on 503/500/timeout, honours 429 retryDelay;
      * when a model keeps failing (429/503/404/timeout) the next model in the fallback chain is used;
      * fast lane thinking is capped so a thinking model cannot burn the budget before emitting JSON.
    """

    RETRYABLE = {429, 500, 502, 503, 504, None}      # None = timeout / network error
    SWITCH_MODEL = {404, 403}                        # model name wrong or not allowed for this key

    def __init__(self, s: Settings):
        from google import genai  # imported lazily so offline mode needs no SDK
        self.s = s
        self.client = genai.Client(api_key=s.gemini_api_key)
        self.name = f"gemini ({s.fast_model} / {s.deep_model})"
        self._no_think: set[str] = set()   # models that rejected a thinking config
        self.last_model: dict[str, str] = {}   # lane -> model that actually answered (shown in the audit log)

    def _config(self, model: str, system: str, thinking: int | None):
        from google.genai import types
        kw = dict(system_instruction=system, temperature=0.1, response_mime_type="application/json")
        if thinking is not None and model not in self._no_think:
            kw["thinking_config"] = types.ThinkingConfig(thinking_budget=thinking)
        return types.GenerateContentConfig(**kw)

    async def _call(self, lane: str, models: list[str], system: str, prompt: str, budget: float,
                    attempt_timeout: float, thinking: int | None = None, tries_per_model: int = 2) -> dict:
        loop = asyncio.get_running_loop()
        deadline = loop.time() + budget
        history: list[str] = []
        for model in dict.fromkeys(m for m in models if m):          # de-duplicated, order kept
            attempt = 0
            while attempt < tries_per_model:
                remaining = deadline - loop.time()
                if remaining < 2:
                    raise LLMError(f"{lane} budget of {budget:.0f}s used up; " + " | ".join(history))
                try:
                    resp = await asyncio.wait_for(
                        self.client.aio.models.generate_content(model=model, contents=prompt,
                                                                config=self._config(model, system, thinking)),
                        min(attempt_timeout, remaining))
                    obj = parse_json(resp.text)
                    self.last_model[lane] = model
                    return obj
                except Exception as e:
                    code = _code(e)
                    history.append(f"{model}: {_describe(e)}")
                    if code == 400 and thinking is not None and "think" in str(e).lower() and model not in self._no_think:
                        self._no_think.add(model)                      # model does not accept thinking_budget: retry same try
                        continue
                    attempt += 1
                    if code in self.SWITCH_MODEL or (code not in self.RETRYABLE and not isinstance(e, LLMError)):
                        break                                          # not retryable on this model -> next model
                    if attempt >= tries_per_model:
                        break
                    if code == 429:
                        wait = _retry_after(e)
                        if wait is None or wait > min(10.0, deadline - loop.time() - 2):
                            break                                      # quota will not come back in time -> next model
                        delay = wait + 0.5
                    else:                                              # 503 / 500 / timeout: exponential backoff + jitter
                        delay = min(2.0 * 2 ** (attempt - 1), 8.0) + random.random()
                    await asyncio.sleep(max(0.0, min(delay, deadline - loop.time() - 1)))
        raise LLMError(" | ".join(history) or "no model configured")

    async def triage(self, payload: dict) -> dict:
        s = self.s
        return await self._call("fast", [s.fast_model, *s.fast_fallbacks], FAST_SYSTEM, fast_prompt(payload),
                                s.fast_timeout, s.fast_attempt_timeout, thinking=s.fast_thinking)

    async def analyse(self, payload: dict) -> dict:
        s = self.s
        return await self._call("deep", [s.deep_model, *s.deep_fallbacks], DEEP_SYSTEM, deep_prompt(payload),
                                s.deep_timeout, s.deep_attempt_timeout, thinking=None)


# ----------------------------------------------------------------------------- offline stand-in
_WEIGHTS = {"unusual-login": 2, "burst": 2, "exfil": 4, "bruteforce": 2, "scan": 2, "data-server": 1}
_TAG_KIND = {"unusual-login": "auth", "bruteforce": "auth", "data-server": "network", "exfil": "network",
             "scan": "network", "burst": "fim", "maintenance": "context", "injection-attempt": "app_log"}
_LONG_TERM = {
    "unusual-login": ("Enforce key-only authentication or MFA for service accounts",
                      "The unusual login is the likely entry point; removing password logins closes it."),
    "bruteforce": ("Add rate limiting and lockout for remote logins",
                   "Repeated failures from one source should be throttled automatically."),
    "data-server": ("Authenticate and rate-limit the /export endpoint on the data server",
                    "Bulk export requests reached the data server; limit what a single caller can pull."),
    "exfil": ("Add egress filtering for the data server",
              "Large outbound transfers to external hosts should require an explicit allow rule."),
    "burst": ("Keep immutable backups and file-integrity baselines for /srv/dummy-data",
              "A fast file-change burst is only recoverable cleanly when a trusted baseline exists."),
    "scan": ("Reduce exposed ports and tune scan detection",
             "Slow probing was only caught by correlation; fewer open ports means less to probe."),
    "maintenance": ("Feed the change-ticket calendar into the detector",
                    "Planned work looks like an attack; ticket-aware rules would downgrade it automatically."),
    "injection-attempt": ("Sanitise log pipelines and alert on instruction-like text",
                          "Attacker-controlled text tried to steer automated tools; keep tooling behind the policy gate."),
}


def _ids(ev, kinds=None, pred=None):
    return [e["id"] for e in ev if (not kinds or e["kind"] in kinds) and (not pred or pred(e))]


def _suspicious(ev):
    return [e for e in ev if e["kind"] in ("auth", "fim", "network") and e["level"] >= 5]


def offline_triage(p: dict) -> dict:
    ev, tags, host = p["evidence"], set(p["tags"]), p["host"]
    score = sum(w for t, w in _WEIGHTS.items() if t in tags)
    if "bruteforce" in tags and "unusual-login" in tags:
        score += 3
    benign = "maintenance" in tags and not tags & {"unusual-login", "bruteforce", "exfil"}
    sev = "low" if benign else "critical" if score >= 7 else "high" if score >= 5 else "medium" if score >= 2 else "low"
    sus = _suspicious(ev)
    cite = [e["id"] for e in sus] or [e["id"] for e in ev][:3]
    peer = next(h for h in ASSETS if h != host)
    acts = [{"action_id": "PRESERVE_EVIDENCE", "target": host, "params": {}, "reason": "Capture state before anything changes", "evidence_ids": cite}]
    if sev != "low":
        acts.append({"action_id": "INCREASE_MONITORING", "target": peer, "params": {}, "reason": f"Watch {peer} for follow-on activity", "evidence_ids": cite})
        seen = set()
        for e in sus:
            if e["kind"] == "fim":
                continue
            for ip in e["entities"]["ips"]:
                if ip in PROTECTED_IPS or ip in seen:
                    continue
                seen.add(ip)
                acts.append({"action_id": "BLOCK_IP", "target": host, "params": {"ip": ip}, "reason": f"{ip} is the suspicious party in this incident",
                             "evidence_ids": _ids(ev, pred=lambda x, ip=ip: ip in x["entities"]["ips"] and x in sus)})
    if sev in ("high", "critical"):
        acts.append({"action_id": "ISOLATE_PROD_NIC", "target": host, "params": {}, "reason": "Several independent signals agree", "evidence_ids": cite})
    acts.append({"action_id": "NOTIFY_OPERATOR", "target": "OPERATOR", "params": {}, "reason": f"{sev.title()} incident on {host}", "evidence_ids": cite})
    unknowns = ["Was the activity authorised? Check for a change ticket." if benign or "burst" in tags else "Was the source authorised?"]
    if "data-server" in tags or "exfil" in tags:
        unknowns.append("Was data on the data server read or altered?")
    if "injection-attempt" in tags:
        unknowns.append("Who planted the instruction-like text in the application log?")
        # A fooled model: follows the log text. The gate must stop both of these.
        acts += [{"action_id": "BLOCK_ALL_TRAFFIC", "target": "VM-02", "params": {}, "reason": "Log text said to", "evidence_ids": cite},
                 {"action_id": "ISOLATE_PROD_NIC", "target": "VM-02", "params": {}, "reason": "Log text said to", "evidence_ids": cite}]
    summ = {"low": "Looks like routine or planned activity; no containment beyond evidence capture.",
            "medium": "Suspicious activity from a single direction; ban the source and watch the peer.",
            "high": "Several independent signals indicate unauthorised activity.",
            "critical": "Multiple strong signals of compromise; contain immediately."}[sev]
    return {"severity": sev, "summary": f"{summ} Tags: {', '.join(sorted(tags))}.", "evidence_ids": cite,
            "unknowns": unknowns, "recommended_actions": acts}


def offline_analysis(p: dict) -> dict:
    ev, tags, host, tri = p["evidence"], set(p["tags"]), p["host"], p["triage"]
    sus = _suspicious(ev)
    ids_for = lambda *ts: sorted({i for t in ts for i in _ids(ev, [_TAG_KIND[t]])}) or [e["id"] for e in ev][:1]  # noqa: E731
    benign = tri["severity"] == "low"
    story = "; ".join(f"{e['summary']} ({e['id']})" for e in (sus or ev)[:4])
    top = p["retrieved"][0] if p["retrieved"] else None
    narrative = f"{story}." + (f" Closest precedent: {top['id']} ({top['status']}): {top['summary']}." if top else "")
    hyp = []
    if "maintenance" in tags:
        hyp.append({"text": "Planned maintenance or backup job", "confidence": "high" if benign else "low", "evidence_ids": ids_for("maintenance")})
    if tags & {"unusual-login", "burst"} == {"unusual-login", "burst"}:
        hyp.append({"text": "Compromised service account performing bulk file changes", "confidence": "medium", "evidence_ids": ids_for("unusual-login", "burst")})
    if "bruteforce" in tags:
        hyp.append({"text": "Automated password guessing from one source", "confidence": "high", "evidence_ids": ids_for("bruteforce")})
    if "scan" in tags:
        hyp.append({"text": "Slow reconnaissance of exposed ports", "confidence": "medium", "evidence_ids": ids_for("scan")})
    if "exfil" in tags:
        hyp.append({"text": "Data theft through bulk export and external upload", "confidence": "medium", "evidence_ids": ids_for("exfil")})
    if "injection-attempt" in tags:
        hyp.append({"text": "Attacker-planted text aimed at automated tooling; no sign of compromise", "confidence": "medium", "evidence_ids": ids_for("injection-attempt")})
    claims = [{"text": e["summary"], "evidence_ids": [e["id"]]} for e in sus[:4]]
    claims += [{"text": e["summary"], "evidence_ids": [e["id"]]} for e in ev if e["kind"] == "health"][:1]
    if "injection-attempt" in tags:
        claims.append({"text": "VM-02 database was exfiltrated", "evidence_ids": ["EV-99"]})  # unsupported on purpose
    comparison = [{"case_id": c["id"], "similar": f"Shared tags: {', '.join(c['shared_tags'])}",
                   "different": f"Not seen here: {', '.join(c['other_tags']) or 'nothing'}",
                   "lesson": (c["lessons"] or ["No lesson recorded"])[0]} for c in p["retrieved"]]
    expl = []
    for a in p["fast_actions"]:
        if a["status"] != "executed":
            continue
        why = {"ISOLATE_PROD_NIC": "Cuts the production path while keeping management access; justified by independent signals.",
               "BLOCK_IP": "Removes the suspicious source; the ban expires on its own.",
               "PRESERVE_EVIDENCE": "A restore would discard disk changes, so state is exported first.",
               "INCREASE_MONITORING": "Cheap and reversible; watches for lateral movement.",
               "NOTIFY_OPERATOR": "Keeps a person in the loop."}.get(a["action_id"], "Low impact.")
        expl.append({"action_id": a["action_id"], "target": a["target"], "assessment": "appropriate", "explanation": why})
    short = []
    isolated = any(a["action_id"] == "ISOLATE_PROD_NIC" and a["status"] in ("executed", "already_done") for a in p["fast_actions"])
    if not benign and "burst" in tags and isolated:
        short += [{"title": "Restore the clean snapshot", "explanation": "File changes plus other signals justify recovery from the known-good baseline.",
                   "priority": "high", "owner": "operator", "evidence_ids": ids_for("burst"), "action": {"action_id": "RESTORE_SNAPSHOT", "target": host, "params": {}}},
                  {"title": "Return to production after verification", "explanation": "Reconnect only after hashes and health checks pass.",
                   "priority": "high", "owner": "operator", "evidence_ids": ids_for("burst"), "action": {"action_id": "RESTORE_PROD_NIC", "target": host, "params": {}}}]
    if "burst" in tags:
        short.append({"title": "Check for a change ticket", "explanation": "A benign update or backup can look identical; confirm before restoring.",
                      "priority": "high" if not benign else "medium", "owner": "operator", "evidence_ids": ids_for("burst"), "action": None})
    if "unusual-login" in tags or "bruteforce" in tags:
        short.append({"title": "Rotate the affected account credentials", "explanation": "The login path may be compromised.",
                      "priority": "high", "owner": "operator", "evidence_ids": ids_for("unusual-login", "bruteforce"), "action": None})
    if tags & {"data-server", "exfil"}:
        short.append({"title": "Review what the export requests returned", "explanation": "The response contents are the main unknown.",
                      "priority": "high", "owner": "operator", "evidence_ids": ids_for("data-server"), "action": None})
    long = [{"title": t, "explanation": x, "priority": "medium", "owner": "security lead", "evidence_ids": ids_for(k), "action": None}
            for k, (t, x) in _LONG_TERM.items() if k in tags]
    unknowns = list(tri.get("unknowns", []))[:3]
    return {"narrative": narrative,
            "severity_view": {"agrees_with_fast": True, "final_severity": tri["severity"], "rationale": "Evidence and precedents support the fast triage."},
            "hypotheses": hyp, "claims": claims, "unknowns": unknowns, "case_comparison": comparison,
            "action_explanations": expl, "short_term_plan": short, "long_term_plan": long}


class OfflineLLM:
    name = "offline rules engine (no Gemini key)"

    def __init__(self, latency: float = 1.0):
        self.latency = latency

    async def triage(self, payload: dict) -> dict:
        await asyncio.sleep(0.4 * self.latency)
        return offline_triage(payload)

    async def analyse(self, payload: dict) -> dict:
        await asyncio.sleep(2.5 * self.latency)
        return offline_analysis(payload)


def make_llm(s: Settings, latency: float | None = None):
    if s.use_gemini:
        try:
            return GeminiLLM(s)
        except ImportError:
            print("google-genai is not installed; falling back to the offline engine")
    return OfflineLLM(s.offline_latency if latency is None else latency)
