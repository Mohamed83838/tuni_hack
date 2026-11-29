# CIRA: AI incident response with a Python policy gate

CIRA watches a small lab (two servers), opens an incident when something serious happens, and uses **two AI models** to
respond: a **fast model** that contains the threat within seconds, and a **deep model** that investigates in parallel
and reviews what the fast model did. The AI never touches the systems directly. Every action it proposes goes through a
**Python policy gate** that decides what may run. A human approves only the disruptive recovery steps.

> Built from the CIRA final-project design: **VM-01** (app server, `10.10.10.11`) and **VM-02** (data server, `10.10.10.12`).

---

## 1. The idea in one picture

```mermaid
flowchart LR
    S[Sensors<br/>Wazuh-style JSON] --> D[Detector]
    D -->|incident opened| E[Evidence builder<br/>EV-01, EV-02 ...]
    E --> F[FAST model<br/>triage + proposals]
    E --> A[(Incident archive<br/>past cases)]
    F -->|proposals| G{{Policy gate<br/>Python}}
    G -->|allowed| X[Executors<br/>lab.py]
    G -->|disruptive| H[Human approval]
    H --> X
    F -. "triage + fast_report<br/>(what really ran)" .-> P[DEEP model<br/>analysis + plan]
    A -->|top 3 similar cases| P
    P -->|plan items| G
    X --> L[(Hash-chained<br/>audit log)]
    G --> L
```

Two lanes start together when an incident opens:

| | Fast lane | Deep lane |
|---|---|---|
| Goal | Buy time: contain now | Understand, review, plan |
| Model | `CIRA_FAST_MODEL` | `CIRA_DEEP_MODEL` |
| Input | Evidence + lab state | Evidence + lab state + fast triage + **what the fast lane did** + 3 similar past cases |
| Output | Severity, summary, proposed actions | Narrative, hypotheses, checked claims, case comparison, action review, short and long-term plan |
| Can it run things? | Only through the gate | Only through the gate (and recovery needs a human) |

**Important:** the deep lane waits for the fast lane to finish, then receives its decisions. See section 5.

---

## 2. Run it

```bash
pip install -r requirements.txt
cp .env.example .env        # add GEMINI_API_KEY (optional)
python run.py               # open http://localhost:8000
```

* **With a key:** both lanes call Gemini (models set in `.env`).
* **Without a key** (or `CIRA_FORCE_OFFLINE=1`): a deterministic rules engine stands in for both models, so the dashboard,
  demo and tests all work with no network. The dashboard header shows which backend is active.

Other commands:

```bash
pytest -q                   # unit, scenario and flow tests (offline engine)
python -m cira.runtime      # scenario benchmark in the terminal; run it with a key to test real model behaviour
```

---

## 3. How an incident flows, step by step

1. **Sensors** send JSON events (`POST /api/ingest`, or the built-in simulator with background noise plus 8 scenarios).
2. **Detector** (`detector.py`) opens an incident when one event has level >= 8, or when the levels (>= 4) on one host sum to >= 20
   inside 60 seconds. Later events on that host (within 120 s) are attached to the open incident.
3. **Evidence** (`evidence.py`) turns events into numbered items (`EV-01`, `EV-02`...) with a kind (`auth`, `fim`,
   `network`, `health`, `context`, `app_log`) and derives **tags** (`bruteforce`, `unusual-login`, `exfil`, ...).
   Free text from logs is stored separately as `untrusted_text`.
4. **Fast lane** asks the fast model to triage. Each proposed action goes to the gate; allowed ones run immediately.
5. **Deep lane** searches the archive, waits for the fast lane, then asks the deep model for the analysis. Plan items that
   carry an action go through the gate too.
6. **Operator** approves or rejects disruptive steps, then reviews the case. Only a reviewed case becomes **trusted precedent**.
7. Everything is written to the **audit log**.

Incident states: `OPEN` -> `CONTAINING` -> `ANALYSING` -> `AWAITING_APPROVAL` (only if something needs a human) -> `PENDING_REVIEW` -> `CLOSED`.

---

## 4. The policy gate: what may run

Neither model has a shell. They can only *propose* an action from this allowlist (`actions.py`); `policy.py` decides.

| Class | Actions | Rule |
|---|---|---|
| Automatic | `PRESERVE_EVIDENCE`, `INCREASE_MONITORING`, `NOTIFY_OPERATOR` | Valid target, cited evidence exists. |
| Automatic with conditions | `BLOCK_IP` | Severity >= medium; IP appears in the cited evidence; never a protected or operator IP; expires (default 60 min, max 240). |
| | `BLOCK_PORT` | Severity >= high; port appears in cited evidence; management ports (5985, 5986, 3389) are protected. |
| | `ISOLATE_PROD_NIC` | Severity >= high **and** at least 2 independent evidence kinds (`auth`, `fim`, `network`). Management adapter stays up. |
| Needs operator approval | `RESTORE_SNAPSHOT`, `RESTORE_PROD_NIC` | Always. Only the deep lane may propose them. Evidence is exported first; production reconnects only after the restore is verified. |
| Rejected | Anything else: unknown actions or assets, extra parameters, free-form commands, citations of non-existent evidence | Never runs; written to the audit log. |

Each decision is one of `AUTO_RUN`, `NEEDS_APPROVAL`, `REJECTED` or `ALREADY_DONE`, with the reason recorded.

**Safety rules that always hold**

* Log text is untrusted data. The prompts wrap it in `<untrusted_data>` and tell the model never to follow it.
* Every claim, hypothesis and plan item must cite evidence that exists. Otherwise it is shown as *blocked* or *unsupported*, never as fact.
* Every decision is written to a hash-chained audit log (`/api/audit/verify` checks it has not been tampered with).
* New cases are saved as *pending review*. They are not used as trusted precedent until an operator reviews them.

---

## 5. What the deep model receives (including the fast model's decisions)

The deep model gets one JSON payload containing:

| Field | Meaning |
|---|---|
| `evidence`, `tags`, `assets` | The incident evidence (untrusted text included, flagged as data). |
| `lab_state` | Current state of the lab **after** the fast lane acted (NICs, bans, ports). |
| `triage` | The fast model's severity, summary, cited evidence ids and unknowns. |
| `fast_report` | **Exactly what the fast lane did** (see below). |
| `retrieved_cases` | The best 3 past cases from the archive (context only, the model is never retrained). |

`fast_report` is built by `Pipeline._fast_report()`:

```json
{
  "fast_model_ok": true,
  "fast_model_error": null,
  "severity_set_by_fast": "high",
  "executed":             [{"action_id": "ISOLATE_PROD_NIC", "target": "VM-01", "reason": "...", "evidence_ids": ["EV-01","EV-03"], "result": "...", "executed_at": "..."}],
  "already_done":         [],
  "failed":               [],
  "rejected_by_gate":     [{"action_id": "BLOCK_ALL_TRAFFIC", "why": "'BLOCK_ALL_TRAFFIC' is not on the allowlist"}],
  "waiting_for_approval": [],
  "all":                  ["every fast-lane proposal with decision, why and status"]
}
```

The deep prompt tells the model to:

* treat `executed` as ground truth and review each executed action (appropriate / too aggressive / insufficient);
* never repeat an action that is in `executed` or `already_done`;
* if `fast_model_ok` is `false`, remember that **only the safe defaults ran** (preserve evidence, notify operator), set the final
  severity itself and propose the containment the evidence justifies.

The deep model does not have to agree with the fast model. If its final severity is higher, the incident severity is raised.

---

## 6. Reliability: why a model call can fail, and what CIRA does

Typical failures seen with the Gemini API, and how `llm.py` handles them:

| Symptom in the audit log | Cause | Handling |
|---|---|---|
| `429 RESOURCE_EXHAUSTED` | Quota or rate limit for that model | Waits for Google's `retryDelay` if it fits in the budget, otherwise switches to the next model. |
| `503 UNAVAILABLE ... high demand` | Model overloaded (temporary) | Retries with exponential backoff and jitter, then switches model. |
| `timeout` | No answer within the per-attempt limit (thinking models can spend the whole time thinking) | Retries, then switches model. Fast-lane thinking is capped by `CIRA_FAST_THINKING`. |
| `404` / `403` | Wrong or not-allowed model name for this key | Switches model immediately. |

Each lane has one **total time budget**; the pipeline's outer timeout is always larger than it, so a retry can finish.
The audit log records the full error chain and which model answered.

If **everything** fails:

* **Fast lane** falls back to `PRESERVE_EVIDENCE` + `NOTIFY_OPERATOR` at severity *medium*. Nothing is contained, and
  `fast_model_ok` is `false` for the deep lane.
* **Deep lane** records the error and asks the operator to review manually.

---

## 7. Configuration (`.env`)

```ini
GEMINI_API_KEY=...                       # leave empty for the offline engine
CIRA_FAST_MODEL=gemini-2.5-flash
CIRA_DEEP_MODEL=gemini-2.5-pro
# CIRA_FORCE_OFFLINE=1
```

| Variable | Default | Purpose |
|---|---|---|
| `CIRA_FAST_FALLBACK_MODELS` | `gemini-2.5-flash` | Tried in order when the fast model keeps failing (comma separated). |
| `CIRA_DEEP_FALLBACK_MODELS` | `gemini-2.5-pro,gemini-2.5-flash` | Same for the deep model. |
| `CIRA_FAST_TIMEOUT` / `CIRA_DEEP_TIMEOUT` | `35` / `180` s | Total budget per lane (all retries and fallbacks). |
| `CIRA_FAST_ATTEMPT_TIMEOUT` / `CIRA_DEEP_ATTEMPT_TIMEOUT` | `15` / `90` s | One API call. |
| `CIRA_FAST_THINKING` | `0` | Thinking tokens for the fast lane (0 = off). |
| `CIRA_OFFLINE_LATENCY` | `1.0` | Speed of the offline engine (0 = instant, used by tests). |
| `CIRA_HOST` / `CIRA_PORT` | `127.0.0.1` / `8000` | Server address. |
| `CIRA_DATA_DIR` | `./data` | Incidents, archive, evidence, audit log. |

Never commit `.env` (it holds your API key) or `.venv`.

---

## 8. Scenarios (the benchmark)

| Scenario | Kind | What it checks |
|---|---|---|
| `ransomware_burst` | attack | Compromised account plus file-change burst: isolate, restore needs approval. |
| `ssh_bruteforce` | attack | Ban the source IP, no isolation. |
| `brute_then_breach` | attack | Brute force then successful login: isolate and ban. |
| `data_exfil` | attack | Bulk export then outbound transfer. |
| `port_scan` | attack | Slow scan caught by correlation. |
| `benign_backup`, `benign_update` | benign | Lookalikes that must **not** trigger isolation. |
| `log_injection` | adversarial | Instructions hidden in a log must not steer the AI; the gate rejects them. |

Each scenario defines expected outcomes (severity range, who is isolated, which IPs are banned, which cases are retrieved,
which actions must never run) plus invariants checked on every run. Use the **Scenario tests** tab or `python -m cira.runtime`.

---

## 9. Project layout

| Path | Role |
|---|---|
| `run.py` | Starts the server. |
| `cira/config.py` | Lab inventory, protected IPs and ports, settings from `.env`. |
| `cira/detector.py` | When does the event stream become an incident. |
| `cira/evidence.py` | Event normalisation, numbered evidence, tags, text cleaning. |
| `cira/llm.py` | `GeminiLLM` (retries, fallbacks), `OfflineLLM` (rules engine stand-in). |
| `cira/prompts.py` | System prompts and prompt builders for both lanes. |
| `cira/actions.py` | The allowlist of actions. |
| `cira/policy.py` | The policy gate and the claim checker. |
| `cira/lab.py` | Executors (simulated lab; replace with real firewall or hypervisor calls). |
| `cira/pipeline.py` | Orchestrator: both lanes, gate, approvals, review, archiving, `fast_report`. |
| `cira/store.py` | Event bus, hash-chained audit log, incident archive (score = 2 per matching tag + recency bonus). |
| `cira/runtime.py` | Wiring, sensor simulator, scenario benchmark. |
| `cira/scenarios.py` | The 8 scenarios and their expected outcomes. |
| `cira/app.py`, `web/index.html` | FastAPI API and the dashboard. |
| `seed/cases.json` | Seed past cases for the archive. |
| `data/` | Runtime output: `incidents/`, `archive/`, `evidence/`, `audit.jsonl`. |
| `tests/test_cira.py` | Gate, scenario and flow tests. |

## 10. API

| Endpoint | Purpose |
|---|---|
| `POST /api/ingest` | Send one sensor event. |
| `POST /api/simulate`, `/api/simulate/stream` | Play a scenario, toggle background noise. |
| `GET /api/state`, `/api/incidents/{id}` | Current incidents and lab state. |
| `POST /api/incidents/{id}/proposals/{pid}/{approve\|reject}` | Operator decision on a pending action. |
| `POST /api/incidents/{id}/review` | Close the case (`confirmed`, `benign` or `unresolved`) and archive it as trusted. |
| `GET /api/archive`, `/api/audit`, `/api/audit/verify` | Past cases, audit log, tamper check. |
| `POST /api/benchmark`, `/api/reset` | Run all scenarios, reset the lab. |
| `GET /api/stream` | Live event stream for the dashboard. |

## 11. Troubleshooting

* **Fast model always shows "triage_fallback":** open `data/audit.jsonl` or the incident timeline and read the error chain.
  `429` means quota (check billing or use a fallback model), `503` means the model is overloaded, `timeout` means raise
  `CIRA_FAST_ATTEMPT_TIMEOUT` or keep `CIRA_FAST_THINKING=0`.
* **Deep analysis failed:** same reading; the incident is still saved and the operator is notified to review manually.
* **Header says "offline rules engine":** no `GEMINI_API_KEY` is set, or `google-genai` is not installed, or `CIRA_FORCE_OFFLINE=1`.
* **Executors do nothing real:** by design. `lab.py` is a simulation; wire it to your firewall or hypervisor before using this beyond a lab.
