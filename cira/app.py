"""HTTP API + live stream + dashboard. Run: python run.py  (then open http://localhost:8000)"""
from __future__ import annotations

import asyncio
import json

from fastapi import Body, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

from .actions import ACTIONS
from .config import ROOT, Settings
from .llm import make_llm
from .runtime import Runtime, run_benchmark
from .scenarios import SCENARIOS


def create_app(settings: Settings | None = None, llm=None) -> FastAPI:
    rt = Runtime.create(settings or Settings(), llm)
    app = FastAPI(title="CIRA")
    bench = {"running": False, "results": [], "backend": ""}
    app.state.rt = rt

    def inc_or_404(i):
        if i not in rt.pipeline.incidents:
            raise HTTPException(404, "unknown incident")
        return rt.pipeline.incidents[i]

    def guard(fn, *a):
        try:
            return fn(*a)
        except ValueError as e:
            raise HTTPException(409, str(e))

    @app.get("/api/state")
    def state():
        return {"backend": rt.llm.name, "gemini": rt.settings.use_gemini, "lab": rt.lab.snapshot(),
                "incidents": [rt.pipeline.summary(i) for i in reversed(list(rt.pipeline.incidents.values()))],
                "scenarios": [{"name": s.name, "title": s.title, "kind": s.kind, "description": s.description} for s in SCENARIOS.values()],
                "actions": [{"id": a.id, "cls": a.cls, "label": a.label, "rule": a.rule} for a in ACTIONS.values()],
                "noise": rt.sim.noise_task is not None, "benchmark": bench}

    @app.get("/api/incidents/{iid}")
    def incident(iid: str):
        return inc_or_404(iid)

    @app.post("/api/ingest")
    async def ingest(event: dict = Body(...)):
        try:
            return await rt.pipeline.ingest(event)
        except ValueError as e:
            raise HTTPException(422, str(e))

    @app.post("/api/simulate")
    async def simulate(body: dict = Body(...)):
        name = body.get("scenario")
        if name not in SCENARIOS:
            raise HTTPException(404, "unknown scenario")
        rt.sim.launch(name, float(body.get("speed", 1.0)))
        return {"started": name}

    @app.post("/api/simulate/stream")
    async def stream_toggle(body: dict = Body(...)):
        if body.get("enabled"):
            rt.sim.start_noise(random_scenarios=bool(body.get("random_scenarios")), speed=float(body.get("speed", 1.0)))
        else:
            rt.sim.stop_noise()
        return {"enabled": rt.sim.noise_task is not None}

    @app.post("/api/incidents/{iid}/proposals/{pid}/{verb}")
    def decide(iid: str, pid: str, verb: str, body: dict = Body(default={})):
        inc_or_404(iid)
        if verb not in ("approve", "reject"):
            raise HTTPException(404, "unknown verb")
        fn = rt.pipeline.approve if verb == "approve" else rt.pipeline.reject
        return guard(fn, iid, pid, body.get("operator", "operator"))

    @app.post("/api/incidents/{iid}/review")
    def review(iid: str, body: dict = Body(...)):
        inc_or_404(iid)
        return guard(rt.pipeline.review, iid, body.get("verdict", ""), body.get("root_cause", ""), body.get("notes", ""), body.get("operator", "operator"))

    @app.get("/api/archive")
    def archive():
        return sorted(rt.archive.all(), key=lambda c: c["closed_at"], reverse=True)

    @app.get("/api/audit")
    def audit(incident: str | None = None, limit: int = 200):
        return rt.audit.read(incident, limit)

    @app.get("/api/audit/verify")
    def verify():
        return rt.audit.verify()

    @app.post("/api/reset")
    def reset():
        rt.sim.stop_noise()
        rt.pipeline.reset()
        return {"ok": True}

    @app.post("/api/benchmark")
    async def start_benchmark():
        if bench["running"]:
            raise HTTPException(409, "benchmark already running")
        bench.update(running=True, results=[], backend=rt.llm.name)
        offline_fast = make_llm(rt.settings, latency=0.0) if not rt.settings.use_gemini else rt.llm

        async def go():
            try:
                await run_benchmark(rt.settings, offline_fast, progress=lambda r: (bench.update(results=list(r)), rt.bus.publish("bench", bench)))
            finally:
                bench["running"] = False
                rt.bus.publish("bench", bench)

        asyncio.create_task(go())
        return {"started": True}

    @app.get("/api/stream")
    async def live(request: Request):
        q = rt.bus.subscribe()

        async def gen():
            try:
                yield "event: hello\ndata: {}\n\n"
                while True:
                    try:
                        msg = await asyncio.wait_for(q.get(), 15)
                    except asyncio.TimeoutError:
                        yield ": keepalive\n\n"
                        continue
                    yield f"event: {msg['type']}\ndata: {json.dumps(msg['data'], default=str)}\n\n"
            finally:
                rt.bus.unsubscribe(q)

        return StreamingResponse(gen(), media_type="text/event-stream", headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})

    @app.get("/")
    def home():
        return FileResponse(ROOT / "web" / "index.html")

    app.mount("/static", StaticFiles(directory=ROOT / "web"), name="static")
    return app


app = create_app()
