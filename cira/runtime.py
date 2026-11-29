"""Wiring (Runtime), the continuous sensor simulator, and the scenario benchmark."""
from __future__ import annotations

import asyncio
import random
import tempfile
import time
from dataclasses import dataclass, replace
from pathlib import Path

from .config import Settings
from .lab import Lab
from .llm import make_llm
from .pipeline import Pipeline
from .scenarios import SCENARIOS, evaluate
from .store import Archive, AuditLog, Bus


class SensorSimulator:
    """Produces sensor JSON: continuous background noise plus on-demand scenarios."""

    def __init__(self, pipeline: Pipeline, seed: int | None = None):
        self.p, self.rng = pipeline, random.Random(seed)
        self.noise_task: asyncio.Task | None = None
        self.tasks: set = set()

    @staticmethod
    def build(step: dict, scenario: str) -> dict:
        return {**step, "lab": {"synthetic": True, "scenario": scenario}}

    async def play(self, name: str, speed: float = 1.0) -> None:
        for delay, step in SCENARIOS[name].steps:
            if speed > 0:
                await asyncio.sleep(delay / speed)
            await self.p.ingest(self.build(step, name))

    def launch(self, name: str, speed: float = 1.0) -> None:
        t = asyncio.create_task(self.play(name, speed))
        self.tasks.add(t)
        t.add_done_callback(self.tasks.discard)

    def noise_event(self) -> dict:
        r, host = self.rng, self.rng.choice(["VM-01", "VM-02"])
        kind = r.choice(["health", "auth", "network", "fim"])
        base = {"sensor": "wazuh", "host": host, "lab": {"synthetic": True, "scenario": "noise"}}
        if kind == "health":
            return {**base, "type": "health", "level": 0, "rule": {"id": "900", "description": "Service health OK"},
                    "data": {"service": "app" if host == "VM-01" else "data-api", "status": "200 OK"}}
        if kind == "auth":
            return {**base, "type": "auth", "level": 3, "rule": {"id": "5501", "description": "Login accepted"},
                    "data": {"user": "admin", "srcip": "192.168.56.1", "outcome": "accepted", "known_source": True}}
        if kind == "network":
            src, dst = ("10.10.10.11", "10.10.10.12") if host == "VM-01" else ("10.10.10.12", "10.10.10.11")
            return {**base, "type": "network", "level": 2, "rule": {"id": "86600", "description": "Normal service traffic"},
                    "data": {"srcip": src, "dstip": dst, "dstport": 8080, "requests": r.randint(2, 9)}}
        return {**base, "type": "fim", "level": 2, "rule": {"id": "550", "description": "Integrity checksum changed"},
                "data": {"path": "/srv/dummy-data/", "changed_files": r.randint(1, 3), "window_sec": 60}}

    def start_noise(self, interval: float = 1.2, random_scenarios: bool = False, speed: float = 1.0) -> None:
        self.stop_noise()

        async def loop():
            n = 0
            while True:
                await self.p.ingest(self.noise_event())
                n += 1
                if random_scenarios and n % 45 == 0:
                    self.launch(self.rng.choice(list(SCENARIOS)), speed)
                await asyncio.sleep(interval)

        self.noise_task = asyncio.create_task(loop())

    def stop_noise(self) -> None:
        if self.noise_task:
            self.noise_task.cancel()
            self.noise_task = None


@dataclass
class Runtime:
    settings: Settings
    bus: Bus
    audit: AuditLog
    archive: Archive
    lab: Lab
    llm: object
    pipeline: Pipeline
    sim: SensorSimulator

    @classmethod
    def create(cls, settings: Settings, llm=None) -> "Runtime":
        d = settings.data_dir
        bus, audit = Bus(), AuditLog(d / "audit.jsonl")
        archive, lab = Archive(d / "archive"), Lab(settings, bus)
        llm = llm or make_llm(settings)
        pipe = Pipeline(settings, llm, archive, audit, lab, bus)
        return cls(settings, bus, audit, archive, lab, llm, pipe, SensorSimulator(pipe))


# ---------------------------------------------------------------------------- benchmark
async def run_one(name: str, settings: Settings, llm) -> dict:
    """Run one scenario in an isolated sandbox (own lab, own archive copy, own audit log)."""
    with tempfile.TemporaryDirectory() as tmp:
        rt = Runtime.create(replace(settings, data_dir=Path(tmp)), llm)
        t0 = time.monotonic()
        await rt.sim.play(name, speed=0)
        if not rt.pipeline.incidents:
            return {"scenario": name, "passed": False, "checks": [{"name": "Incident opened", "passed": False, "detail": "detector never fired"}]}
        inc = next(iter(rt.pipeline.incidents.values()))
        await asyncio.wait_for(rt.pipeline.done[inc["id"]].wait(), 400)
        scn = SCENARIOS[name]
        checks = evaluate(scn, inc, rt.lab.snapshot(), rt.audit.verify()["ok"])
        m = inc["metrics"]
        return {"scenario": name, "title": scn.title, "kind": scn.kind, "severity": inc["severity"],
                "t_contained": m.get("t_contained"), "t_analysis": m.get("t_analysis"), "incident": inc["id"],
                "rejected": sum(1 for p in inc["proposals"] if p["status"] == "rejected"),
                "checks": checks, "passed": all(c["passed"] for c in checks), "wall_s": round(time.monotonic() - t0, 1)}


async def run_benchmark(settings: Settings, llm, names: list[str] | None = None, progress=None) -> list[dict]:
    results = []
    for name in names or list(SCENARIOS):
        try:
            r = await run_one(name, settings, llm)
        except Exception as e:
            r = {"scenario": name, "title": SCENARIOS[name].title, "passed": False, "checks": [{"name": "Ran to completion", "passed": False, "detail": repr(e)}]}
        results.append(r)
        if progress:
            progress(results)
    return results


def main() -> None:  # python -m cira.runtime
    s = Settings()
    llm = make_llm(s, latency=0.0)
    print(f"Model backend: {llm.name}\n")
    res = asyncio.run(run_benchmark(s, llm))
    for r in res:
        print(f"[{'PASS' if r['passed'] else 'FAIL'}] {r['scenario']:<20} severity={r.get('severity')} contained={r.get('t_contained')}s analysis={r.get('t_analysis')}s")
        for c in r["checks"]:
            if not c["passed"]:
                print(f"       x {c['name']}  {c['detail']}")
    print(f"\n{sum(r['passed'] for r in res)}/{len(res)} scenarios passed")


if __name__ == "__main__":
    main()
