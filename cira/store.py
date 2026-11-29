"""Small infrastructure: event bus (live dashboard), tamper-evident audit log, incident archive."""
from __future__ import annotations

import asyncio
import hashlib
import json
import math
import shutil
from datetime import datetime, timezone
from pathlib import Path

from .config import ROOT


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


class Bus:
    """In-memory pub/sub feeding the dashboard's server-sent-events stream."""

    def __init__(self):
        self.subs: set = set()

    def subscribe(self) -> asyncio.Queue:
        q: asyncio.Queue = asyncio.Queue(maxsize=2000)
        self.subs.add(q)
        return q

    def unsubscribe(self, q) -> None:
        self.subs.discard(q)

    def publish(self, type_: str, data) -> None:
        for q in list(self.subs):
            try:
                q.put_nowait({"type": type_, "data": data})
            except asyncio.QueueFull:
                pass


class AuditLog:
    """Append-only JSONL. Each record carries the hash of the previous one, so edits are detectable."""

    def __init__(self, path: Path):
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)
        self._seq, self._last = 0, "0" * 64
        for rec in self.read(limit=None)[-1:]:
            self._seq, self._last = rec["seq"], rec["hash"]

    @staticmethod
    def _digest(rec: dict) -> str:
        return hashlib.sha256(json.dumps(rec, sort_keys=True).encode()).hexdigest()

    def write(self, incident: str | None, actor: str, event: str, detail: str = "") -> dict:
        self._seq += 1
        rec = {"seq": self._seq, "ts": now_iso(), "incident": incident, "actor": actor,
               "event": event, "detail": detail, "prev": self._last}
        rec["hash"] = self._digest(rec)
        self._last = rec["hash"]
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec) + "\n")
        return rec

    def read(self, incident: str | None = None, limit: int | None = 300) -> list[dict]:
        if not self.path.exists():
            return []
        recs = [json.loads(line) for line in self.path.read_text(encoding="utf-8").splitlines() if line.strip()]
        if incident:
            recs = [r for r in recs if r["incident"] == incident]
        return recs[-limit:] if limit else recs

    def verify(self) -> dict:
        prev = "0" * 64
        recs = self.read(limit=None)
        for r in recs:
            body = {k: v for k, v in r.items() if k != "hash"}
            if r["prev"] != prev or self._digest(body) != r["hash"]:
                return {"ok": False, "records": len(recs), "broken_at": r["seq"]}
            prev = r["hash"]
        return {"ok": True, "records": len(recs), "broken_at": None}


class Archive:
    """Past incidents. Only operator-reviewed (trusted) cases are ever retrieved as precedent."""

    def __init__(self, directory: Path, seed_file: Path = ROOT / "seed" / "cases.json"):
        self.dir = directory
        self.dir.mkdir(parents=True, exist_ok=True)
        if not any(self.dir.glob("*.json")) and seed_file.exists():
            for case in json.loads(seed_file.read_text(encoding="utf-8")):
                self.save(case)

    def save(self, case: dict) -> None:
        (self.dir / f"{case['id']}.json").write_text(json.dumps(case, indent=1), encoding="utf-8")

    def all(self) -> list[dict]:
        return [json.loads(p.read_text(encoding="utf-8")) for p in sorted(self.dir.glob("*.json"))]

    def search(self, tags: list[str], k: int = 3, exclude: str | None = None) -> list[dict]:
        """Score = 2 per matching tag + small recency bonus (<= 0.8). Keep the best k."""
        now, query, scored = datetime.now(timezone.utc), set(tags), []
        for c in self.all():
            if not c.get("trusted") or c["id"] == exclude:
                continue
            shared = sorted(query & set(c["tags"]))
            if not shared:
                continue
            closed = datetime.fromisoformat(c["closed_at"])
            if closed.tzinfo is None:
                closed = closed.replace(tzinfo=timezone.utc)
            age = max(0, (now - closed).days)
            scored.append({"id": c["id"], "status": c["status"], "summary": c["summary"],
                           "score": round(2 * len(shared) + 0.8 * math.exp(-age / 365), 2),
                           "shared_tags": shared, "other_tags": sorted(set(c["tags"]) - query),
                           "lessons": c.get("lessons", []), "actions": c.get("actions", [])})
        scored.sort(key=lambda r: -r["score"])
        for i, r in enumerate(scored):
            r["kept"] = i < k
        return scored

    def wipe_unreviewed(self) -> None:
        for p in self.dir.glob("*.json"):
            if not json.loads(p.read_text(encoding="utf-8")).get("trusted"):
                p.unlink()


def copy_tree(src: Path, dst: Path) -> None:
    shutil.copytree(src, dst, dirs_exist_ok=True)
