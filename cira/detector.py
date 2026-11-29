"""Detector: decides when the incoming sensor stream becomes an incident."""
from __future__ import annotations

import time
from collections import deque

from .config import Settings


class Detector:
    def __init__(self, s: Settings):
        self.s = s
        self.win: deque = deque()   # (arrival time, event)

    def observe(self, ev: dict) -> bool:
        now = time.time()
        self.win.append((now, ev))
        while self.win and now - self.win[0][0] > self.s.window_sec:
            self.win.popleft()
        if ev["level"] >= self.s.detect_level:
            return True
        recent = [e["level"] for _, e in self.win if e["host"] == ev["host"] and e["level"] >= 4]
        return sum(recent) >= self.s.detect_sum

    def collect(self) -> list[dict]:
        """Events worth keeping as evidence: anything level>=4, change tickets, latest health per host."""
        out, seen = [], set()
        for _, e in reversed(self.win):
            if e["type"] == "health":
                if e["host"] in seen:
                    continue
                seen.add(e["host"])
                out.append(e)
            elif e["level"] >= 4 or e["type"] == "context":
                out.append(e)
        out.reverse()
        self.win.clear()
        return out[-30:]
