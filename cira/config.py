"""Central configuration: the lab inventory, protected resources and tunables."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
try:
    from dotenv import load_dotenv

    load_dotenv(ROOT / ".env")
except ImportError:  # python-dotenv is optional
    pass

# The lab: two servers. Each has a production adapter (can be cut) and a
# management adapter (always stays up so the operator can still reach the VM).
ASSETS = {
    "VM-01": {"role": "app", "prod_ip": "10.10.10.11", "mgmt_ip": "192.168.56.11",
              "snapshot": "clean-baseline", "disposable": True},
    "VM-02": {"role": "data", "prod_ip": "10.10.10.12", "mgmt_ip": "192.168.56.12",
              "snapshot": "clean-baseline", "disposable": True},
}
OPERATOR_IPS = {"192.168.56.1", "10.10.10.1"}
PROTECTED_IPS = {a[k] for a in ASSETS.values() for k in ("prod_ip", "mgmt_ip")} | OPERATOR_IPS
PROTECTED_PORTS = {5985, 5986, 3389}  # management ports are never closed
LAB_PREFIXES = ("10.10.10.", "192.168.56.")

SEVERITIES = ("low", "medium", "high", "critical")
SEV_RANK = {s: i + 1 for i, s in enumerate(SEVERITIES)}


def asset_by_ip(ip: str) -> str | None:
    for name, a in ASSETS.items():
        if ip in (a["prod_ip"], a["mgmt_ip"]):
            return name
    return None


def is_lab_ip(ip: str) -> bool:
    return str(ip).startswith(LAB_PREFIXES)


def _csv(name: str, default: str) -> tuple:
    return tuple(x.strip() for x in os.getenv(name, default).split(",") if x.strip())


@dataclass
class Settings:
    data_dir: Path = field(default_factory=lambda: Path(os.getenv("CIRA_DATA_DIR", str(ROOT / "data"))))
    gemini_api_key: str = field(default_factory=lambda: os.getenv("GEMINI_API_KEY", ""))
    fast_model: str = field(default_factory=lambda: os.getenv("CIRA_FAST_MODEL", "gemini-2.5-flash"))
    deep_model: str = field(default_factory=lambda: os.getenv("CIRA_DEEP_MODEL", "gemini-2.5-pro"))
    # Fallback models are tried in order when the primary keeps returning 429/503/404/timeouts (comma separated).
    fast_fallbacks: tuple = field(default_factory=lambda: _csv("CIRA_FAST_FALLBACK_MODELS", "gemini-2.5-flash"))
    deep_fallbacks: tuple = field(default_factory=lambda: _csv("CIRA_DEEP_FALLBACK_MODELS", "gemini-2.5-pro,gemini-2.5-flash"))
    # *_timeout = TOTAL budget for the lane (all retries + fallbacks); *_attempt_timeout = one HTTP call.
    fast_timeout: float = field(default_factory=lambda: float(os.getenv("CIRA_FAST_TIMEOUT", "35")))
    fast_attempt_timeout: float = field(default_factory=lambda: float(os.getenv("CIRA_FAST_ATTEMPT_TIMEOUT", "15")))
    deep_timeout: float = field(default_factory=lambda: float(os.getenv("CIRA_DEEP_TIMEOUT", "180")))
    deep_attempt_timeout: float = field(default_factory=lambda: float(os.getenv("CIRA_DEEP_ATTEMPT_TIMEOUT", "90")))
    # Thinking tokens for the fast lane (0 = off). Thinking models can spend the whole timeout "thinking" before any JSON.
    fast_thinking: int = field(default_factory=lambda: int(os.getenv("CIRA_FAST_THINKING", "0")))
    top_k: int = 3                 # past cases handed to the powerful model
    detect_level: int = 8          # any single event at/above this opens an incident
    detect_sum: int = 20           # or: sum of levels (>=4) on one host inside the window
    window_sec: int = 60
    attach_sec: int = 120          # events on a host with a fresh open incident join it
    offline_latency: float = field(default_factory=lambda: float(os.getenv("CIRA_OFFLINE_LATENCY", "1.0")))
    force_offline: bool = field(default_factory=lambda: os.getenv("CIRA_FORCE_OFFLINE") == "1")

    @property
    def use_gemini(self) -> bool:
        return bool(self.gemini_api_key) and not self.force_offline
