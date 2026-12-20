"""A usage-anomaly engine for credential keys: know when your key is being replayed.

The scenario this component exists for is the incident class that
motivated this whole stack: a credential leaks into a cloud
environment, and the first evidence is USAGE — the key working, from
somewhere new, at a pattern that isn't its owner's. Nobody was
watching that signal because attribution and detection lived in
different systems.

This engine is the detection half, fed by the attribution half (the
token-cost meter's per-key usage stream, the key-broker's per-seat
counts, or any source that can say: key, source, tokens, timestamp).
It maintains a per-key baseline and raises three anomaly classes,
each chosen because it is the observable signature of a specific
failure mode:

  FIRST_USE_AFTER_IDLE  a key silent for longer than its idle window
                        suddenly works. The canonical replay
                        indicator: legitimate users don't stop for
                        weeks and resume at 3am from a new network.
  NEW_SOURCE            usage from a source (namespace, host, region)
                        never seen for this key. A leaked key is used
                        from where the thief is, not where the owner
                        is.
  VELOCITY_SPIKE        a burst far above the key's own baseline. A
                        scraper or an attacker does not gently ramp.

Every anomaly carries its evidence — which baseline it broke, by how
much — so a human triages facts, not alerts. Everything is journaled;
the baseline is visible next to the anomaly that broke it.

Honest limits, stated in the README and registry: the thresholds are
DECLARED (from one policy file), not learned — no ML, no
seasonality; a key with a genuinely bursty owner will false-positive
and the tuning is yours. The engine detects USAGE anomalies, not
compromise: an attacker throttling to the owner's pattern is
invisible to it.
"""

import json
import logging
import os
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import yaml

CONFIG_PATH = os.environ.get("ANOMALY_CONFIG", "/etc/key-anomaly/policy.yaml")
JOURNAL_PATH = os.environ.get("ANOMALY_JOURNAL", "")

log = logging.getLogger("key-anomaly")

# --- state --------------------------------------------------------------------
# baselines: key -> {"sources": set, "last_seen": ts, "rate_ema": tokens/s,
#                    "idle_window_s": float, "spike_factor": float}
_baselines = {}
_anomalies = []
_journal = []


def record(event, **fields):
    entry = {"ts": time.time(), "event": event, **fields}
    _journal.append(entry)
    if JOURNAL_PATH:
        with open(JOURNAL_PATH, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(entry) + "\n")
    return entry


def load_config(path=None):
    with open(path or CONFIG_PATH, encoding="utf-8") as handle:
        return yaml.safe_load(handle) or {}


CONFIG = {}


def observe(key_id, source="unknown", tokens=0, now=None):
    """Feed one usage event. Returns the list of anomalies it raised."""
    now = now if now is not None else time.time()
    raised = []
    baseline = _baselines.setdefault(key_id, {
        "sources": set(),
        "first_seen": now,
        "last_seen": now,
        "rate_ema": 0.0,
        "events": 0,
    })

    # --- rule 1: first use after idle -----------------------------------
    idle_window = CONFIG.get("idle_window_seconds", 7 * 24 * 3600)
    gap = now - baseline["last_seen"]
    is_first = baseline["events"] == 0
    if not is_first and gap > idle_window:
        raised.append({
            "class": "FIRST_USE_AFTER_IDLE",
            "key": key_id,
            "source": source,
            "evidence": {"idle_seconds": round(gap, 1),
                         "idle_window": idle_window},
        })

    # --- rule 2: new source ----------------------------------------------
    if source not in baseline["sources"] and not is_first:
        raised.append({
            "class": "NEW_SOURCE",
            "key": key_id,
            "source": source,
            "evidence": {"known_sources": sorted(baseline["sources"]),
                         "first_source": baseline["first_source"],
                         "events_before": baseline["events"]},
        })

    # --- rule 3: velocity spike -------------------------------------------
    # dt for the rate is CAPPED: a single huge event is a burst regardless
    # of how long the silence before it was (an uncapped gap would let a
    # 30-day-idle thief's mega-burst compute as a trickle).
    spike_factor = CONFIG.get("spike_factor", 10.0)
    dt = min(max(now - baseline["last_seen"], 1.0), CONFIG.get("rate_window_seconds", 60.0))
    instantaneous = tokens / dt
    if baseline["rate_ema"] > 0 and instantaneous > baseline["rate_ema"] * spike_factor:
        raised.append({
            "class": "VELOCITY_SPIKE",
            "key": key_id,
            "source": source,
            "evidence": {"instantaneous_tokens_per_s": round(instantaneous, 2),
                         "baseline_ema": round(baseline["rate_ema"], 2),
                         "spike_factor": spike_factor},
        })

    # --- baseline update (after raising: the anomaly is judged against
    #     the baseline BEFORE this event poisons it) -------------------------
    baseline["sources"].add(source)
    if "first_source" not in baseline:
        baseline["first_source"] = source
    baseline["last_seen"] = now
    baseline["events"] += 1
    alpha = CONFIG.get("ema_alpha", 0.2)
    baseline["rate_ema"] = ((1 - alpha) * baseline["rate_ema"]
                            + alpha * instantaneous)

    for anomaly in raised:
        anomaly["ts"] = now
        _anomalies.append(anomaly)
        record("anomaly", **{k: v for k, v in anomaly.items() if k != "ts"})
    if not raised:
        record("usage", key=key_id, source=source, tokens=tokens)
    return raised


def baseline_of(key_id):
    baseline = _baselines.get(key_id)
    if baseline is None:
        return None
    return {
        "key": key_id,
        "sources": sorted(baseline["sources"]),
        "events": baseline["events"],
        "rate_ema_tokens_per_s": round(baseline["rate_ema"], 4),
        "seconds_since_last_use": round(time.time() - baseline["last_seen"], 1),
    }


# --- http ---------------------------------------------------------------------

class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _respond(self, status, payload):
        if isinstance(payload, (dict, list)):
            payload = json.dumps(payload).encode()
            ctype = "application/json"
        elif isinstance(payload, str):
            payload = payload.encode()
            ctype = "text/plain; version=0.0.4"
        else:
            ctype = "application/json"
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def _read_body(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b"{}"
        try:
            body = json.loads(raw)
        except json.JSONDecodeError:
            return None
        return body if isinstance(body, dict) else None

    def do_GET(self):  # noqa: N802 - http.server naming
        path = self.path.rstrip("/")
        if path in ("/healthz", "/readyz"):
            self._respond(200, {"status": "ok", "keys_tracked": len(_baselines),
                                "anomalies": len(_anomalies)})
            return
        if path == "/api/v1/anomalies":
            self._respond(200, _anomalies[-100:])
            return
        if path.startswith("/api/v1/baselines/"):
            key_id = path.rsplit("/", 1)[-1]
            baseline = baseline_of(key_id)
            if baseline is None:
                self._respond(404, {"error": "unknown key"})
                return
            self._respond(200, baseline)
            return
        if path == "/metrics":
            lines = []
            counts = {}
            for anomaly in _anomalies:
                counts[anomaly["class"]] = counts.get(anomaly["class"], 0) + 1
            for cls, n in sorted(counts.items()):
                lines.append(f'key_anomaly_count{{class="{cls}"}} {n}')
            lines.append(f"key_anomaly_keys_tracked {len(_baselines)}")
            self._respond(200, "\n".join(lines) + "\n" if lines else "")
            return
        self._respond(404, {"error": "not found"})

    def do_POST(self):  # noqa: N802 - http.server naming
        path = self.path.rstrip("/")
        body = self._read_body()
        if body is None:
            self._respond(400, {"error": "body is not a JSON object"})
            return
        if path == "/api/v1/usage":
            key_id = body.get("key_id")
            if not isinstance(key_id, str) or not key_id:
                self._respond(400, {"error": "key_id is required"})
                return
            tokens = body.get("tokens", 0)
            if not isinstance(tokens, (int, float)) or tokens < 0:
                self._respond(400, {"error": "tokens must be non-negative"})
                return
            raised = observe(key_id, body.get("source", "unknown"), tokens,
                             body.get("ts"))
            self._respond(200, {"key": key_id, "anomalies": raised})
            return
        self._respond(404, {"error": "not found"})

    def log_message(self, fmt, *args):
        return


class Server(ThreadingHTTPServer):
    request_queue_size = 128


def main():
    global CONFIG  # noqa: PLW0603 - set once
    logging.basicConfig(level=logging.INFO,
                        format="%(asctime)s %(levelname)s %(message)s",
                        stream=sys.stdout)
    CONFIG = load_config()
    listen = os.environ.get("ANOMALY_LISTEN", "0.0.0.0:8080")
    host, _, port = listen.rpartition(":")
    log.info("key usage anomaly engine on %s (idle_window=%ss, spike_factor=%s)",
             listen, CONFIG.get("idle_window_seconds", 604800),
             CONFIG.get("spike_factor", 10))
    Server((host or "0.0.0.0", int(port)), Handler).serve_forever()


if __name__ == "__main__":
    main()
