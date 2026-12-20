"""End-to-end: the anomaly engine over HTTP — a leaked-key scenario replayed."""

import importlib.util
import json
import sys
import threading
import urllib.error
import urllib.request
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[2] / "src"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def server():
    e = load("anomaly_e2e", SRC / "anomaly.py")
    e.CONFIG = {"idle_window_seconds": 3600, "spike_factor": 5.0, "ema_alpha": 0.2}
    e._baselines.clear()
    e._anomalies.clear()
    e._journal.clear()
    e.JOURNAL_PATH = ""
    server = e.Server(("127.0.0.1", 0), e.Handler)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield e, port
    server.shutdown()


def post(port, path, payload):
    request = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}", data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            return response.status, json.loads(response.read())
    except urllib.error.HTTPError as error:
        return error.code, json.loads(error.read())


def get(port, path):
    with urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=5) as response:
        return response.read().decode()


def test_the_leaked_key_scenario(server):
    e, port = server
    now = 1000000

    # 1. the key's normal life: steady use from its own pod
    for i in range(5):
        status, body = post(port, "/api/v1/usage",
                            {"key_id": "tenant-key", "source": "qs-factory/pod-a",
                             "tokens": 50, "ts": now + i * 60})
        assert status == 200 and body["anomalies"] == []

    # 2. the leak: first use after a long silence, from somewhere new,
    #    as a burst — the exact replay signature
    status, body = post(port, "/api/v1/usage",
                        {"key_id": "tenant-key", "source": "external/somewhere-new",
                         "tokens": 900000, "ts": now + 30 * 24 * 3600})
    assert status == 200
    classes = {a["class"] for a in body["anomalies"]}
    assert classes == {"FIRST_USE_AFTER_IDLE", "NEW_SOURCE", "VELOCITY_SPIKE"}

    # 3. every anomaly carries evidence (the gap is measured from the LAST
    #    warm-up event: 30 days minus the 240s of normal life)
    idle = next(a for a in body["anomalies"] if a["class"] == "FIRST_USE_AFTER_IDLE")
    assert idle["evidence"]["idle_seconds"] == 30 * 24 * 3600 - 240
    new = next(a for a in body["anomalies"] if a["class"] == "NEW_SOURCE")
    assert "qs-factory/pod-a" in new["evidence"]["known_sources"]
    assert new["source"] == "external/somewhere-new"

    # 4. the anomaly list and metrics
    anomalies = json.loads(get(port, "/api/v1/anomalies"))
    assert len(anomalies) >= 3
    metrics = get(port, "/metrics")
    assert 'key_anomaly_count{class="FIRST_USE_AFTER_IDLE"} 1' in metrics
    assert 'key_anomaly_count{class="NEW_SOURCE"} 1' in metrics
    assert 'key_anomaly_count{class="VELOCITY_SPIKE"} 1' in metrics

    # 5. the baseline shows what the key really is — sources now include the thief
    baseline = json.loads(get(port, "/api/v1/baselines/tenant-key"))
    assert "external/somewhere-new" in baseline["sources"]


def test_bad_input_is_rejected(server):
    e, port = server
    status, _ = post(port, "/api/v1/usage", {"tokens": 10})
    assert status == 400
    status, _ = post(port, "/api/v1/usage", {"key_id": "x", "tokens": -5})
    assert status == 400
