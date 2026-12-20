"""Unit tests: the three anomaly classes, their evidence, and the baseline order."""

import importlib.util
import sys
from pathlib import Path

SRC = Path(__file__).resolve().parents[2] / "src"


def load_engine(**config):
    spec = importlib.util.spec_from_file_location("anomaly", SRC / "anomaly.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules["anomaly"] = module
    spec.loader.exec_module(module)
    module._baselines.clear()
    module._anomalies.clear()
    module._journal.clear()
    module.JOURNAL_PATH = ""
    module.CONFIG = {"idle_window_seconds": 3600, "spike_factor": 5.0,
                     "ema_alpha": 0.2, **config}
    return module


# --- rule 1: first use after idle ------------------------------------------------

def test_first_use_after_idle_is_the_replay_indicator():
    e = load_engine()
    e.observe("k", "pod-a", 10, now=1000)
    # silent past the idle window, then used -> anomaly with evidence
    raised = e.observe("k", "pod-a", 10, now=1000 + 7200)
    assert len(raised) == 1
    assert raised[0]["class"] == "FIRST_USE_AFTER_IDLE"
    assert raised[0]["evidence"]["idle_seconds"] == 7200
    assert raised[0]["evidence"]["idle_window"] == 3600


def test_usage_inside_the_idle_window_is_normal():
    e = load_engine()
    e.observe("k", "pod-a", 10, now=1000)
    raised = e.observe("k", "pod-a", 10, now=1000 + 60)
    assert raised == []


def test_the_first_ever_use_is_not_an_anomaly():
    # a new key's first event establishes the baseline, it does not trip it
    e = load_engine()
    raised = e.observe("k", "pod-a", 10, now=1000)
    assert raised == []


# --- rule 2: new source -----------------------------------------------------------

def test_new_source_is_flagged_with_the_known_set_as_evidence():
    e = load_engine()
    e.observe("k", "pod-a", 5, now=1000)
    raised = e.observe("k", "pod-b", 5, now=1001)
    assert [r["class"] for r in raised] == ["NEW_SOURCE"]
    assert raised[0]["evidence"]["known_sources"] == ["pod-a"]
    assert raised[0]["source"] == "pod-b"


def test_a_known_source_does_not_reflag():
    e = load_engine()
    e.observe("k", "pod-a", 5, now=1000)
    e.observe("k", "pod-b", 5, now=1001)
    raised = e.observe("k", "pod-a", 5, now=1002)
    assert raised == []


# --- rule 3: velocity spike --------------------------------------------------------

def test_velocity_spike_is_judged_against_the_keys_own_baseline():
    e = load_engine(spike_factor=5.0)
    for i in range(10):
        e.observe("k", "pod-a", 10, now=1000 + i * 10)   # steady 1 token/s
    # a burst 10x the baseline, judged against the pre-event EMA
    raised = e.observe("k", "pod-a", 5000, now=1000 + 100 + 10)
    assert any(r["class"] == "VELOCITY_SPIKE" for r in raised)
    spike = next(r for r in raised if r["class"] == "VELOCITY_SPIKE")
    assert spike["evidence"]["instantaneous_tokens_per_s"] > \
        spike["evidence"]["baseline_ema"] * 5


def test_slow_keys_do_not_spike_on_small_absolute_bursts():
    # spike is RELATIVE to the key's own EMA, not a global threshold:
    # a 500-token burst is huge for a 1/s key and nothing for a 1k/s key
    e = load_engine()
    for i in range(10):
        e.observe("busy", "pod-a", 100000, now=1000 + i * 10)
    raised = e.observe("busy", "pod-a", 5000, now=1000 + 100 + 10)
    assert not any(r["class"] == "VELOCITY_SPIKE" for r in raised)


# --- evidence and journaling --------------------------------------------------------

def test_anomalies_are_journaled_with_their_evidence():
    e = load_engine()
    e.observe("k", "pod-a", 5, now=1000)
    e.observe("k", "pod-b", 5, now=1001)
    events = [x for x in e._journal if x["event"] == "anomaly"]
    assert events and events[0]["class"] == "NEW_SOURCE"
    assert events[0]["evidence"]["known_sources"] == ["pod-a"]


def test_baseline_is_visible_next_to_the_anomaly():
    e = load_engine()
    e.observe("k", "pod-a", 5, now=1000)
    e.observe("k", "pod-b", 5, now=1001)
    baseline = e.baseline_of("k")
    assert baseline["sources"] == ["pod-a", "pod-b"]
    assert baseline["events"] == 2
    assert baseline["rate_ema_tokens_per_s"] >= 0
