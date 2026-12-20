# Know When Your Key Is Being Replayed

The incident class that motivated this whole stack ends the same way every
time: a credential leaks into a cloud environment, and the first evidence is
**usage** — the key working, from somewhere new, at a pattern that isn't its
owner's. Nobody was watching that signal, because attribution and detection
lived in different systems.

This engine is the detection half, fed by the attribution half (the
[token-cost meter]'s per-key stream, the [key-broker]'s per-seat counts, or
any source that can say: *key, source, tokens, timestamp*). Three anomaly
classes, each chosen because it is the observable signature of a specific
failure mode:

| Class | Failure mode it detects |
|---|---|
| `FIRST_USE_AFTER_IDLE` | a key silent for longer than its idle window suddenly works — the canonical replay indicator |
| `NEW_SOURCE` | usage from a source (namespace, host, region) never seen for this key — a leaked key is used from where the thief is |
| `VELOCITY_SPIKE` | a burst far above the key's *own* baseline — scrapers don't gently ramp |

Every anomaly **carries its evidence** — which baseline it broke, by how
much, what the known sources were — so a human triages facts, not alerts.
The baseline is visible next to the anomaly that broke it, and everything
is journaled.

## Run it

```sh
python3 -m pip install pyyaml pytest
make test-all                                     # the five-stage matrix
ANOMALY_CONFIG=src/policy.yaml python3 src/anomaly.py
# the key's normal life, then the leak:
curl -s localhost:8080/api/v1/usage -H 'Content-Type: application/json' \
  -d '{"key_id":"tenant-key","source":"qs-factory/pod-a","tokens":50}'
curl -s localhost:8080/api/v1/usage -H 'Content-Type: application/json' \
  -d '{"key_id":"tenant-key","source":"external/new","tokens":900000}'
curl -s localhost:8080/api/v1/anomalies
```

## The contract

| Env var | Meaning |
|---|---|
| `ANOMALY_LISTEN` | listen address, default `0.0.0.0:8080` |
| `ANOMALY_CONFIG` | policy YAML: `idle_window_seconds`, `spike_factor`, `ema_alpha` — declared, not learned |
| `ANOMALY_JOURNAL` | append the JSONL journal here (empty = in memory) |

## What this does not claim

- **The thresholds are declared, not learned.** No ML, no seasonality, no
  per-key adaptation. A key with a genuinely bursty owner will
  false-positive on `VELOCITY_SPIKE` and the tuning is yours.
- **This detects usage anomalies, not compromise.** An attacker throttling
  to the owner's pattern — or using the key from the owner's own source —
  is invisible to it. Detection complements the [passport]'s short-lived
  credentials and the [lease registry]'s countdown; it does not replace
  either.
- **Single-replica, process-local**, and events must arrive roughly in
  order (the engine judges each event against the baseline *before* the
  event updates it).

## Evidence

- [validation matrix](tests/validation_matrix.yaml)
- [claim registry](tests/claim_registry.yaml)

Provenance: the replay signature is the [token-cost meter]'s measured
attribution model plus the idle-window lesson from the source lab's
keepalive work (first-use-after-idle was the exact 500-producing shape
there). The motivating incident class is the RHDP GCP exposed-key event.

[token-cost meter]: https://github.com/jkershawrh/token-cost-accounting-quickstart
[key-broker]: https://github.com/jkershawrh/key-broker-quickstart
[passport]: https://github.com/jkershawrh/agent-passport-quickstart
[lease registry]: https://github.com/jkershawrh/credential-lease-quickstart

Licensed under the [Apache License 2.0](LICENSE).
