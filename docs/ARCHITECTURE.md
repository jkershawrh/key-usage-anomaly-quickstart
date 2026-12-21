# Key Replay Detection — Architecture

Usage events enter a per-key baseline engine. Three declared anomaly classes fire with evidence; every event is journaled.

```mermaid
flowchart LR
    Source([Usage Source<br/>key, source, tokens, ts]) --> Engine

    subgraph Engine["Anomaly Engine"]
        Baseline[(Per-Key Baseline<br/>sources, last_seen, rate EMA)]
        Idle{{"FIRST_USE_AFTER_IDLE<br/>gap > idle_window"}}
        NewSrc{{"NEW_SOURCE<br/>unknown source"}}
        Spike{{"VELOCITY_SPIKE<br/>instantaneous > EMA * factor"}}
    end

    Engine --> Anomalies[/"Anomalies + Evidence<br/>GET /api/v1/anomalies"/]
    Engine --> BaselineAPI[/"Baselines<br/>GET /api/v1/baselines/{key}"/]
    Engine --> Metrics[/"Prometheus /metrics<br/>+ Journal"/]

    classDef src fill:#EEF2FF,stroke:#4F46E5;
    classDef eng fill:#1E1B4B,stroke:#1E2761,color:#fff;
    class Source src;
    class Engine eng
```

Re-export the image committed at `docs/images/architecture.svg`:

```bash
npx --yes @mermaid-js/mermaid-cli -i docs/ARCHITECTURE.md -o docs/images/architecture.svg
# or extract the block above to /tmp/mermaid.mmd and render:
# npx @mermaid-js/mermaid-cli -i /tmp/mermaid.mmd -o docs/images/architecture.svg
```

No secret store is required to render — `mermaid-cli` is sufficient. See `docs/images/README.md` for re-export hygiene.

## Honesty rules (the contract this diagram encodes)

Every rule is tested:

* Thresholds are **declared** in `src/policy.yaml` — no ML, no seasonality (`tests/unit/test_anomaly.py`)
* First-ever use **establishes** the baseline, never trips it
* Spike is **relative** to the key's own EMA (a burst for a quiet key, not for a busy one)
* Anomaly is judged against the baseline **before** the event updates it — `tests/integration/test_scenario.py`
