# Know When Your Key Is Being Replayed
> ✅ Published on [docs.redhat.com/learn/ai-quickstarts](https://www.docs.redhat.com/learn/ai-quickstarts) — part of the **Red Hat AI Quickstart** catalog. Source: `rhpds/showroom` via `ai-quickstart-pub`.

Detect leaked credential replay on Red Hat OpenShift via per-key baselines — idle, new-source, and velocity signatures with evidence.

## Table of Contents

- [Overview](#overview)
- [Detailed description](#detailed-description)
  - [See it in action](#see-it-in-action)
  - [Architecture diagrams](#architecture-diagrams)
- [Requirements](#requirements)
  - [Minimum hardware requirements](#minimum-hardware-requirements)
  - [Minimum software requirements](#minimum-software-requirements)
  - [Required user permissions](#required-user-permissions)
- [Deploy](#deploy)
  - [Prerequisites](#prerequisites)
  - [Installation](#installation)
  - [Validating the deployment](#validating-the-deployment)
  - [Delete](#delete)
- [Repository structure](#repository-structure)
- [References](#references)
- [Technical details](#technical-details)
- [Tags](#tags)

## Overview

A credential leaks into a cloud environment and the first evidence is **usage** — the key working from somewhere new, at a pattern that is not its owner's. This quickstart deploys an anomaly engine on Red Hat OpenShift that watches the per-key usage stream, maintains per-key baselines (known sources, idle window, rate EMA), and raises three declared anomaly classes with evidence so humans triage facts, not alerts.

## Detailed description

Platform and security teams often have attribution (who used what key, from where) and detection in different systems — nobody is watching the usage signal. When a key is replayed from a thief's infrastructure, it looks like a new source, a burst, or a resurrection after idle — but without a baseline, it is invisible.

This quickstart deploys a lightweight anomaly engine on Red Hat OpenShift. It consumes a usage stream — whether from the [token-cost meter]'s per-key ledger, the [key-broker]'s per-seat counts, or any source that can say *key, source, tokens, timestamp* — and journals every event. Three anomaly classes, each the observable signature of a specific failure mode, are evaluated against the baseline **before** the event updates it:

| Class | Failure mode it detects |
|---|---|
| `FIRST_USE_AFTER_IDLE` | a key silent for longer than its idle window suddenly works — the canonical replay indicator |
| `NEW_SOURCE` | usage from a source (namespace, host, region) never seen for this key — a leaked key is used from where the thief is |
| `VELOCITY_SPIKE` | a burst far above the key's *own* baseline — scrapers don't gently ramp |

Every anomaly **carries its evidence** — which baseline it broke, by how much, what the known sources were — and the baseline is visible next to the anomaly that broke it (`/api/v1/baselines/{key}`).

Typical deployment: platform engineers operate the engine and its single policy file (`src/policy.yaml`); security consumers query `/api/v1/anomalies` and Prometheus `/metrics`. In a workshop or showroom, the leak is visible in three `curl` calls.

### See it in action

* **API demo (2 min):** After `make test-all` and `python3 src/anomaly.py`, replay the leaked-key scenario from [Validating the deployment](#validating-the-deployment) — 5 normal events, then one burst from a new source after 30 days of silence that raises all three classes with evidence.
* **Walkthrough:** [Architecture & workflow](docs/ARCHITECTURE.md) describes the engine, baseline, and journal internals.

### Architecture diagrams

![Usage events flow into per-key baselines and three anomaly detectors, emitting anomalies with evidence](docs/images/architecture.svg)

*Architecture: usage sources → per-key baselines (sources, last_seen, rate EMA) → three declared detectors → anomalies with evidence, baselines, and Prometheus metrics.*

Diagram source: `docs/ARCHITECTURE.md`'s `flowchart LR` (Source → Baselines → Detectors → Anomalies/Metrics). Re-export with `npx @mermaid-js/mermaid-cli -i docs/ARCHITECTURE.md -o docs/images/architecture.svg`.

## Requirements

### Minimum hardware requirements

**Application (anomaly engine):**

* CPU: 100m request / 1000m limit
* Memory: 128Mi request / 256Mi limit
* No GPU required
* Minimal persistent storage (optional JSONL journal, < 50 MiB for typical workloads)

### Minimum software requirements

* Red Hat OpenShift 4.14 or later (tested: 4.16+)
* `oc` CLI 4.14+ (authenticated to your cluster)
* `helm` CLI 3.12+
* Python 3.11+ on the workstation for local validation (`make test-all`)

### Required user permissions

This quickstart is deployable by **regular project users with standard permissions** — no cluster-admin access required.

Sufficient permissions:

* Create a project/namespace on the target cluster
* Create Deployments, Services, Routes, and ConfigMaps inside that namespace
* Deploy Helm charts to that namespace

No `ClusterRole` or cluster-scoped creation is needed by the chart.

## Deploy

### Prerequisites

Before deploying, ensure you have:

* Access to a Red Hat OpenShift cluster (meet [Minimum software requirements](#minimum-software-requirements))
* `oc` and `helm` CLIs installed and `oc` logged in (`oc whoami` succeeds)
* A usage source that can POST `key_id, source, tokens, ts` to `/api/v1/usage` (e.g., the token-cost meter or key-broker, or manual `curl`)

### Installation

1. Clone the repository:

   ```bash
   git clone https://github.com/jkershawrh/key-usage-anomaly-quickstart.git
   cd key-usage-anomaly-quickstart
   ```

2. Create a new project:

   ```bash
   PROJECT="key-anomaly-demo"
   oc new-project ${PROJECT}
   ```

3. Install with Helm:

   ```bash
   helm install anomaly ./chart --namespace ${PROJECT}
   ```

   To override the policy (idle window, spike factor, EMA alpha):

   ```bash
   helm upgrade anomaly ./chart --namespace ${PROJECT} \
     --set-file policy.config="$(pwd)/src/policy.yaml"
   ```

4. Wait for rollout:

   ```bash
   oc rollout status deploy/key-anomaly -n ${PROJECT} --timeout=180s
   ```

### Validating the deployment

1. Check pods:

   ```bash
   oc get pods -n ${PROJECT}
   # expect: key-anomaly-... 1/1 Running
   ```

2. Get the engine URL (OpenShift Route, edge TLS):

   ```bash
   ENGINE_URL="https://$(oc get route key-anomaly -n ${PROJECT} -o jsonpath='{.spec.host}')"
   echo "${ENGINE_URL}"
   ```

3. Replay the leaked-key scenario:

   ```bash
   # the key's normal life
   for i in 0 1 2 3 4; do
     curl -sf -H 'Content-Type: application/json' \
       -d "{\"key_id\":\"tenant-key\",\"source\":\"qs-factory/pod-a\",\"tokens\":50}" \
       "${ENGINE_URL}/api/v1/usage"
   done

   # the leak: long-idle, new-source burst — the exact replay signature
   curl -sf -H 'Content-Type: application/json' \
     -d '{"key_id":"tenant-key","source":"external/new","tokens":900000}' \
     "${ENGINE_URL}/api/v1/usage" | jq .

   # every anomaly carries evidence
   curl -sf "${ENGINE_URL}/api/v1/anomalies" | jq .
   curl -sf "${ENGINE_URL}/metrics"
   curl -sf "${ENGINE_URL}/api/v1/baselines/tenant-key" | jq .
   ```

   Expected: the burst raises `FIRST_USE_AFTER_IDLE`, `NEW_SOURCE`, and `VELOCITY_SPIKE` each with its evidence; `/metrics` reflects `key_anomaly_count` by class.

4. (Optional) Run the included Helm test:

   ```bash
   helm test anomaly --namespace ${PROJECT}
   ```

### Delete

Remove the deployment and, optionally, its project:

```bash
helm uninstall anomaly --namespace ${PROJECT}
oc delete project ${PROJECT}  # if you created it for this demo
```

No cluster-scoped resources remain (the chart creates none).

## Repository structure

```
.
├── chart/                    # Helm chart
│   ├── Chart.yaml            # Chart metadata + appVersion
│   ├── values.yaml           # Policy, resource defaults
│   └── templates/            # Deployment, Service, Route, ConfigMap, helpers, tests
├── contracts/                # OpenAPI contract(s) for the anomaly API
│   └── openapi/
├── docs/
│   ├── images/               # Architecture diagrams & screenshots (keep < 200 KiB each)
│   │   └── architecture.svg  # Re-export via mermaid-cli when diagram changes
│   ├── ARCHITECTURE.md       # Engine internals (three detectors, honesty rules)
│   └── evidence/             # Live-validation bundles (validated/ dir for artifacts)
├── src/
│   ├── anomaly.py            # The engine — per-key baselines, three anomaly classes
│   ├── policy.yaml           # Thresholds (idle_window_seconds, spike_factor, ema_alpha)
│   ├── Containerfile         # UBI-based image (non-root, readOnlyRootFilesystem)
│   └── requirements.txt
└── tests/                    # Five-stage validation matrix (CDD→publication, red/green)
```

## References

* [Red Hat OpenShift AI — Model serving](https://docs.redhat.com/en/documentation/red_hat_openshift_ai_self-managed/latest/html/serving_models_in_red_hat_openshift_ai/index)
* [OpenAI Chat Completions reference](https://platform.openai.com/docs/api-reference/chat) — usage shape used by the attribution half
* [llm-d](https://github.com/llm-d) and [Praxis AI Gateway](https://github.com/rh-ai-quickstart/ai-gateway-for-model-access) — related governed-routing work in this org

## Technical details

The engine's behavior is the contract in `src/policy.yaml` plus three rules (tested):

* **Baseline** — per-key sources, last-seen, and rate EMA (alpha declared in policy); first-ever use establishes the baseline, never trips it.
* **Detect** — three classes (`FIRST_USE_AFTER_IDLE` via gap > `idle_window_seconds`, `NEW_SOURCE` via unseen source, `VELOCITY_SPIKE` via instantaneous rate > EMA × `spike_factor` capped to `rate_window_seconds`). Judged **before** the event updates the baseline.
* **Report** — `GET /api/v1/anomalies`, `GET /api/v1/baselines/{key}`, `GET /metrics`, and the JSONL journal — every anomaly carries its evidence.

Honesty rules (tested and part of the grade):

* Thresholds are **declared, not learned** — no ML, no per-key adaptation; a bursty owner false-positives on `VELOCITY_SPIKE` and the tuning is yours.
* Spike is **relative** to the key's own EMA — a 5k-token burst flags a quiet key, not a busy one.
* The engine detects **usage anomalies, not compromise** — an attacker throttling to the owner's pattern from the owner's source is invisible.

Evidence-driven quality model: `tests/validation_matrix.yaml` → `tests/claim_registry.yaml` → BDD scenarios, exercised as red/green per `docs/ARCHITECTURE.md`.

## What this does not claim

The validation follows the same honesty rules the engine enforces. Each rule is tested and part of the factory's grade:

* The thresholds **do not** adapt: they are declared in `src/policy.yaml` — no ML, no seasonality, no per-key learning. Verify tuning before quoting detection rates externally.
* The engine **does not** detect compromise: an attacker matching the owner's token rate from the owner's own source is invisible. Pair with short-lived credentials ([passport]) and the lease registry.
* Single-replica, process-local — **does not** claim distributed consensus or out-of-order tolerance; events must arrive roughly in order.
* Performance **does not** claim negligible overhead: it is not measured until `tests/benchmark_rubric.yaml` is filled on a target environment.

See `tests/claim_registry.yaml` for the full honesty matrix.

## The contract

The engine's environment is the operator contract. Defaults work locally; Helm wires ConfigMap at `/etc/anomaly/policy.yaml`:

| Env var | Meaning |
|---|---|
| `ANOMALY_LISTEN` | listen address, default `0.0.0.0:8080` |
| `ANOMALY_CONFIG` | policy YAML: `idle_window_seconds`, `spike_factor`, `ema_alpha` — declared, not learned |
| `ANOMALY_JOURNAL` | append the JSONL journal here (empty = in memory) |

Values are never baked into the image; see [Validating the deployment](#validating-the-deployment) for the wiring.

## Tags

* **Title:** Know When Your Key Is Being Replayed
* **Description:** Detect leaked credential replay via per-key baselines — idle, new-source, and velocity anomaly detection on Red Hat OpenShift
* **Industry:** Cross-industry
* **Product:** Red Hat OpenShift
* **Use case:** Security — Credential Replay & Anomaly Detection
* **Partner:** N/A

---

### Attribution & maintenance plan

* **Attribution:** This implementation adapts the **per-key attribution** evidence and BDD/EDD red/green discipline from the `praxis-lab` Praxis AI Gateway lab and token-cost meter (`token-cost-accounting-quickstart`, Apache-2.0). The three-class anomaly engine design is original to this repo. See `docs/ATTRIBUTION.md`.
* **Maintenance plan:** Owned by the praxis-lab factory contributors under `jkershawrh/praxis-lab`'s maintainers. The chart's `appVersion` tracks the engine image; policy compatibility is validated against the pinned contract in `docs/ARCHITECTURE.md`. Issues and PRs welcome; releases follow `CHANGELOG.md` when present.

> **Status:** `work-in-progress` — not yet submitted to the AI Quickstart Catalog. See `docs/ATTRIBUTION.md` for contributor attributions; `docs/images/architecture.svg` is mermaid-rendered from `docs/ARCHITECTURE.md`.

[token-cost meter]: https://github.com/jkershawrh/token-cost-accounting-quickstart
[key-broker]: https://github.com/jkershawrh/key-broker-quickstart
[passport]: https://github.com/jkershawrh/agent-passport-quickstart
[lease registry]: https://github.com/jkershawrh/credential-lease-quickstart

Licensed under the [Apache License 2.0](LICENSE).