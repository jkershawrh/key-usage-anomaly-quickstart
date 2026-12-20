"""Contract test stub — implement against contracts/openapi/key-usage-anomaly-quickstart.yaml."""

import json
from pathlib import Path

import yaml

CONTRACT = (
    Path(__file__).resolve().parents[2]
    / "contracts" / "openapi" / "key-usage-anomaly-quickstart.yaml"
)


def test_openapi_loads():
    with open(CONTRACT) as handle:
        contract = yaml.safe_load(handle)
    assert contract["openapi"].startswith("3.")


def test_contract_declares_the_three_classes_and_evidence():
    with open(CONTRACT) as handle:
        contract = yaml.safe_load(handle)
    desc = json.dumps(contract)
    for cls in ("FIRST_USE_AFTER_IDLE", "NEW_SOURCE", "VELOCITY_SPIKE"):
        assert cls in desc
    usage = contract["paths"]["/api/v1/usage"]["post"]["responses"]["200"]["description"]
    assert "evidence" in usage.lower()
