"""Validation tests for the original SOC evaluation dataset (eval/dataset/soc_scenarios.json)."""
import json
import os

from core.citation_verifier import is_valid_control
from core.ioc import extract_iocs

_DATASET_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
    "eval", "dataset", "soc_scenarios.json",
)


def _load_dataset() -> dict:
    with open(_DATASET_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


def test_eval_dataset_structure_and_verified_controls():
    data = _load_dataset()
    docs_by_name = {d["filename"]: d["content"] for d in data["documents"]}
    assert len(docs_by_name) >= 6
    assert len(data["queries"]) >= 8

    for q in data["queries"]:
        assert q["relevant_doc"] in docs_by_name, f"{q['id']} references missing doc"
        assert is_valid_control(q["expected_framework"], q["expected_control_id"]), (
            f"{q['id']} has unverified ground-truth control: "
            f"{q['expected_framework']} {q['expected_control_id']}"
        )


def test_eval_dataset_ioc_ground_truth_matches_extractor():
    data = _load_dataset()
    combined = "\n".join(d["content"] for d in data["documents"])
    extracted = extract_iocs(combined)
    for key, expected_vals in data["expected_iocs"].items():
        for val in expected_vals:
            assert val in extracted[key], f"Missing expected IOC {key}={val}"