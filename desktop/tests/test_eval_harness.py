"""Offline smoke test for eval/run_eval.py benchmark harness."""
import os

from eval.run_eval import run_benchmark


def test_eval_harness_runs_offline_and_writes_outputs(tmp_path):
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    dataset = os.path.join(root, "eval", "dataset", "soc_scenarios.json")
    out_dir = tmp_path / "results"

    results = run_benchmark(dataset, str(out_dir), offline=True)
    assert set(results["rag_tiers"].keys()) == {"basic", "standard", "full"}
    assert results["ioc_metrics"]["recall"] == 1.0
    assert results["ioc_metrics"]["precision"] > 0.0
    for tier in results["rag_tiers"].values():
        assert tier["prompt_boundary_rate"] == 1.0
    assert (out_dir / "benchmark_results.json").is_file()
    assert (out_dir / "benchmark_summary.md").is_file()
    assert (out_dir / "rag_benchmark.png").is_file()