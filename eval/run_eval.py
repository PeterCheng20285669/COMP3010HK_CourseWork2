"""
Automated evaluation harness for Fortis (COMP3010HK Coursework 2).

Benchmarks RAG retrieval tiers ('basic', 'standard', 'full'), deterministic
IOC extraction, prompt-injection boundary coverage, and framework citation
validity against eval/dataset/soc_scenarios.json in an isolated temp workspace.

Usage:
    python eval/run_eval.py            # real embeddings + reranker (if RAM >= 8GB)
    python eval/run_eval.py --offline  # fast CI mode (hash-stub embeddings)
"""
import argparse
import json
import os
import shutil
import sys
import tempfile
import time
from typing import Dict, List

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)


def _configure_isolated_env(tmp_dir: str, offline: bool) -> None:
    os.environ["FORTIS_DATA_DIR"] = tmp_dir
    os.environ["DB_PATH"] = os.path.join(tmp_dir, "eval.sqlite3")
    os.environ["CHROMA_PERSIST_DIR"] = os.path.join(tmp_dir, "chroma")
    os.environ["UPLOAD_DIR"] = os.path.join(tmp_dir, "uploads")
    os.environ["REPORT_DIR"] = os.path.join(tmp_dir, "reports")
    if offline:
        os.environ["EMBEDDING_BACKEND"] = "hash-stub"
        os.environ["RERANK_BACKEND"] = "none"


def _evaluate_iocs(dataset: dict, combined_text: str) -> Dict[str, float]:
    from core.ioc import extract_iocs

    extracted = extract_iocs(combined_text)
    tp = fp = fn = 0
    for key, expected_list in dataset["expected_iocs"].items():
        exp_set = set(expected_list)
        got_set = set(extracted.get(key, []))
        tp += len(exp_set & got_set)
        fp += len(got_set - exp_set)
        fn += len(exp_set - got_set)

    precision = round(tp / (tp + fp), 4) if (tp + fp) else 1.0
    recall = round(tp / (tp + fn), 4) if (tp + fn) else 1.0
    f1 = round(2 * precision * recall / (precision + recall), 4) if (precision + recall) else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "precision": precision, "recall": recall, "f1": f1}


def _retrieve_for_level(engagement_id: str, query: str, level: str):
    from core import vectorstore
    from core.config import settings

    if level == "basic":
        user_hits = vectorstore.query_user_documents(engagement_id, query, settings.top_k_user_doc)
        fw_hits = vectorstore.query_frameworks(query, settings.top_k_framework)
    elif level == "standard":
        user_hits = vectorstore.query_user_documents_hybrid(
            engagement_id, query, settings.top_k_user_doc, settings.rerank_candidate_multiplier
        )
        fw_hits = vectorstore.query_frameworks_hybrid(
            query, settings.top_k_framework, settings.rerank_candidate_multiplier
        )
    else:
        from core.rerank import rerank

        mult = max(1, settings.rerank_candidate_multiplier)
        u_cand = vectorstore.query_user_documents_hybrid(
            engagement_id, query, settings.top_k_user_doc * mult, candidate_multiplier=1
        )
        f_cand = vectorstore.query_frameworks_hybrid(
            query, settings.top_k_framework * mult, candidate_multiplier=1
        )
        user_hits = rerank(query, u_cand, settings.top_k_user_doc)
        fw_hits = rerank(query, f_cand, settings.top_k_framework)
    return user_hits, fw_hits


def run_benchmark(dataset_path: str, out_dir: str, offline: bool = False) -> Dict:
    tmp_dir = tempfile.mkdtemp(prefix="fortis-eval-")
    _configure_isolated_env(tmp_dir, offline=offline)

    try:
        from core import rag, store, vectorstore
        from core.config import settings
        from core.frameworks import seed_all_frameworks
        from core.ingestion import chunk_text_enriched

        with open(dataset_path, "r", encoding="utf-8") as f:
            dataset = json.load(f)

        store.init_db()
        seed_all_frameworks()

        eng = store.create_engagement("Eval Corp", dataset["dataset_name"])
        eng_id = eng["id"]

        combined_docs: List[str] = []
        for doc in dataset["documents"]:
            combined_docs.append(doc["content"])
            chunks = chunk_text_enriched(doc["content"], doc["filename"])
            vectorstore.add_user_document_chunks(eng_id, doc["filename"], chunks)

        ioc_metrics = _evaluate_iocs(dataset, "\n".join(combined_docs))

        levels = ["basic", "standard", "full"]
        tier_results: Dict[str, dict] = {}
        orig_level = settings.rag_level

        try:
            for level in levels:
                settings.rag_level = level
                recalls = []
                mrrs = []
                kw_rates = []
                fw_recalls = []
                latencies_ms = []
                boundary_ok = 0

                for q in dataset["queries"]:
                    t0 = time.perf_counter()
                    user_hits, fw_hits = _retrieve_for_level(eng_id, q["query"], level)
                    ctx_block = rag.build_context_block(eng_id, q["query"])
                    latencies_ms.append((time.perf_counter() - t0) * 1000.0)

                    # Document Recall@K and MRR
                    filenames = [h["metadata"].get("filename") for h in user_hits]
                    target_doc = q["relevant_doc"]
                    recalls.append(1.0 if target_doc in filenames else 0.0)
                    if target_doc in filenames:
                        rank = filenames.index(target_doc) + 1
                        mrrs.append(1.0 / rank)
                    else:
                        mrrs.append(0.0)

                    # Keyword hit rate in retrieved user chunks
                    joined_text = "\n".join(h["text"] for h in user_hits).lower()
                    kws = q["expected_keywords"]
                    matched_kws = sum(1 for kw in kws if kw.lower() in joined_text)
                    kw_rates.append(matched_kws / len(kws) if kws else 1.0)

                    # Framework control recall
                    fw_pairs = {
                        (h["metadata"].get("framework"), str(h["metadata"].get("control_id", "")).upper())
                        for h in fw_hits
                    }
                    exp_pair = (q["expected_framework"], q["expected_control_id"].upper())
                    fw_recalls.append(1.0 if exp_pair in fw_pairs else 0.0)

                    if "<untrusted_document " in ctx_block and "</untrusted_document>" in ctx_block:
                        boundary_ok += 1

                n = len(dataset["queries"])
                tier_results[level] = {
                    "doc_recall_at_k": round(sum(recalls) / n, 4),
                    "doc_mrr": round(sum(mrrs) / n, 4),
                    "keyword_hit_rate": round(sum(kw_rates) / n, 4),
                    "framework_recall_at_k": round(sum(fw_recalls) / n, 4),
                    "prompt_boundary_rate": round(boundary_ok / n, 4),
                    "mean_latency_ms": round(sum(latencies_ms) / n, 2),
                }
        finally:
            settings.rag_level = orig_level

        results = {
            "dataset": dataset["dataset_name"],
            "offline_mode": offline,
            "num_documents": len(dataset["documents"]),
            "num_queries": len(dataset["queries"]),
            "ioc_metrics": ioc_metrics,
            "rag_tiers": tier_results,
        }

        os.makedirs(out_dir, exist_ok=True)
        with open(os.path.join(out_dir, "benchmark_results.json"), "w", encoding="utf-8") as f:
            json.dump(results, f, indent=2)

        _write_markdown_summary(results, os.path.join(out_dir, "benchmark_summary.md"))
        _render_chart(results, os.path.join(out_dir, "rag_benchmark.png"))
        return results
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def _write_markdown_summary(results: dict, path: str) -> None:
    lines = [
        f"# Fortis Evaluation Summary ({results['dataset']})",
        "",
        f"- Mode: `{'offline (hash-stub)' if results['offline_mode'] else 'full local embeddings'}`",
        f"- Documents: {results['num_documents']} | Queries: {results['num_queries']}",
        f"- IOC Extraction: Precision={results['ioc_metrics']['precision']:.2%}, "
        f"Recall={results['ioc_metrics']['recall']:.2%}, F1={results['ioc_metrics']['f1']:.2%}",
        "",
        "| RAG Tier | Doc Recall@K | Doc MRR | Keyword Hit | Framework Recall@K | Injection Boundary | Mean Latency (ms) |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for tier, m in results["rag_tiers"].items():
        lines.append(
            f"| {tier} | {m['doc_recall_at_k']:.2%} | {m['doc_mrr']:.3f} | "
            f"{m['keyword_hit_rate']:.2%} | {m['framework_recall_at_k']:.2%} | "
            f"{m['prompt_boundary_rate']:.0%} | {m['mean_latency_ms']:.1f} |"
        )
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")


def _render_chart(results: dict, path: str) -> None:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    tiers = list(results["rag_tiers"].keys())
    doc_recall = [results["rag_tiers"][t]["doc_recall_at_k"] * 100 for t in tiers]
    mrr = [results["rag_tiers"][t]["doc_mrr"] * 100 for t in tiers]
    kw_hit = [results["rag_tiers"][t]["keyword_hit_rate"] * 100 for t in tiers]

    x = range(len(tiers))
    w = 0.25
    fig, ax = plt.subplots(figsize=(7.5, 4.2), dpi=150)
    ax.bar([i - w for i in x], doc_recall, width=w, label="Doc Recall@K (%)")
    ax.bar(x, mrr, width=w, label="Doc MRR (x100)")
    ax.bar([i + w for i in x], kw_hit, width=w, label="Keyword Hit Rate (%)")
    ax.set_xticks(list(x))
    ax.set_xticklabels([t.upper() for t in tiers])
    ax.set_ylim(0, 110)
    ax.set_ylabel("Score (%)")
    ax.set_title(f"Fortis RAG Tier Comparison — {results['dataset']}")
    ax.legend(frameon=False)
    ax.grid(axis="y", linestyle="--", alpha=0.4)
    fig.tight_layout()
    fig.savefig(path)
    plt.close(fig)


def main() -> None:
    parser = argparse.ArgumentParser(description="Run Fortis evaluation benchmark.")
    parser.add_argument("--offline", action="store_true", help="Use hash-stub embeddings instead of SentenceTransformers")
    parser.add_argument("--dataset", default=os.path.join(_ROOT, "eval", "dataset", "soc_scenarios.json"))
    parser.add_argument("--out-dir", default=os.path.join(_ROOT, "eval", "results"))
    args = parser.parse_args()

    results = run_benchmark(args.dataset, args.out_dir, offline=args.offline)
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()