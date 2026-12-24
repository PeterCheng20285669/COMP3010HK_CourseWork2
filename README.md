&lt;img width=&quot;410&quot; height=&quot;153&quot; alt=&quot;Fortis Logo&quot; src=&quot;https://github.com/user-attachments/assets/8c417fd3-1622-4879-a2e4-f0bfe9040d3e&quot; /&gt;

# AI Cybersecurity Advisor — Desktop (Fortis)

A fully local cybersecurity advisory **desktop app** (COMP3010HK Coursework 2). Upload any document (policy, config, code, log, architecture doc) and get a structured security analysis grounded in **12 built-in security frameworks** (NIST CSF, OWASP Top 10, CIS Controls, MITRE ATT&CK, CIS Benchmarks, ISO 27001, PCI DSS, SOC 2, GDPR, HIPAA, NIST 800-53, and CWE Top 25), downloadable as DOCX, PPTX, or PDF.

No Docker. No cloud APIs. One script, one window. All data stays on the machine (`%APPDATA%\Fortis` on Windows, `~/.local/share/Fortis` elsewhere) — models, vector store, uploads, reports, engagement store, and chat history.

## Coursework Deliverables

- **Technical Report:** will be provided later
- **YouTube Demonstration Video :** will be provided later
- **Evaluation Dataset & Harness:** [eval/dataset/soc\_scenarios.json](https://www.google.com/search?q=.%2Feval%2Fdataset%2Fsoc_scenarios.json) · [eval/run\_eval.py](https://www.google.com/search?q=.%2Feval%2Frun_eval.py) · [eval/results/benchmark\_summary.md](https://www.google.com/search?q=.%2Feval%2Fresults%2Fbenchmark_summary.md)

## Quick start

**Prerequisites:** Python **3.11+** (required by `matplotlib>=3.11.2`) and an internet connection for the one-time dependency, embedding, and GGUF model downloads.

```powershell
# Windows
powershell -ExecutionPolicy Bypass -File setup.ps1
```

```bash
# macOS / Linux
bash setup.sh
```

Then in the app: **⚙ Model** → pick a tier (a suggestion is pre-marked for your hardware; the one-time download happens automatically) → **+ New engagement** → attach a document (📎) → chat, run `/ioc`, or generate a report (`/report pdf`).

## Model tiers (`llama.cpp` GGUF, auto-suggested by hardware & role)

| Tier | Model | Quant | Size | Min VRAM | Context | Roles |
| --- | --- | --- | ---: | ---: | ---: | --- |
| `0.8b` | Qwen3.5 0.8B | Q4_K_M | ~1.0 GB | 0 GB | 8,192 | chat |
| `2b` | Qwen3.5 2B | Q4_K_M | ~2.7 GB | 0 GB | 8,192 | chat, osint |
| `4b` *(default)* | Qwen3.5 4B | Q4_K_M | ~3.4 GB | 3.5 GB | 8,192 | chat, grc, osint |
| `3b-llama` | Llama 3.2 3B Instruct | Q4_K_M | ~1.9 GB | 2.0 GB | 8,192 | grc, chat |
| `1.5b-coder` | Qwen2.5-Coder 1.5B | Q4_K_M | ~1.0 GB | 0 GB | 8,192 | code |
| `3b-coder` | Qwen2.5-Coder 3B | Q4_K_M | ~1.9 GB | 2.0 GB | 8,192 | code |
| `8b-llama` | Llama 3.1 8B Instruct | Q3_K_M | ~3.9 GB | 5.5 GB | 12,288 | chat, grc, cti |
| `7b-coder` | Qwen2.5-Coder 7B | Q3_K_M | ~3.7 GB | 5.5 GB | 12,288 | code |
| `7b-r1` | DeepSeek-R1-Distill-Qwen 7B | Q3_K_M | ~3.6 GB | 5.5 GB | 8,192 | osint, cti |

## RAG modes

Retrieval quality is tiered via `RAG_LEVEL` (see `.env.example`):

- **basic** — dense embeddings only (`BAAI/bge-small-en-v1.5`).
- **standard** *(default)* — adds hybrid BM25 + Reciprocal Rank Fusion (RRF), chunk enrichment headers, and heuristic query condensation. Fast on both CPU and GPU.
- **full** — adds LLM query condensation and cross-encoder reranking (`BAAI/bge-reranker-base`, over-fetching `top_k × rerank_candidate_multiplier` RRF candidates); reranking auto-disables below 8 GB RAM.

## Key Fixes, Security Hardening & Enhancements

- **Deployment & Cross-Platform Fixes:** Enforced Python 3.11+ in `setup.ps1` and `setup.sh`; guarded `.llama-cuda-ok` creation behind actual NVIDIA GPU checks (preventing false CUDA markers on CPU fallback); wrapped Windows PowerShell 5.1 `pip` and `nvidia-smi` calls in `Invoke-Native`; added macOS `sysctl` RAM detection; extended first-run desktop launcher startup timeout from 10s to 180s; fixed `/open-external` → `/api/open-external` routing and HTML-escaped startup errors.
- **Model & Inference Engine Fixes:** Fixed `tier_status()` delimiter matching for `2b` and `4b`; added case-insensitive `find_local_model()` matching; removed deprecated `resume_download=True` for `huggingface_hub` v1.x compatibility; wired real byte-level download progress via a custom `tqdm` subclass; removed `</think>` from `_STOP_TOKENS` and added chunk-safe `<think>...</think>` stream filtering for reasoning models (`7b-r1`, Qwen3.5).
- **RAG & 12-Framework Report Fixes:** Fixed RRF candidate truncation so `full`-tier cross-encoder reranking executes instead of short-circuiting; expanded `SecurityReport` schema and analysis prompts from 3 to all 12 seeded frameworks with alias normalization (e.g., `MITRE ATT&CK` → `MITRE_ATTACK`).
- **Self-Security Hardening:** Restricted wildcard CORS to loopback origins (`127.0.0.1` / `localhost`) and migrated FastAPI startup to `lifespan`; confined `/api/open-path` to `report_dir` and `/api/model/select` to `models_dir` (`.gguf` only); deleted orphaned files on failed 400/422 uploads; wrapped uploaded RAG chunks in `<untrusted_document>` boundaries against indirect prompt injection (OWASP LLM01:2025).
- **SOC Triage & Citation Verification:** Added deterministic IOC extraction (`core/ioc.py`, handling defanged `hxxp`, `[.]`, `[:]`, `[@]`) exposed via `/ioc` and `POST /api/ioc/extract`, plus automated framework citation auditing (`core/citation_verifier.py`) to measure control-ID validity and hallucination rate.

## Architecture

- **`desktop/app.py`** — native `pywebview` desktop window managing the local FastAPI server lifecycle and external link routing.
- **`server/app.py` & `server/orchestration.py`** — FastAPI UI API (`/api/model/*`, `/api/command`, `/api/ioc/extract`, `/api/report/*`), slash-command orchestration, and static chat UI (`server/static/index.html`).
- **`engine/`** — in-process `llama.cpp` GGUF runtime (`llama_engine.py`), 9-tier Hugging Face model manager (`model_manager.py`), and cross-platform hardware detection (`hardware.py`).
- **`core/`** — RAG backend library: document ingestion, ChromaDB vector store, BM25 + RRF hybrid retrieval, cross-encoder reranking, deterministic IOC extractor (`ioc.py`), framework citation verifier (`citation_verifier.py`), map-reduce security analysis, DOCX/PPTX/PDF report renderers, and SQLite engagement/chat store.
- **`eval/`** — original SOC evaluation dataset (`Fortis-SOC-Bench-v1`), automated benchmark CLI (`run_eval.py`), and generated benchmark reports/charts.

## Engagements & Slash Commands

Documents, chat grounding, chat history, and reports are scoped to a persistent **engagement** (a client + a piece of work). Create, switch, or inspect engagements with sidebar buttons or slash commands (messages must start with `/`):

- `/new-engagement Client Name :: Engagement Name [:: notes]` — create and activate an engagement
- `/engagements` — list all engagements
- `/use <engagement_id>` — switch active engagement
- `/whoami` — display active engagement and uploaded files
- `/ioc [optional log snippet]` — run deterministic, zero-hallucination IOC/CVE/ATT&CK extraction on pasted text or the active engagement's uploaded documents
- `/report [docx|pptx|pdf]` — generate a structured security report into the reports folder
- `/close-engagement` — close the active engagement

Everything survives restarts — including the conversation (newest 500 messages stored per engagement). **Clear chat** (top bar) deletes the saved transcript for the active engagement while keeping uploaded documents and reports.

## Testing & Evaluation

Run the full offline verification suite (**262 tests**, no GPU or network required):

```powershell
# Windows
.\.venv\Scripts\python.exe -m pytest desktop/tests/ -q
```

```bash
# macOS / Linux
./.venv/bin/python -m pytest desktop/tests/ -q
```

Run the automated evaluation harness against the original `Fortis-SOC-Bench-v1` dataset (`eval/dataset/soc_scenarios.json`):

```powershell
# Full local embeddings & cross-encoder benchmark
.\.venv\Scripts\python.exe eval/run_eval.py

# Fast offline CI mode (hash-stub embeddings)
.\.venv\Scripts\python.exe eval/run_eval.py --offline
```

### Benchmark Results (`Fortis-SOC-Bench-v1`, local CPU)

| RAG Tier | Doc Recall@K | Doc MRR | Keyword Hit | Framework Recall@K | Injection Boundary | Mean Latency (ms) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `basic` | 100.00% | 0.906 | 100.00% | 37.50% | 100% | 68.1 |
| `standard` *(default)* | 100.00% | **1.000** | 100.00% | **37.50%** | 100% | 70.6 |
| `full` | 100.00% | 0.896 | 100.00% | 25.00% | 100% | 4,177.6 |

- **Deterministic IOC Extraction:** Recall = **100.0%** (7/7), Precision = **46.7%**, F1 = **0.636** (false positives arise from internal RFC1918 IPs and Python dot-notation in code files).



## Headless / server mode

```bash
python -m server.app --port 8757     # same UI at http://127.0.0.1:8757
```

## What this is / isn't

- **IS:** a local document-, log-, and config-review advisor that extracts IOCs deterministically, maps findings across 12 recognized frameworks, and produces consultant-style deliverables.
- **ISN'T:** a malware sandbox, active network scanner, or PCAP deep-inspection tool. The persona declines out-of-scope requests accordingly.

Privacy: everything — models, documents, chat history, reports — stays in `%APPDATA%\Fortis` (or `~/.local/share/Fortis`). No telemetry or cloud LLM API calls are made.

## Repo layout

```text
fortis/
├── setup.ps1 / setup.sh       # one-command setup + launch (Python 3.11+)
├── report.pdf                 # COMP3010HK technical report & AI reflection
├── core/                      # RAG backend: ingestion, ChromaDB, BM25/RRF,
│   │                          # reranking, IOC extractor, citation verifier,
│   │                          # map-reduce analysis, engagement/chat store
│   ├── frameworks/            # 12 seeded security frameworks + PDF loader
│   └── reports/               # DOCX/PPTX/PDF renderers, charts, 12-fw schema
├── engine/                    # llama.cpp runtime, 9 GGUF tiers, hw detection
├── server/                    # FastAPI app, /api/* endpoints, static chat UI
├── desktop/app.py             # pywebview native desktop launcher
├── desktop/tests/             # 262-test offline verification suite
├── eval/                      # original SOC dataset, benchmark CLI & results
└── training/                  # workshop guides + lab docs
```