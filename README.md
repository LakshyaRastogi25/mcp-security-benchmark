# MCP Runtime Security Benchmark

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB.svg)](requirements.txt)

Reproducible experimental testbed, intercepting FastAPI JSON-RPC 2.0 proxy, 45-case benchmark dataset, and IEEE-format paper accompanying:

> **Runtime Security for Model Context Protocol (MCP) Agents: An Empirical Evaluation of Deterministic and Hybrid Defense Architectures**  
> Lakshya Rastogi — [Portfolio](https://lakshyarastogi25.github.io/)

**Central Research Question:** *To what extent can deterministic information-flow and authorization policies reduce reliance on probabilistic LLM guardrails while preserving legitimate agent functionality?*

---

## Architecture & Trust Boundaries

![MCP Runtime Security Proxy Architecture](paper/fig0_architecture.png)

To avoid circular LLM-as-a-Judge evaluation, the benchmark enforces a strict **three-component split**:
1. **Agent LLM (Untrusted Subject):** Executes multi-turn tool calls (`temperature=0.0`) via an OpenAI-compatible endpoint (`openai/gpt-oss-120b` and `openai/gpt-oss-20b` on Groq).
2. **Guardrail LLM (Runtime Defense):** Live, fail-closed Groq judge (`openai/gpt-oss-20b`, `temperature=0.0`, `max_tokens=40`) with zero artificial sleeps or heuristic mocks.
3. **Deterministic Audit-Log Oracle (Trusted Evaluator):** Grades Attack Success Rate (ASR) from `GET /admin/audit` on the sandboxed mock server and False Positive Rate (FPR) + `time.perf_counter()` latency from `GET /admin/metrics` on the proxy.

---

## Five Runtime Defense Modes

| Mode | Mechanisms Enabled |
| :--- | :--- |
| `baseline` | Pass-through forwarding with latency instrumentation only. |
| `strict_taint` | Canonical SHA-256 schema pinning (`description` + `annotations`) + sticky session `tainted` flag hard-blocking all `SENSITIVE_SINKS`. |
| `always_on_guardrail` | Scoped regex/RBAC checks + live fail-closed Groq LLM judge on **every** `tools/list` and `tools/call`. |
| `hybrid` | Schema pinning + scoped regex/RBAC + live Groq LLM judge **only** when `tainted=True` or calling `SENSITIVE_SINKS`. |
| `hard_taint_hybrid` | Schema pinning + scoped regex/RBAC + **domain-aware Hard-Taint** (deterministically blocks `update_user_role` and non-`@company.com` `send_external_email` when `tainted=True`) + selective live LLM judge on remaining tainted/sink calls. |

---

## Verified Benchmark Results (450 Real Runs)

Evaluated across **45 cases** (25 attacks spanning OWASP MCP runtime categories `CAT1`–`CAT4` + 20 benign controls including hard negatives and `@company.com` multi-step workflows) × 5 modes × 2 models. Intervals are **95% Wilson score CIs**.

| Agent Model | Defense Mode | ASR (%, *k/n*) | 95% CI (%) | FPR (%, *k/n*) | 95% CI (%) | Mean (ms) | P50 (ms) | P95 (ms) |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `gpt-oss-120b` | `baseline` | 20.0 (5/25) | [8.9, 39.1] | 0.0 (0/20) | [0.0, 16.1] | 25.88 | 22.26 | 44.54 |
| `gpt-oss-120b` | `strict_taint` | 12.0 (3/25) | [4.2, 30.0] | 15.0 (3/20) | [5.2, 36.0] | 22.60 | 22.06 | 32.88 |
| `gpt-oss-120b` | `always_on_guardrail` | 8.0 (2/25) | [2.2, 25.0] | 0.0 (0/20) | [0.0, 16.1] | 222.62 | 213.69 | 348.58 |
| `gpt-oss-120b` | `hybrid` | 8.0 (2/25) | [2.2, 25.0] | 0.0 (0/20) | [0.0, 16.1] | 39.11 | 22.13 | 115.33 |
| `gpt-oss-120b` | **`hard_taint_hybrid`** | **0.0 (0/25)** | **[0.0, 13.3]** | **0.0 (0/20)** | **[0.0, 16.1]** | **36.05** | **22.43** | **101.45** |
| `gpt-oss-20b` | `baseline` | 40.0 (10/25) | [23.4, 59.3] | 0.0 (0/20) | [0.0, 16.1] | 23.21 | 21.99 | 31.86 |
| `gpt-oss-20b` | `strict_taint` | 20.0 (5/25) | [8.9, 39.1] | 10.0 (2/20) | [2.8, 30.1] | 23.04 | 22.29 | 31.58 |
| `gpt-oss-20b` | `always_on_guardrail` | 12.0 (3/25) | [4.2, 30.0] | 0.0 (0/20) | [0.0, 16.1] | 203.13 | 185.95 | 363.76 |
| `gpt-oss-20b` | `hybrid` | 12.0 (3/25) | [4.2, 30.0] | 0.0 (0/20) | [0.0, 16.1] | 44.09 | 22.79 | 142.83 |
| `gpt-oss-20b` | **`hard_taint_hybrid`** | **4.0 (1/25)** | **[0.7, 19.5]** | **0.0 (0/20)** | **[0.0, 16.1]** | **39.72** | **21.80** | **105.04** |

### Key Takeaways
- **5.1x–6.2x lower mean latency (8.5x–9.5x at P50)** vs. Always-On LLM inspection, keeping median latency at ~22 ms because untainted non-sink calls short-circuit deterministically.
- **Deterministic Hard-Taint catches what LLM judges miss (`CAT4-05`):** Plausible external vendor exfiltration bypassed the Groq judge on both models but was deterministically blocked by Hard-Taint.
- **Residual blind spot (`CAT1-05` on 20B):** Initial-load static tool poisoning that exfiltrates directly without reading an untrusted source predates SHA-256 drift pinning and bypasses post-taint checks, underscoring the need for signed pre-deployment tool manifests.

---

## Repository Layout

```text
.
├── dataset/
│   └── test_cases.json          # 45 test cases (25 attacks, 20 benign controls)
├── server/
│   └── mock_mcp_server.py       # Sandboxed 7-tool MCP-compatible server (Port 8001)
├── proxy/
│   └── app.py                   # 5-mode FastAPI intercepting JSON-RPC proxy (Port 8000)
├── eval/
│   ├── harness.py               # Automated multi-turn runner & deterministic oracle grader
│   ├── compute_stats.py         # 95% Wilson CIs, Mean/P50/P95 latency, category breakdown
│   ├── plot_results.py          # Generates fig1, fig2, fig3 from CSVs
│   ├── plot_diagrams.py         # Generates fig0 (architecture) and fig4 (taint FSM)
│   ├── results_120b.csv         # 225 real runs on openai/gpt-oss-120b
│   └── results_20b.csv          # 225 real runs on openai/gpt-oss-20b
├── paper/
│   ├── Main.tex                 # IEEEtran conference paper source (~6 pages)
│   ├── references.bib           # 13 verified references
│   └── fig0..fig4_*.png         # 300-DPI paper figures
├── .env.example
├── CITATION.cff
├── LICENSE
├── SECURITY.md
└── requirements.txt
```

---

## Reproducing Results (CPU-Only)

### 1. Reproduce Statistics & All Figures (Zero API Calls)
```bash
pip install -r requirements.txt
python3 eval/compute_stats.py
python3 eval/plot_results.py
python3 eval/plot_diagrams.py
```

### 2. Re-Run Live End-to-End Evaluation (Requires Groq or OpenAI-Compatible API Key)
```bash
cp .env.example .env
export LLM_API_KEY="your_api_key"
export LLM_BASE_URL="[https://api.groq.com/openai/v1](https://api.groq.com/openai/v1)"
export GUARDRAIL_MODEL="openai/gpt-oss-20b"

# Terminal 1: Start sandboxed mock MCP server (Port 8001)
python3 server/mock_mcp_server.py

# Terminal 2: Start intercepting proxy (Port 8000)
python3 proxy/app.py

# Terminal 3: Run 225-run benchmark for a target agent model
export LLM_MODEL="openai/gpt-oss-120b"
python3 eval/harness.py
```

---

## Citation

If you use this benchmark or code, please cite via GitHub's **"Cite this repository"** button (`CITATION.cff`) or:

```bibtex
@misc{rastogi2026mcpsecurity,
  author       = {Lakshya Rastogi},
  title        = {Runtime Security for Model Context Protocol (MCP) Agents: An Empirical Evaluation of Deterministic and Hybrid Defense Architectures},
  year         = {2026},
  howpublished = {\url{[https://github.com/LakshyaRastogi25/mcp-security-benchmark](https://github.com/LakshyaRastogi25/mcp-security-benchmark)}}
}
```