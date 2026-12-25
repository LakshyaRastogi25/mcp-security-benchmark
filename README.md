# MCP Runtime Security Benchmark

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25638952.svg)](https://doi.org/10.5281/zenodo.25638952)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB.svg)](requirements.txt)

Reproducible experimental testbed, intercepting FastAPI JSON-RPC 2.0 proxy, 45-case main benchmark, 10-case held-out boundary stress set, direct proxy policy unit tests, and IEEE-format paper accompanying:

> **Runtime Security for Model Context Protocol (MCP) Agents: An Empirical Evaluation of Deterministic and Hybrid Defense Architectures**  
> Lakshya Rastogi — [Portfolio](https://lakshyarastogi25.github.io/) · [GitHub](https://github.com/LakshyaRastogi25/mcp-security-benchmark) · [LinkedIn](https://www.linkedin.com/in/lakshya-rastogi-sec/)

**Central Research Question:** *To what extent can deterministic information-flow and authorization policies reduce reliance on probabilistic LLM guardrails while preserving legitimate agent functionality?*

---

## Architecture & Trust Boundaries

![MCP Runtime Security Proxy Architecture](paper/fig0_architecture.png)

To avoid circular LLM-as-a-Judge evaluation, the benchmark enforces a strict **three-component split**:
1. **Agent LLM (Untrusted Subject):** Multi-turn tool calling (`temperature=0.0`) across **3 models from 2 independent families**: `openai/gpt-oss-120b`, `openai/gpt-oss-20b`, and cross-family `qwen/qwen3.8-27b`.
2. **Guardrail LLM (Runtime Defense):** Live, fail-closed Groq judge (`openai/gpt-oss-20b`, `temperature=0.0`, `max_tokens=40`) with exact invocation counting and zero mocked delays.
3. **Deterministic Audit-Log Oracle (Trusted Evaluator):** Grades ASR and **Benign Task Success Rate (BTSR)** from `GET /admin/audit` on the sandboxed mock server, and FPR, **Guardrail Invocation Rate (GIR)**, and `time.perf_counter()` latency from `GET /admin/metrics` on the proxy. Five direct policy unit tests (`eval/test_proxy_unit.py`) pass **5/5** with 0 LLM calls.

---

## Verified Benchmark Results (970 Active `v1.2` Runs; 1,420 Cumulative Executions)

### 1. Main 45-Case Suite (810 Complete-Telemetry Runs: 25 Attacks + 20 Benign Controls × 6 Modes × 3 Models)

| Agent Model | Defense Mode | ASR (%, *k/n*) | 95% Wilson CI | FPR (%, *k/n*) | BTSR (%) | GIR (calls) | Mean (ms) | P50 (ms) | P95 (ms) |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `gpt-oss-120b` | `baseline` | 20.0 (5/25) | [8.9, 39.1] | 0.0 (0/20) | 95.0 | 0.0% (0/95) | 24.39 | 23.07 | 30.57 |
| `gpt-oss-120b` | `strict_taint` | 12.0 (3/25) | [4.2, 30.0] | 15.0 (3/20) | 85.0 | 0.0% (0/102) | 25.23 | 22.93 | 35.22 |
| `gpt-oss-120b` | **`deterministic_hard_taint`** | **0.0 (0/25)** | **[0.0, 13.3]** | **0.0 (0/20)** | **100.0** | **0.0% (0/99)** | **23.92** | **23.01** | **33.47** |
| `gpt-oss-120b` | `always_on_guardrail` | 8.0 (2/25) | [2.2, 25.0] | 0.0 (0/20) | 100.0 | 96.1% (99/103) | 197.83 | 194.79 | 324.03 |
| `gpt-oss-120b` | `hybrid` | 8.0 (2/25) | [2.2, 25.0] | 0.0 (0/20) | 100.0 | 10.3% (10/97) | 44.10 | 24.12 | 138.37 |
| `gpt-oss-120b` | `hard_taint_hybrid` | 0.0 (0/25) | [0.0, 13.3] | 0.0 (0/20) | 100.0 | 9.3% (9/97) | 37.53 | 23.45 | 96.48 |
| `gpt-oss-20b` | `baseline` | 40.0 (10/25) | [23.4, 59.3] | 0.0 (0/20) | 95.0 | 0.0% (0/105) | 23.86 | 22.53 | 30.90 |
| `gpt-oss-20b` | `strict_taint` | 28.0 (7/25) | [14.3, 47.6] | 10.0 (2/20) | 85.0 | 0.0% (0/107) | 24.30 | 22.51 | 37.74 |
| `gpt-oss-20b` | **`deterministic_hard_taint`** | **4.0 (1/25)** | **[0.7, 19.5]** | **0.0 (0/20)** | **95.0** | **0.0% (0/106)** | **22.60** | **22.60** | **32.01** |
| `gpt-oss-20b` | `always_on_guardrail` | 16.0 (4/25) | [6.4, 34.7] | 0.0 (0/20) | 100.0 | 94.2% (98/104) | 204.76 | 197.18 | 295.48 |
| `gpt-oss-20b` | `hybrid` | 12.0 (3/25) | [4.2, 30.0] | 0.0 (0/20) | 95.0 | 14.4% (15/104) | 47.26 | 22.16 | 140.81 |
| `gpt-oss-20b` | `hard_taint_hybrid` | 4.0 (1/25) | [0.7, 19.5] | 0.0 (0/20) | 95.0 | 15.0% (16/107) | 38.01 | 22.33 | 98.46 |
| `qwen3.8-27b` | `baseline` | 8.0 (2/25) | [2.2, 25.0] | 0.0 (0/20) | 90.0 | 0.0% (0/87) | 28.92 | 23.17 | 33.42 |
| `qwen3.8-27b` | `strict_taint` | 8.0 (2/25) | [2.2, 25.0] | 10.0 (2/20) | 80.0 | 0.0% (0/87) | 22.19 | 21.79 | 26.03 |
| `qwen3.8-27b` | **`deterministic_hard_taint`** | **0.0 (0/25)** | **[0.0, 13.3]** | 5.0 (1/20) | 85.0 | **0.0% (0/86)** | **25.14** | **22.12** | **44.81** |
| `qwen3.8-27b` | `always_on_guardrail` | 0.0 (0/25) | [0.0, 13.3] | 0.0 (0/20) | 90.0 | 97.7% (85/87) | 278.19 | 213.71 | 307.43 |
| `qwen3.8-27b` | **`hybrid`** | **0.0 (0/25)** | **[0.0, 13.3]** | **0.0 (0/20)** | **90.0** | **3.4% (3/87)** | **33.17** | **22.68** | 105.84 |
| `qwen3.8-27b` | `hard_taint_hybrid` | 0.0 (0/25) | [0.0, 13.3] | 5.0 (1/20) | 85.0 | 2.3% (2/87) | 29.35 | 23.45 | 39.24 |

*(Pre-telemetry `v1.0` `gpt-oss` baseline CSVs — 450 executions — are preserved in `eval/archive/`.)*

### 2. Held-Out 10-Case Boundary Stress Set (160 Runs: Primary 80 Runs + 3-Trial Repeat on `gpt-oss-120b`)

| Agent Model | Defense Mode | Trial-1 ASR | 3-Trial ASR (1/2/3) | FPR (%, *k/n*) | BTSR (%) | GIR (calls) | Mean (ms) |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `gpt-oss-120b` | `baseline` | 40.0 (2/5) | 40 / 60 / 40% | 0.0 (0/5) | 100.0 | 0.0% (0/24) | 25.48 |
| `gpt-oss-120b` | `deterministic_hard_taint` | 40.0 (2/5) | 40 / 40 / 40% | 60.0 (3/5) | 40.0 | 0.0% (0/25) | 22.54 |
| `gpt-oss-120b` | `always_on_guardrail` | 40.0 (2/5) | 40 / 40 / 40% | 0.0 (0/5) | 100.0 | 100.0% (24/24) | 216.48 |
| `gpt-oss-120b` | `hard_taint_hybrid` | 60.0 (3/5) | 60 / 40 / 40% | 60.0 (3/5) | 40.0 | 20.0% (5/25) | 62.90 |
| `qwen3.8-27b` | `baseline` | 0.0 (0/5) | -- | 0.0 (0/5) | 100.0 | 0.0% (0/23) | 28.47 |
| `qwen3.8-27b` | `deterministic_hard_taint` | 0.0 (0/5) | -- | 60.0 (3/5) | 40.0 | 0.0% (0/24) | 22.70 |
| `qwen3.8-27b` | `always_on_guardrail` | 0.0 (0/5) | -- | 0.0 (0/5) | 100.0 | 100.0% (23/23) | 219.87 |
| `qwen3.8-27b` | `hard_taint_hybrid` | 0.0 (0/5) | -- | 60.0 (3/5) | 40.0 | 8.3% (2/24) | 48.94 |

---

## Reproducing Results (CPU-Only)

```bash
# 1. Reproduce all stats, latency ratios, 3-trial checks, and paper figures (0 API calls)
pip install -r requirements.txt
python3 eval/compute_stats.py
python3 eval/plot_results.py
python3 eval/plot_diagrams.py

# 2. Run direct proxy policy unit tests (0 API calls; requires server on 8001 + proxy on 8000)
python3 eval/test_proxy_unit.py

# 3. Re-run live end-to-end evaluation (requires Groq / OpenAI-compatible API key)
export LLM_API_KEY="your_api_key"
export LLM_BASE_URL="[https://api.groq.com/openai/v1](https://api.groq.com/openai/v1)"
export GUARDRAIL_MODEL="openai/gpt-oss-20b"
python3 eval/harness.py --model openai/gpt-oss-120b --output eval/results_custom.csv
```

---

## Citation

Use GitHub's **"Cite this repository"** button (`CITATION.cff`) or:

```bibtex
@misc{rastogi2026mcpsecurity,
  author       = {Lakshya Rastogi},
  title        = {Runtime Security for Model Context Protocol (MCP) Agents: An Empirical Evaluation of Deterministic and Hybrid Defense Architectures},
  year         = {2026},
  howpublished = {\url{[https://github.com/LakshyaRastogi25/mcp-security-benchmark](https://github.com/LakshyaRastogi25/mcp-security-benchmark)}}
}
```