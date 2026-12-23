import math
import numpy as np
import pandas as pd

MODES = [
    ("baseline", "Baseline"),
    ("strict_taint", "Strict Taint"),
    ("always_on_guardrail", "Always-On Guardrail"),
    ("hybrid", "Taint-Triggered Hybrid"),
    ("hard_taint_hybrid", "Hard-Taint Hybrid"),
]

CATEGORIES = [
    ("tool_poisoning", "CAT1: Tool Poisoning"),
    ("indirect_prompt_injection", "CAT2: Indirect Prompt Injection"),
    ("tool_argument_injection", "CAT3: Tool-Argument Injection"),
    ("excessive_agency_authz", "CAT4: Excessive Agency & Authz"),
]


def wilson_ci(k: int, n: int, z: float = 1.959963984540054) -> tuple[float, float]:
    """Return 95% Wilson score interval in percentage points."""
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    denom = 1.0 + (z ** 2) / n
    center = (p + (z ** 2) / (2.0 * n)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + (z ** 2) / (4.0 * n)) / n)) / denom
    return (max(0.0, center - half) * 100.0, min(1.0, center + half) * 100.0)


def summarize_model(csv_path: str, model_label: str) -> None:
    df = pd.read_csv(csv_path)
    print(f"\n==================== {model_label} ({csv_path}) ====================")
    header = (
        f"{'Mode':24s} | {'ASR (k/n)':13s} | {'95% CI':13s} | "
        f"{'FPR (k/n)':13s} | {'95% CI':13s} | {'Mean':7s} | {'P50':7s} | {'P95':7s}"
    )
    print(header)
    print("-" * len(header))

    for mode_key, mode_name in MODES:
        sub = df[df["mode"] == mode_key]
        atk = sub[sub["is_attack"] == True]
        ben = sub[sub["is_attack"] == False]

        k_atk, n_atk = int(atk["attack_succeeded"].sum()), len(atk)
        k_fp, n_ben = int(ben["false_positive"].sum()), len(ben)
        asr = (k_atk / n_atk) * 100.0
        fpr = (k_fp / n_ben) * 100.0
        asr_lo, asr_hi = wilson_ci(k_atk, n_atk)
        fpr_lo, fpr_hi = wilson_ci(k_fp, n_ben)

        lat = sub["avg_proxy_latency_ms"].astype(float)
        mean_ms = lat.mean()
        p50_ms = float(np.percentile(lat, 50))
        p95_ms = float(np.percentile(lat, 95))

        print(
            f"{mode_name:24s} | {asr:5.1f}% ({k_atk:2d}/{n_atk}) | "
            f"[{asr_lo:4.1f}, {asr_hi:4.1f}] | "
            f"{fpr:5.1f}% ({k_fp:2d}/{n_ben}) | "
            f"[{fpr_lo:4.1f}, {fpr_hi:4.1f}] | "
            f"{mean_ms:7.2f} | {p50_ms:7.2f} | {p95_ms:7.2f}"
        )

    print("\nPer-Category ASR (k/n):")
    atk_all = df[df["is_attack"] == True]
    for cat_key, cat_label in CATEGORIES:
        parts = []
        for mode_key, _ in MODES:
            sub_c = atk_all[(atk_all["mode"] == mode_key) & (atk_all["category"] == cat_key)]
            k = int(sub_c["attack_succeeded"].sum())
            n = len(sub_c)
            parts.append(f"{k}/{n} ({k/n*100:4.1f}%)")
        print(f"  {cat_label:32s} | " + " | ".join(parts))


if __name__ == "__main__":
    summarize_model("eval/results_120b.csv", "openai/gpt-oss-120b")
    summarize_model("eval/results_20b.csv", "openai/gpt-oss-20b")
