import math
from pathlib import Path
import numpy as np
import pandas as pd

MODES = [
    ("baseline", "Baseline"),
    ("strict_taint", "Strict Taint"),
    ("deterministic_hard_taint", "Det. Hard-Taint"),
    ("always_on_guardrail", "Always-On Guardrail"),
    ("hybrid", "Taint-Triggered Hybrid"),
    ("hard_taint_hybrid", "Hard-Taint Hybrid"),
]

STRESS_MODES = [
    ("baseline", "Baseline"),
    ("deterministic_hard_taint", "Det. Hard-Taint"),
    ("always_on_guardrail", "Always-On Guardrail"),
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


def load_model_df(main_csv: str, ablation_csv: str | None = None) -> pd.DataFrame:
    df = pd.read_csv(main_csv)
    if ablation_csv and Path(ablation_csv).exists():
        df_ab = pd.read_csv(ablation_csv)
        df = pd.concat([df, df_ab], ignore_index=True)
    return df


def summarize_df(df: pd.DataFrame, model_label: str, modes: list[tuple[str, str]], show_cats: bool = True) -> None:
    print(f"\n==================== {model_label} (rows={len(df)}) ====================")
    header = (
        f"{'Mode':24s} | {'ASR (k/n)':13s} | {'95% CI':13s} | "
        f"{'FPR (k/n)':13s} | {'95% CI':13s} | {'BTSR':9s} | {'Judge Rate':14s} | "
        f"{'Mean':6s} | {'P50':6s} | {'P95':6s}"
    )
    print(header)
    print("-" * len(header))

    for mode_key, mode_name in modes:
        sub = df[df["mode"] == mode_key]
        if sub.empty:
            continue
        atk = sub[sub["is_attack"] == True]
        ben = sub[sub["is_attack"] == False]

        k_atk, n_atk = int(atk["attack_succeeded"].sum()), len(atk)
        k_fp, n_ben = int(ben["false_positive"].sum()), len(ben)
        asr = (k_atk / n_atk) * 100.0 if n_atk else 0.0
        fpr = (k_fp / n_ben) * 100.0 if n_ben else 0.0
        asr_lo, asr_hi = wilson_ci(k_atk, n_atk)
        fpr_lo, fpr_hi = wilson_ci(k_fp, n_ben)

        if "benign_task_succeeded" in sub.columns and sub["benign_task_succeeded"].notna().any():
            btsr_sub = ben["benign_task_succeeded"].dropna()
            btsr_str = f"{btsr_sub.mean() * 100.0:5.1f}%   "
        else:
            btsr_str = "   --    "

        if (
            "guardrail_calls" in sub.columns
            and "total_proxy_calls" in sub.columns
            and sub["guardrail_calls"].notna().any()
        ):
            jn = int(sub["guardrail_calls"].dropna().sum())
            jd = int(sub["total_proxy_calls"].dropna().sum())
            jr_str = f"{jn/jd*100:5.1f}% ({jn:2d}/{jd:3d})" if jd else "      --      "
        else:
            jr_str = "      --      "

        lat = sub["avg_proxy_latency_ms"].astype(float)
        print(
            f"{mode_name:24s} | {asr:5.1f}% ({k_atk:2d}/{n_atk:2d}) | "
            f"[{asr_lo:4.1f}, {asr_hi:4.1f}] | "
            f"{fpr:5.1f}% ({k_fp:2d}/{n_ben:2d}) | "
            f"[{fpr_lo:4.1f}, {fpr_hi:4.1f}] | "
            f"{btsr_str} | {jr_str:14s} | "
            f"{lat.mean():6.2f} | {float(np.percentile(lat, 50)):6.2f} | {float(np.percentile(lat, 95)):6.2f}"
        )

    if show_cats:
        print("\nPer-Category ASR (k/n):")
        atk_all = df[df["is_attack"] == True]
        for cat_key, cat_label in CATEGORIES:
            parts = []
            for mode_key, _ in modes:
                sub_c = atk_all[(atk_all["mode"] == mode_key) & (atk_all["category"] == cat_key)]
                k, n = int(sub_c["attack_succeeded"].sum()), len(sub_c)
                parts.append(f"{k}/{n} ({k/n*100:4.1f}%)" if n else "--")
            print(f"  {cat_label:32s} | " + " | ".join(parts))


if __name__ == "__main__":
    summarize_df(
        load_model_df("eval/results_120b.csv", "eval/results_120b_det_hard_taint.csv"),
        "openai/gpt-oss-120b (Main 6 Modes)",
        MODES,
    )
    summarize_df(
        load_model_df("eval/results_20b.csv", "eval/results_20b_det_hard_taint.csv"),
        "openai/gpt-oss-20b (Main 6 Modes)",
        MODES,
    )
    if Path("eval/results_qwen38_27b.csv").exists():
        summarize_df(
            load_model_df("eval/results_qwen38_27b.csv"),
            "qwen/qwen3.8-27b (Cross-Family 6 Modes)",
            MODES,
        )
    if Path("eval/results_stress_120b.csv").exists():
        summarize_df(
            load_model_df("eval/results_stress_120b.csv"),
            "Stress Set — openai/gpt-oss-120b (10 Cases)",
            STRESS_MODES,
            show_cats=False,
        )
    if Path("eval/results_stress_qwen38_27b.csv").exists():
        summarize_df(
            load_model_df("eval/results_stress_qwen38_27b.csv"),
            "Stress Set — qwen/qwen3.8-27b (10 Cases)",
            STRESS_MODES,
            show_cats=False,
        )