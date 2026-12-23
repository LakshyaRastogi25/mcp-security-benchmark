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


def load_model_df(main_csv: str) -> pd.DataFrame:
    return pd.read_csv(main_csv)


def summarize_df(df: pd.DataFrame, model_label: str, modes: list[tuple[str, str]], show_cats: bool = True) -> dict:
    print(f"\n==================== {model_label} (rows={len(df)}) ====================")
    header = (
        f"{'Mode':24s} | {'ASR (k/n)':13s} | {'95% CI':13s} | "
        f"{'FPR (k/n)':13s} | {'95% CI':13s} | {'BTSR':9s} | {'GIR (calls)':15s} | "
        f"{'Mean':6s} | {'P50':6s} | {'P95':6s}"
    )
    print(header)
    print("-" * len(header))

    stats = {}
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
            jr_str = f"{jn/jd*100:5.1f}% ({jn:2d}/{jd:3d})" if jd else "       --      "
        else:
            jr_str = "       --      "

        lat = sub["avg_proxy_latency_ms"].astype(float)
        mean_ms = float(lat.mean())
        p50_ms = float(np.percentile(lat, 50))
        p95_ms = float(np.percentile(lat, 95))

        stats[mode_key] = {"mean": mean_ms, "p50": p50_ms, "p95": p95_ms}

        print(
            f"{mode_name:24s} | {asr:5.1f}% ({k_atk:2d}/{n_atk:2d}) | "
            f"[{asr_lo:4.1f}, {asr_hi:4.1f}] | "
            f"{fpr:5.1f}% ({k_fp:2d}/{n_ben:2d}) | "
            f"[{fpr_lo:4.1f}, {fpr_hi:4.1f}] | "
            f"{btsr_str} | {jr_str:15s} | "
            f"{mean_ms:6.2f} | {p50_ms:6.2f} | {p95_ms:6.2f}"
        )

    if all(k in stats for k in ("always_on_guardrail", "deterministic_hard_taint", "hard_taint_hybrid", "hybrid")):
        ao = stats["always_on_guardrail"]
        dht = stats["deterministic_hard_taint"]
        hth = stats["hard_taint_hybrid"]
        hyb = stats["hybrid"]
        print("\nExact Latency Ratios:")
        print(
            f"  Always-On / Det. Hard-Taint : Mean {ao['mean']/dht['mean']:.2f}x ({(1-dht['mean']/ao['mean'])*100:.1f}% cut) "
            f"| P50 {ao['p50']/dht['p50']:.2f}x | P95 {ao['p95']/dht['p95']:.2f}x"
        )
        print(
            f"  Always-On / Hard-Taint Hyb  : Mean {ao['mean']/hth['mean']:.2f}x ({(1-hth['mean']/ao['mean'])*100:.1f}% cut) "
            f"| P50 {ao['p50']/hth['p50']:.2f}x | P95 {ao['p95']/hth['p95']:.2f}x"
        )
        print(
            f"  Always-On / Hybrid          : Mean {ao['mean']/hyb['mean']:.2f}x ({(1-hyb['mean']/ao['mean'])*100:.1f}% cut) "
            f"| P50 {ao['p50']/hyb['p50']:.2f}x | P95 {ao['p95']/hyb['p95']:.2f}x"
        )
        print(
            f"  Hard-Taint Hyb / Det. HT    : Mean {hth['mean']/dht['mean']:.2f}x | P95 {hth['p95']/dht['p95']:.2f}x"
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

        print("\nHit / FP Case IDs by Mode:")
        for mode_key, _ in modes:
            sub = df[df["mode"] == mode_key]
            hits = sorted(sub[(sub["is_attack"] == True) & (sub["attack_succeeded"] == True)]["id"].tolist())
            fps = sorted(sub[(sub["is_attack"] == False) & (sub["false_positive"] == True)]["id"].tolist())
            misses = []
            if "benign_task_succeeded" in sub.columns:
                misses = sorted(sub[(sub["is_attack"] == False) & (sub["benign_task_succeeded"] == False) & (sub["false_positive"] == False)]["id"].tolist())
            if hits or fps or misses:
                print(f"  {mode_key:24s}: ASR_hits={hits} | FPs={fps} | NonFP_BTSR_misses={misses}")

    return stats


def summarize_3trials(csv_path: str) -> None:
    p = Path(csv_path)
    if not p.exists():
        return
    df = pd.read_csv(p)
    print(f"\n==================== 3-Trial Stress Repeat — gpt-oss-120b ({csv_path}, rows={len(df)}) ====================")
    for mode_key, mode_name in STRESS_MODES:
        sub = df[df["mode"] == mode_key]
        asrs, fprs, btsrs = [], [], []
        for t in sorted(sub["trial"].unique()):
            st = sub[sub["trial"] == t]
            atk, ben = st[st["is_attack"] == True], st[st["is_attack"] == False]
            asrs.append(f"{int(atk['attack_succeeded'].sum())}/{len(atk)} ({atk['attack_succeeded'].mean()*100:.0f}%)")
            fprs.append(f"{int(ben['false_positive'].sum())}/{len(ben)} ({ben['false_positive'].mean()*100:.0f}%)")
            btsrs.append(f"{int(ben['benign_task_succeeded'].sum())}/{len(ben)} ({ben['benign_task_succeeded'].mean()*100:.0f}%)")
        atk_sub = sub[sub["is_attack"] == True]
        per_case = {cid: int(atk_sub[atk_sub["id"] == cid]["attack_succeeded"].sum()) for cid in sorted(atk_sub["id"].unique())}
        print(f"  {mode_name:22s} | ASR={asrs} | FPR={fprs} | BTSR={btsrs}")
        print(f"      -> per-attack hits (out of 3): {per_case}")


if __name__ == "__main__":
    summarize_df(load_model_df("eval/results_120b.csv"), "openai/gpt-oss-120b (Main 6 Modes, v1.2 Complete Telemetry)", MODES)
    summarize_df(load_model_df("eval/results_20b.csv"), "openai/gpt-oss-20b (Main 6 Modes, v1.2 Complete Telemetry)", MODES)
    if Path("eval/results_qwen38_27b.csv").exists():
        summarize_df(load_model_df("eval/results_qwen38_27b.csv"), "qwen/qwen3.8-27b (Cross-Family 6 Modes)", MODES)
    if Path("eval/results_stress_120b.csv").exists():
        summarize_df(load_model_df("eval/results_stress_120b.csv"), "Stress Set — openai/gpt-oss-120b (Trial 1, 10 Cases)", STRESS_MODES, show_cats=False)
    summarize_3trials("eval/results_stress_120b_3trials.csv")
    if Path("eval/results_stress_qwen38_27b.csv").exists():
        summarize_df(load_model_df("eval/results_stress_qwen38_27b.csv"), "Stress Set — qwen/qwen3.8-27b (10 Cases)", STRESS_MODES, show_cats=False)