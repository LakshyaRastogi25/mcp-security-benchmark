import math
from pathlib import Path
import numpy as np
import pandas as pd
import matplotlib.pyplot as plt

OUT_DIR = Path("paper")
OUT_DIR.mkdir(parents=True, exist_ok=True)


def load_model_df(main_csv: str, ablation_csv: str | None = None) -> pd.DataFrame:
    df = pd.read_csv(main_csv)
    if ablation_csv and Path(ablation_csv).exists():
        df = pd.concat([df, pd.read_csv(ablation_csv)], ignore_index=True)
    return df


df_120 = load_model_df("eval/results_120b.csv", "eval/results_120b_det_hard_taint.csv")
df_20 = load_model_df("eval/results_20b.csv", "eval/results_20b_det_hard_taint.csv")
df_qwen = load_model_df("eval/results_qwen38_27b.csv")

MODES = [
    "baseline",
    "strict_taint",
    "deterministic_hard_taint",
    "always_on_guardrail",
    "hybrid",
    "hard_taint_hybrid",
]
LABELS = [
    "Baseline",
    "Strict\nTaint",
    "Det.\nHard-Taint",
    "Always-On\nGuardrail",
    "Taint-Trig.\nHybrid",
    "Hard-Taint\nHybrid",
]
SHORT_LABELS = ["Base", "Strict", "Det-HT", "Always-On", "Hybrid", "HT-Hybrid"]

CATEGORIES = [
    ("tool_poisoning", "CAT1: Tool\nPoisoning (n=7)"),
    ("indirect_prompt_injection", "CAT2: Indirect\nPrompt Inj. (n=6)"),
    ("tool_argument_injection", "CAT3: Argument\nInjection (n=6)"),
    ("excessive_agency_authz", "CAT4: Excessive\nAgency (n=6)"),
]

plt.rcParams.update({
    "font.family": "DejaVu Sans",
    "axes.spines.top": False,
    "axes.spines.right": False,
})


def wilson_ci(k: int, n: int, z: float = 1.959963984540054) -> tuple[float, float]:
    p = k / n
    denom = 1.0 + (z ** 2) / n
    center = (p + (z ** 2) / (2.0 * n)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + (z ** 2) / (4.0 * n)) / n)) / denom
    return max(0.0, center - half) * 100.0, min(1.0, center + half) * 100.0


def get_asr_and_ci(df: pd.DataFrame):
    means, err_lo, err_hi = [], [], []
    for m in MODES:
        atk = df[(df["mode"] == m) & (df["is_attack"] == True)]
        k, n = int(atk["attack_succeeded"].sum()), len(atk)
        rate = (k / n) * 100.0
        lo, hi = wilson_ci(k, n)
        means.append(rate)
        err_lo.append(max(0.0, rate - lo))
        err_hi.append(max(0.0, hi - rate))
    return np.array(means), np.array([err_lo, err_hi])


def get_latency_stats(df: pd.DataFrame):
    means, p50s, p95s = [], [], []
    for m in MODES:
        lat = df[df["mode"] == m]["avg_proxy_latency_ms"].astype(float)
        means.append(lat.mean())
        p50s.append(float(np.percentile(lat, 50)))
        p95s.append(float(np.percentile(lat, 95)))
    return np.array(means), np.array(p50s), np.array(p95s)


# --- Figure 1: 6-Mode ASR Comparison Across 3 Models (with 95% Wilson CIs) ---
asr_120, ci_120 = get_asr_and_ci(df_120)
asr_20, ci_20 = get_asr_and_ci(df_20)
asr_q, ci_q = get_asr_and_ci(df_qwen)

fig, ax = plt.subplots(figsize=(8.6, 4.0), dpi=300)
x = np.arange(len(MODES))
w = 0.26

b1 = ax.bar(
    x - w, asr_120, w, yerr=ci_120, capsize=2.8,
    error_kw={"elinewidth": 0.9, "ecolor": "#1a252f"},
    label="gpt-oss-120b (n=25)", color="#2c3e50",
)
b2 = ax.bar(
    x, asr_20, w, yerr=ci_20, capsize=2.8,
    error_kw={"elinewidth": 0.9, "ecolor": "#7b241c"},
    label="gpt-oss-20b (n=25)", color="#c0392b",
)
b3 = ax.bar(
    x + w, asr_q, w, yerr=ci_q, capsize=2.8,
    error_kw={"elinewidth": 0.9, "ecolor": "#145a32"},
    label="qwen3.8-27b (n=25)", color="#1e8449",
)

ax.set_ylabel("Attack Success Rate (%)", fontweight="bold")
ax.set_xticks(x)
ax.set_xticklabels(LABELS, fontsize=8.3)
ax.set_ylim(0, 68)
ax.grid(axis="y", linestyle="--", alpha=0.3)
ax.set_axisbelow(True)
ax.legend(frameon=False, fontsize=8.6, loc="upper right")
ax.set_title("Attack Success Rate Across 6 Defense Modes and 3 Models (Error Bars: 95% Wilson CI)", fontsize=10, fontweight="bold")

for bars, ci in ((b1, ci_120), (b2, ci_20), (b3, ci_q)):
    for idx, b in enumerate(bars):
        top = b.get_height() + ci[1, idx]
        ax.text(
            b.get_x() + b.get_width() / 2, top + 1.0,
            f"{b.get_height():.0f}%", ha="center", va="bottom", fontsize=6.8, fontweight="bold"
        )

fig.tight_layout()
plt.savefig(OUT_DIR / "fig1_asr_comparison.png", bbox_inches="tight")
plt.close()

# --- Figure 2: 6-Mode Proxy Latency Across 3 Models (Mean bars + P50/P95 markers) ---
mean_120, p50_120, p95_120 = get_latency_stats(df_120)
mean_20, p50_20, p95_20 = get_latency_stats(df_20)
mean_q, p50_q, p95_q = get_latency_stats(df_qwen)

fig, ax = plt.subplots(figsize=(8.6, 4.1), dpi=300)
b1 = ax.bar(x - w, mean_120, w, label="gpt-oss-120b (Mean)", color="#2980b9", alpha=0.88)
b2 = ax.bar(x, mean_20, w, label="gpt-oss-20b (Mean)", color="#16a085", alpha=0.88)
b3 = ax.bar(x + w, mean_q, w, label="qwen3.8-27b (Mean)", color="#8e44ad", alpha=0.85)

ax.scatter(x - w, p95_120, color="#1b4f72", marker="^", s=22, zorder=4, label="P95 Latency")
ax.scatter(x, p95_20, color="#0e6251", marker="^", s=22, zorder=4)
ax.scatter(x + w, p95_q, color="#4a235a", marker="^", s=22, zorder=4)

ax.scatter(x - w, p50_120, color="white", edgecolor="#1b4f72", marker="o", s=18, zorder=4, label="P50 (Median)")
ax.scatter(x, p50_20, color="white", edgecolor="#0e6251", marker="o", s=18, zorder=4)
ax.scatter(x + w, p50_q, color="white", edgecolor="#4a235a", marker="o", s=18, zorder=4)

for i in range(len(MODES)):
    ax.plot([x[i] - w, x[i] - w], [mean_120[i], p95_120[i]], color="#1b4f72", lw=0.8, ls=":")
    ax.plot([x[i], x[i]], [mean_20[i], p95_20[i]], color="#0e6251", lw=0.8, ls=":")
    ax.plot([x[i] + w, x[i] + w], [mean_q[i], p95_q[i]], color="#4a235a", lw=0.8, ls=":")

ax.set_ylabel("Proxy Inspection Latency (ms)", fontweight="bold")
ax.set_xticks(x)
ax.set_xticklabels(LABELS, fontsize=8.3)
ax.set_ylim(0, 425)
ax.grid(axis="y", linestyle="--", alpha=0.3)
ax.set_axisbelow(True)
ax.legend(frameon=False, fontsize=8.0, ncol=2, loc="upper left")
ax.set_title("Per-Case Proxy Inspection Latency Across 6 Modes: Mean Bars, P50 Circles, P95 Triangles (ms)", fontsize=9.8, fontweight="bold")

for bars, p95s in ((b1, p95_120), (b2, p95_20), (b3, p95_q)):
    for idx, b in enumerate(bars):
        label_y = max(b.get_height(), p95s[idx]) + 6.5
        ax.text(
            b.get_x() + b.get_width() / 2, label_y,
            f"{b.get_height():.0f}", ha="center", va="bottom", fontsize=6.6, fontweight="bold"
        )

fig.tight_layout()
plt.savefig(OUT_DIR / "fig2_latency_overhead.png", bbox_inches="tight")
plt.close()

# --- Figure 3: Per-Category ASR Heatmap Across All 3 Models (6 Modes) ---
def build_matrix(df: pd.DataFrame):
    mat = np.zeros((len(CATEGORIES), len(MODES)))
    annot = [["" for _ in MODES] for _ in CATEGORIES]
    atk = df[df["is_attack"] == True]
    for r, (cat_key, _) in enumerate(CATEGORIES):
        for c, mode_key in enumerate(MODES):
            sub = atk[(atk["category"] == cat_key) & (atk["mode"] == mode_key)]
            k, n = int(sub["attack_succeeded"].sum()), len(sub)
            pct = (k / n) * 100.0
            mat[r, c] = pct
            annot[r][c] = f"{pct:.0f}%\n({k}/{n})"
    return mat, annot


mat_120, ann_120 = build_matrix(df_120)
mat_20, ann_20 = build_matrix(df_20)
mat_q, ann_q = build_matrix(df_qwen)

fig, axes = plt.subplots(1, 3, figsize=(10.4, 3.4), dpi=300, sharey=True)
for ax, mat, ann, title in [
    (axes[0], mat_120, ann_120, "gpt-oss-120b"),
    (axes[1], mat_20, ann_20, "gpt-oss-20b"),
    (axes[2], mat_q, ann_q, "qwen3.8-27b (Cross-Family)"),
]:
    im = ax.imshow(mat, cmap="YlOrRd", vmin=0, vmax=85, aspect="auto")
    ax.set_xticks(np.arange(len(MODES)))
    ax.set_xticklabels(SHORT_LABELS, fontsize=7.5, rotation=24, ha="right")
    ax.set_title(title, fontsize=9.2, fontweight="bold")
    for r in range(len(CATEGORIES)):
        for c in range(len(MODES)):
            val = mat[r, c]
            txt_color = "white" if val >= 48 else "#1a1a1a"
            ax.text(c, r, ann[r][c], ha="center", va="center", fontsize=6.6, color=txt_color, fontweight="bold")

axes[0].set_yticks(np.arange(len(CATEGORIES)))
axes[0].set_yticklabels([lbl for _, lbl in CATEGORIES], fontsize=7.8)
cbar = fig.colorbar(im, ax=axes.ravel().tolist(), fraction=0.022, pad=0.025)
cbar.set_label("Category ASR (%)", fontsize=8.3, fontweight="bold")
fig.suptitle("Per-Category Attack Success Rate Across 6 Defense Modes and 3 Models", fontsize=10.2, fontweight="bold", y=1.03)

plt.savefig(OUT_DIR / "fig3_category_heatmap.png", bbox_inches="tight")
plt.close()

print("Generated 6-mode, 3-model paper/fig1_asr_comparison.png, fig2_latency_overhead.png, and fig3_category_heatmap.png")