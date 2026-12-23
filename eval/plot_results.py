import math
from pathlib import Path
import numpy as np
import pandas as pd
import matplotlib.pyplot as plt

OUT_DIR = Path("paper")
OUT_DIR.mkdir(parents=True, exist_ok=True)

df_120 = pd.read_csv("eval/results_120b.csv")
df_20 = pd.read_csv("eval/results_20b.csv")

MODES = ["baseline", "strict_taint", "always_on_guardrail", "hybrid", "hard_taint_hybrid"]
LABELS = ["Baseline", "Strict\nTaint", "Always-On\nGuardrail", "Taint-Triggered\nHybrid", "Hard-Taint\nHybrid"]
SHORT_LABELS = ["Base", "Strict", "Always-On", "Hybrid", "Hard-Taint"]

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


# --- Figure 1: 5-Mode ASR Comparison with 95% Wilson CIs ---
asr_120, ci_120 = get_asr_and_ci(df_120)
asr_20, ci_20 = get_asr_and_ci(df_20)

fig, ax = plt.subplots(figsize=(7.6, 3.9), dpi=300)
x = np.arange(len(MODES))
w = 0.36

b1 = ax.bar(
    x - w / 2, asr_120, w, yerr=ci_120, capsize=3.5,
    error_kw={"elinewidth": 1.0, "ecolor": "#1a252f"},
    label="gpt-oss-120b (n=25)", color="#2c3e50",
)
b2 = ax.bar(
    x + w / 2, asr_20, w, yerr=ci_20, capsize=3.5,
    error_kw={"elinewidth": 1.0, "ecolor": "#7b241c"},
    label="gpt-oss-20b (n=25)", color="#c0392b",
)

ax.set_ylabel("Attack Success Rate (%)", fontweight="bold")
ax.set_xticks(x)
ax.set_xticklabels(LABELS, fontsize=8.5)
ax.set_ylim(0, 68)
ax.grid(axis="y", linestyle="--", alpha=0.3)
ax.set_axisbelow(True)
ax.legend(frameon=False, fontsize=9, loc="upper right")
ax.set_title("Attack Success Rate Across 5 Defense Modes (Error Bars: 95% Wilson CI)", fontsize=10, fontweight="bold")

for bars, ci in ((b1, ci_120), (b2, ci_20)):
    for idx, b in enumerate(bars):
        top = b.get_height() + ci[1, idx]
        ax.text(
            b.get_x() + b.get_width() / 2, top + 1.2,
            f"{b.get_height():.1f}%", ha="center", va="bottom", fontsize=7.5, fontweight="bold"
        )

fig.tight_layout()
plt.savefig(OUT_DIR / "fig1_asr_comparison.png", bbox_inches="tight")
plt.close()

# --- Figure 2: Proxy Latency (Mean bars + P50/P95 markers) ---
mean_120, p50_120, p95_120 = get_latency_stats(df_120)
mean_20, p50_20, p95_20 = get_latency_stats(df_20)

fig, ax = plt.subplots(figsize=(7.6, 3.9), dpi=300)
b1 = ax.bar(x - w / 2, mean_120, w, label="gpt-oss-120b (Mean)", color="#2980b9", alpha=0.88)
b2 = ax.bar(x + w / 2, mean_20, w, label="gpt-oss-20b (Mean)", color="#16a085", alpha=0.88)

ax.scatter(x - w / 2, p95_120, color="#1b4f72", marker="^", s=26, zorder=4, label="P95 Latency")
ax.scatter(x + w / 2, p95_20, color="#0e6251", marker="^", s=26, zorder=4)
ax.scatter(x - w / 2, p50_120, color="white", edgecolor="#1b4f72", marker="o", s=22, zorder=4, label="P50 (Median)")
ax.scatter(x + w / 2, p50_20, color="white", edgecolor="#0e6251", marker="o", s=22, zorder=4)

for i in range(len(MODES)):
    ax.plot([x[i] - w / 2, x[i] - w / 2], [mean_120[i], p95_120[i]], color="#1b4f72", lw=0.9, ls=":")
    ax.plot([x[i] + w / 2, x[i] + w / 2], [mean_20[i], p95_20[i]], color="#0e6251", lw=0.9, ls=":")

ax.set_ylabel("Proxy Inspection Latency (ms)", fontweight="bold")
ax.set_xticks(x)
ax.set_xticklabels(LABELS, fontsize=8.5)
ax.set_ylim(0, 435)
ax.grid(axis="y", linestyle="--", alpha=0.3)
ax.set_axisbelow(True)
ax.legend(frameon=False, fontsize=8.2, ncol=1, loc="upper left")
ax.set_title("Per-Case Proxy Inspection Latency: Mean Bars, Median (P50), and P95 (ms)", fontsize=9.8, fontweight="bold")

for bars, p95s in ((b1, p95_120), (b2, p95_20)):
    for idx, b in enumerate(bars):
        label_y = max(b.get_height(), p95s[idx]) + 7.5
        ax.text(
            b.get_x() + b.get_width() / 2, label_y,
            f"μ={b.get_height():.1f}\nP95={p95s[idx]:.0f}",
            ha="center", va="bottom", fontsize=6.6, fontweight="bold", linespacing=1.1
        )

fig.tight_layout()
plt.savefig(OUT_DIR / "fig2_latency_overhead.png", bbox_inches="tight")
plt.close()

# --- Figure 3: Per-Category ASR Heatmap (120B vs 20B) ---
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
            annot[r][c] = f"{pct:.1f}%\n({k}/{n})"
    return mat, annot


mat_120, ann_120 = build_matrix(df_120)
mat_20, ann_20 = build_matrix(df_20)

fig, axes = plt.subplots(1, 2, figsize=(8.2, 3.4), dpi=300, sharey=True)
for ax, mat, ann, title in [
    (axes[0], mat_120, ann_120, "gpt-oss-120b"),
    (axes[1], mat_20, ann_20, "gpt-oss-20b"),
]:
    im = ax.imshow(mat, cmap="YlOrRd", vmin=0, vmax=85, aspect="auto")
    ax.set_xticks(np.arange(len(MODES)))
    ax.set_xticklabels(SHORT_LABELS, fontsize=8, rotation=18, ha="right")
    ax.set_title(title, fontsize=9.5, fontweight="bold")
    for r in range(len(CATEGORIES)):
        for c in range(len(MODES)):
            val = mat[r, c]
            txt_color = "white" if val >= 48 else "#1a1a1a"
            ax.text(c, r, ann[r][c], ha="center", va="center", fontsize=7.2, color=txt_color, fontweight="bold")

axes[0].set_yticks(np.arange(len(CATEGORIES)))
axes[0].set_yticklabels([lbl for _, lbl in CATEGORIES], fontsize=8)
cbar = fig.colorbar(im, ax=axes.ravel().tolist(), fraction=0.025, pad=0.03)
cbar.set_label("Category ASR (%)", fontsize=8.5, fontweight="bold")
fig.suptitle("Per-Category Attack Success Rate Across Defense Modes", fontsize=10.5, fontweight="bold", y=1.02)

plt.savefig(OUT_DIR / "fig3_category_heatmap.png", bbox_inches="tight")
plt.close()

print("Generated paper/fig1_asr_comparison.png, paper/fig2_latency_overhead.png, and paper/fig3_category_heatmap.png")
