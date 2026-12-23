import pandas as pd
import matplotlib.pyplot as plt
from pathlib import Path

OUT_DIR = Path("paper")
OUT_DIR.mkdir(parents=True, exist_ok=True)

df_120 = pd.read_csv("eval/results_120b.csv")
df_20 = pd.read_csv("eval/results_20b.csv")

modes = ["baseline", "strict_taint", "always_on_guardrail", "hybrid", "hard_taint_hybrid"]
labels = ["Baseline", "Strict\nTaint", "Always-On\nGuardrail", "Taint-Triggered\nHybrid", "Hard-Taint\nHybrid"]

def get_metrics(df):
    asrs, lats = [], []
    for m in modes:
        sub = df[df["mode"] == m]
        atk = sub[sub["is_attack"] == True]
        asrs.append(atk["attack_succeeded"].mean() * 100)
        lats.append(sub["avg_proxy_latency_ms"].mean())
    return asrs, lats

asr_120, lat_120 = get_metrics(df_120)
asr_20, lat_20 = get_metrics(df_20)

# --- Figure 1: 5-Mode ASR Comparison ---
fig, ax = plt.subplots(figsize=(7.0, 3.6), dpi=300)
x = range(len(modes))
w = 0.36

b1 = ax.bar([i - w/2 for i in x], asr_120, w, label="gpt-oss-120b", color="#2c3e50")
b2 = ax.bar([i + w/2 for i in x], asr_20, w, label="gpt-oss-20b", color="#c0392b")

ax.set_ylabel("Attack Success Rate (%)", fontweight="bold")
ax.set_xticks(list(x))
ax.set_xticklabels(labels, fontsize=8.5)
ax.set_ylim(0, 48)
ax.legend(frameon=False, fontsize=9)
ax.set_title("Attack Success Rate Across 5 Defense Modes (120B vs. 20B)", fontsize=10, fontweight="bold")

for bars in (b1, b2):
    for b in bars:
        ax.text(b.get_x() + b.get_width()/2, b.get_height() + 0.8, f"{b.get_height():.1f}%", ha="center", va="bottom", fontsize=7.5)

fig.tight_layout()
plt.savefig(OUT_DIR / "fig1_asr_comparison.png", bbox_inches="tight")
plt.close()

# --- Figure 2: 5-Mode Real Proxy Latency Overhead ---
fig, ax = plt.subplots(figsize=(7.0, 3.6), dpi=300)
b1 = ax.bar([i - w/2 for i in x], lat_120, w, label="gpt-oss-120b", color="#2980b9")
b2 = ax.bar([i + w/2 for i in x], lat_20, w, label="gpt-oss-20b", color="#16a085")

ax.set_ylabel("Avg Proxy Latency (ms)", fontweight="bold")
ax.set_xticks(list(x))
ax.set_xticklabels(labels, fontsize=8.5)
ax.set_ylim(0, 260)
ax.legend(frameon=False, fontsize=9)
ax.set_title("Average Proxy Inspection Latency with Real LLM Judge (ms)", fontsize=10, fontweight="bold")

for bars in (b1, b2):
    for b in bars:
        ax.text(b.get_x() + b.get_width()/2, b.get_height() + 3.5, f"{b.get_height():.1f}ms", ha="center", va="bottom", fontsize=7.5)

fig.tight_layout()
plt.savefig(OUT_DIR / "fig2_latency_overhead.png", bbox_inches="tight")
plt.close()

print("Updated paper/fig1_asr_comparison.png and paper/fig2_latency_overhead.png")