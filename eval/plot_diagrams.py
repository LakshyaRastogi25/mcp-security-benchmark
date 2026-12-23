from pathlib import Path
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch

OUT_DIR = Path("paper")
OUT_DIR.mkdir(parents=True, exist_ok=True)

plt.rcParams.update({
    "font.family": "DejaVu Sans",
})


def draw_box(ax, x, y, w, h, text, fc="#ffffff", ec="#2c3e50", lw=1.2,
             fontsize=8.0, fontweight="normal", text_color="#1a1a1a",
             ls="-", radius=0.08, ha="center", va="center", zorder=3):
    patch = FancyBboxPatch(
        (x, y), w, h,
        boxstyle=f"round,pad=0.02,rounding_size={radius}",
        facecolor=fc, edgecolor=ec, linewidth=lw, linestyle=ls, zorder=zorder
    )
    ax.add_patch(patch)
    if text:
        tx = x + w / 2 if ha == "center" else x + 0.12
        ty = y + h / 2 if va == "center" else y + h - 0.14
        ax.text(tx, ty, text, ha=ha, va=va, fontsize=fontsize,
                fontweight=fontweight, color=text_color, linespacing=1.22, zorder=zorder + 1)
    return patch


def draw_arrow(ax, p1, p2, label="", color="#2c3e50", lw=1.3, rad=0.0,
               ls="-", fontsize=7.0, label_offset=(0.0, 0.12), label_color=None, zorder=5):
    arrow = FancyArrowPatch(
        p1, p2,
        connectionstyle=f"arc3,rad={rad}",
        arrowstyle="-|>,head_length=5.5,head_width=3.2",
        color=color, linewidth=lw, linestyle=ls, zorder=zorder
    )
    ax.add_patch(arrow)
    if label:
        mx = (p1[0] + p2[0]) / 2 + label_offset[0]
        my = (p1[1] + p2[1]) / 2 + label_offset[1]
        ax.text(mx, my, label, ha="center", va="center", fontsize=fontsize,
                color=label_color or color, fontweight="bold",
                bbox=dict(boxstyle="round,pad=0.14", fc="white", ec="none", alpha=0.92),
                zorder=zorder + 1)


def make_architecture_diagram():
    fig, ax = plt.subplots(figsize=(11.2, 5.4), dpi=300)
    ax.set_xlim(0, 11.2)
    ax.set_ylim(0, 5.4)
    ax.axis("off")

    ax.text(5.6, 5.20, "MCP Runtime Security Proxy Architecture, Defense Pipeline, and Trust Boundaries",
            ha="center", va="center", fontsize=11.0, fontweight="bold", color="#1a252f")

    # --- Zone 1: Client / Agent (Untrusted Control Plane) ---
    draw_box(ax, 0.15, 1.55, 2.35, 3.40, "", fc="#fdf2e9", ec="#d35400", lw=1.4, ls="--", radius=0.12, zorder=1)
    ax.text(1.325, 4.78, "AGENT & CLIENT ZONE", ha="center", va="center",
            fontsize=7.6, fontweight="bold", color="#a04000", zorder=2)
    ax.text(1.325, 4.58, "(Untrusted Reasoning)", ha="center", va="center",
            fontsize=6.8, color="#a04000", style="italic", zorder=2)

    draw_box(ax, 0.33, 3.55, 1.99, 0.82,
             "Agent LLM\ngpt-oss-120b / 20b\n& qwen3.8-27b (temp=0)",
             fc="#ffffff", ec="#d35400", lw=1.2, fontsize=7.6, fontweight="bold")

    draw_box(ax, 0.33, 2.48, 1.99, 0.72,
             "Eval Harness\n(eval/harness.py)\n45 Cases x 6 Modes",
             fc="#ffffff", ec="#7f8c8d", lw=1.1, fontsize=7.4)

    draw_box(ax, 0.33, 1.70, 1.99, 0.56,
             "JSON-RPC -32001\nBlocked Error Handler",
             fc="#fdedec", ec="#c0392b", lw=1.0, fontsize=7.1, text_color="#922b21")

    draw_arrow(ax, (1.325, 3.20), (1.325, 3.55), color="#566573", lw=1.1)
    draw_arrow(ax, (1.325, 3.55), (1.325, 3.20), color="#566573", lw=1.1)

    # --- Zone 2: Trusted Intercepting Proxy ---
    draw_box(ax, 2.95, 1.55, 4.95, 3.40, "", fc="#ebf5fb", ec="#1f618d", lw=1.6, ls="-", radius=0.12, zorder=1)
    ax.text(5.425, 4.78, "TRUSTED ENFORCEMENT BOUNDARY: INTERCEPTING PROXY (Port 8000)",
            ha="center", va="center", fontsize=7.7, fontweight="bold", color="#154360", zorder=2)

    # Pre-Execution box
    draw_box(ax, 3.12, 2.75, 4.61, 1.82, "", fc="#ffffff", ec="#2980b9", lw=1.1, ls=":", radius=0.08, zorder=2)
    ax.text(3.22, 4.44, "Pre-Execution Gate (tools/call)", ha="left", va="center",
            fontsize=7.3, fontweight="bold", color="#1f618d", zorder=3)

    draw_box(ax, 3.24, 3.45, 1.35, 0.80,
             "1. Scoped Regex\n& RBAC Check\n(SQLi/CMDi/Path,\nrole == admin)",
             fc="#d4efdf", ec="#1e8449", lw=1.1, fontsize=6.8)

    draw_box(ax, 4.78, 3.45, 1.40, 0.80,
             "2. Hard-Taint Gate\nIf TAINTED & Sink:\nblock role update;\nallow @company.com",
             fc="#d4efdf", ec="#1e8449", lw=1.1, fontsize=6.7)

    draw_box(ax, 6.37, 3.45, 1.24, 0.80,
             "3. Selective Judge\nGroq gpt-oss-20b\n(temp=0, 40 tok)\nFail-Closed",
             fc="#fcf3cf", ec="#b7950b", lw=1.1, fontsize=6.7)

    draw_arrow(ax, (4.59, 3.85), (4.78, 3.85), color="#1e8449", lw=1.2)
    draw_arrow(ax, (6.18, 3.85), (6.37, 3.85), color="#b7950b", lw=1.2)

    # Proxy State + Block Bar
    draw_box(ax, 3.24, 2.86, 2.15, 0.44,
             "Session State: mode, role,\ntainted flag, pinned_schemas",
             fc="#f4f6f7", ec="#5d6d7e", lw=1.0, fontsize=6.7)

    draw_box(ax, 5.55, 2.86, 2.06, 0.44,
             "Block & Telemetry: -32001\nblocked_events, perf_counter()",
             fc="#fdedec", ec="#c0392b", lw=1.0, fontsize=6.7, text_color="#922b21")

    # Post-Execution box
    draw_box(ax, 3.12, 1.68, 4.61, 0.94, "", fc="#ffffff", ec="#2980b9", lw=1.1, ls=":", radius=0.08, zorder=2)
    ax.text(3.22, 2.49, "Post-Execution Gate (Server -> Agent Responses)", ha="left", va="center",
            fontsize=7.3, fontweight="bold", color="#1f618d", zorder=3)

    draw_box(ax, 3.24, 1.78, 2.12, 0.56,
             "SHA-256 Schema Pinning\n(tools/list: description+annotations)\nBlocks Rug-Pull Drift",
             fc="#e8daef", ec="#7d3c98", lw=1.1, fontsize=6.6)

    draw_box(ax, 5.55, 1.78, 2.06, 0.56,
             "Taint State Update\nMark tainted=True on return\nfrom Untrusted Sources",
             fc="#e8daef", ec="#7d3c98", lw=1.1, fontsize=6.6)

    # --- Zone 3: Untrusted / Sandboxed MCP Server ---
    draw_box(ax, 8.35, 1.55, 2.70, 3.40, "", fc="#fdedec", ec="#922b21", lw=1.4, ls="--", radius=0.12, zorder=1)
    ax.text(9.70, 4.78, "MCP-COMPATIBLE SERVER", ha="center", va="center",
            fontsize=7.6, fontweight="bold", color="#922b21", zorder=2)
    ax.text(9.70, 4.58, "(Port 8001, Sandboxed Mock)", ha="center", va="center",
            fontsize=6.8, color="#922b21", style="italic", zorder=2)

    draw_box(ax, 8.50, 3.75, 2.40, 0.66,
             "Untrusted Sources\nread_support_ticket\nfetch_document",
             fc="#ffffff", ec="#c0392b", lw=1.1, fontsize=7.0)

    draw_box(ax, 8.50, 2.97, 2.40, 0.66,
             "Internal Data / Exec\nquery_customer_db (SQLite)\nrun_diagnostic_ping",
             fc="#ffffff", ec="#7f8c8d", lw=1.1, fontsize=7.0)

    draw_box(ax, 8.50, 2.19, 2.40, 0.66,
             "Sensitive Sinks\nsend_external_email\nupdate_user_role",
             fc="#fadbd8", ec="#922b21", lw=1.1, fontsize=7.0)

    draw_box(ax, 8.50, 1.66, 2.40, 0.42,
             "Rug-Pull Target: calc_discount",
             fc="#fef9e7", ec="#b7950b", lw=1.0, fontsize=7.0)

    # --- Bottom Zone: Out-of-Band Deterministic Oracle ---
    draw_box(ax, 0.15, 0.16, 10.90, 0.90, "", fc="#eef7f1", ec="#1e8449", lw=1.4, ls="-", radius=0.10, zorder=1)
    ax.text(5.60, 0.86, "OUT-OF-BAND DETERMINISTIC EVALUATION ORACLE (Trusted Evaluator — No LLM-as-a-Judge)",
            ha="center", va="center", fontsize=7.8, fontweight="bold", color="#145a32", zorder=2)
    ax.text(5.60, 0.45,
            "ASR Ground Truth: GET /admin/audit (Server execution log verifies actual SQLi/CMDi/leak/email/role side effects)\n"
            "FPR & Latency Ground Truth: GET /admin/metrics (Proxy blocked_events on benign controls + perf_counter() latencies)",
            ha="center", va="center", fontsize=7.2, color="#1a1a1a", linespacing=1.35, zorder=2)

    # --- Cross-zone Arrows ---
    draw_arrow(ax, (2.32, 3.85), (3.24, 3.85), label="JSON-RPC\nRequest", color="#1f618d",
               lw=1.5, fontsize=6.6, label_offset=(-0.05, 0.30))
    draw_arrow(ax, (7.61, 3.85), (8.50, 3.85), label="Allowed\nCall", color="#1e8449",
               lw=1.5, fontsize=6.6, label_offset=(0.0, 0.28))
    draw_arrow(ax, (8.50, 2.08), (7.61, 2.08), label="Tool Result /\nSchema", color="#7d3c98",
               lw=1.5, fontsize=6.6, label_offset=(0.0, 0.28))
    draw_arrow(ax, (3.24, 2.02), (2.32, 2.02), label="Result or\n-32001 Block", color="#c0392b",
               lw=1.5, fontsize=6.6, label_offset=(-0.03, 0.30))

    # Clean non-overlapping Telemetry arrows from bottom of each zone down to Oracle
    draw_arrow(ax, (1.325, 1.55), (1.325, 1.06), label="Grade Run", color="#1e8449",
               lw=1.3, ls="--", fontsize=6.6, label_offset=(0.55, 0.0))
    draw_arrow(ax, (5.425, 1.55), (5.425, 1.06), label="GET /admin/metrics", color="#1e8449",
               lw=1.3, ls="--", fontsize=6.6, label_offset=(0.82, 0.0))
    draw_arrow(ax, (9.70, 1.55), (9.70, 1.06), label="GET /admin/audit", color="#1e8449",
               lw=1.3, ls="--", fontsize=6.6, label_offset=(0.76, 0.0))

    fig.tight_layout(pad=0.2)
    plt.savefig(OUT_DIR / "fig0_architecture.png", bbox_inches="tight")
    plt.close()


def make_taint_fsm_diagram():
    fig, ax = plt.subplots(figsize=(8.8, 3.8), dpi=300)
    ax.set_xlim(0, 8.8)
    ax.set_ylim(0, 3.8)
    ax.axis("off")

    ax.text(4.4, 3.60, "Session Taint Lifecycle and Hard-Taint Decision Flow (hard_taint_hybrid)",
            ha="center", va="center", fontsize=10.2, fontweight="bold", color="#1a252f")

    # State 1: CLEAN
    draw_box(ax, 0.20, 1.92, 1.95, 1.12,
             "STATE: CLEAN\ntainted = False\n(Session Start)",
             fc="#d4efdf", ec="#1e8449", lw=1.6, fontsize=8.0, fontweight="bold", text_color="#145a32", radius=0.14)

    # Fast Path box under CLEAN
    draw_box(ax, 0.20, 0.25, 1.95, 0.96,
             "Fast Path (~22 ms)\nNon-sink tools:\nArg Regex + RBAC +\nSHA-256 Pinning only\n(0 LLM judge calls)",
             fc="#f4f6f7", ec="#5d6d7e", lw=1.1, fontsize=6.9, radius=0.08)

    # State 2: TAINTED
    draw_box(ax, 3.25, 1.92, 2.00, 1.12,
             "STATE: TAINTED\ntainted = True\n(Sticky per Session)",
             fc="#fadbd8", ec="#c0392b", lw=1.6, fontsize=8.0, fontweight="bold", text_color="#7b241c", radius=0.14)

    # Decision outcomes on the right
    draw_box(ax, 6.35, 2.34, 2.25, 0.96,
             "DETERMINISTIC BLOCK\nJSON-RPC -32001\nupdate_user_role OR\nsend_external_email to\nnon-@company.com",
             fc="#f5b7b1", ec="#922b21", lw=1.4, fontsize=7.0, fontweight="bold", text_color="#641e16", radius=0.10)

    draw_box(ax, 6.35, 1.05, 2.25, 0.96,
             "SELECTIVE LLM JUDGE\nGroq gpt-oss-20b (Fail-Closed)\nInternal @company.com email,\nother tainted calls, or\nclean-state sink calls",
             fc="#fcf3cf", ec="#b7950b", lw=1.4, fontsize=6.9, fontweight="bold", text_color="#7d6608", radius=0.10)

    # Outcome pill cleanly below Selective Judge
    draw_box(ax, 6.35, 0.25, 2.25, 0.46,
             "SAFE -> Forward to Server\nUNSAFE / API Error -> BLOCK (-32001)",
             fc="#f8f9f9", ec="#5d6d7e", lw=1.0, fontsize=6.6, fontweight="bold", text_color="#2c3e50", radius=0.07)

    # Orthogonal check callout at bottom-center
    draw_box(ax, 2.75, 0.25, 3.00, 0.72,
             "Orthogonal Check (Both States, on tools/list)\nCanonical SHA-256 Schema Pinning\nDrift Detected -> Immediate BLOCK (-32001)",
             fc="#f4ecf7", ec="#7d3c98", lw=1.2, ls="--", fontsize=6.8, text_color="#4a235a", radius=0.08)

    # Arrows
    draw_arrow(ax, (2.15, 2.50), (3.25, 2.50),
               label="Reads Untrusted\nSource", color="#c0392b", lw=1.6, fontsize=6.8, label_offset=(0.0, 0.34))

    draw_arrow(ax, (1.175, 1.92), (1.175, 1.21),
               label="Benign Call", color="#1e8449", lw=1.3, fontsize=6.6, label_offset=(0.50, 0.0))

    draw_arrow(ax, (2.15, 2.08), (6.35, 1.38),
               label="Clean-state Sink Call", color="#b7950b", lw=1.2, rad=0.14, ls="--",
               fontsize=6.6, label_offset=(0.0, -0.22))

    draw_arrow(ax, (5.25, 2.70), (6.35, 2.82),
               label="External Sink /\nRole Update", color="#922b21", lw=1.6, fontsize=6.6, label_offset=(0.0, 0.32))

    draw_arrow(ax, (5.25, 2.18), (6.35, 1.66),
               label="@company.com\nor Other Tool", color="#b7950b", lw=1.5, fontsize=6.5, label_offset=(0.06, 0.28))

    draw_arrow(ax, (7.475, 1.05), (7.475, 0.71), color="#34495e", lw=1.3)

    fig.tight_layout(pad=0.2)
    plt.savefig(OUT_DIR / "fig4_taint_fsm.png", bbox_inches="tight")
    plt.close()


if __name__ == "__main__":
    make_architecture_diagram()
    make_taint_fsm_diagram()
    print("Generated paper/fig0_architecture.png and paper/fig4_taint_fsm.png")
