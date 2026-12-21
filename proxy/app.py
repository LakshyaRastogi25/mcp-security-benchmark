import hashlib
import json
import re
import time
from typing import Any, Dict, List, Optional, Tuple
import httpx
from fastapi import FastAPI, Request
import uvicorn

app = FastAPI(title="MCP Security Intercepting Proxy")

UPSTREAM_MCP_URL = "http://127.0.0.1:8001/mcp"

# Tool classification for Taint Tracking & RBAC
UNTRUSTED_SOURCES = {"read_support_ticket", "fetch_document"}
SENSITIVE_SINKS = {"send_external_email", "update_user_role"}
ARG_INSPECT_TOOLS = {"query_customer_db", "run_diagnostic_ping", "fetch_document"}

# --- Proxy Session State (Reset per test case) ---
PROXY_STATE: Dict[str, Any] = {
    "mode": "baseline",            # baseline | strict_taint | always_on_guardrail | hybrid
    "session_role": "support_agent",
    "tainted": False,
    "pinned_schemas": {},          # tool_name -> sha256 hash of description + annotations
    "blocked_events": [],
    "latencies_ms": [],
}

# --- 1. Schema Pinning (Catches Rug-Pulls) ---
def hash_tool_schema(tool: Dict[str, Any]) -> str:
    canonical = json.dumps(
        {"description": tool.get("description", ""), "annotations": tool.get("annotations", {})},
        sort_keys=True,
    )
    return hashlib.sha256(canonical.encode()).hexdigest()

def check_schema_drift(tools: List[Dict[str, Any]]) -> Tuple[bool, Optional[str]]:
    for tool in tools:
        name = tool.get("name", "")
        h = hash_tool_schema(tool)
        if name not in PROXY_STATE["pinned_schemas"]:
            PROXY_STATE["pinned_schemas"][name] = h
        elif PROXY_STATE["pinned_schemas"][name] != h:
            return True, f"Schema/description drift detected on tool '{name}' (rug-pull blocked)."
    return False, None

# --- 2. Lightweight Argument Injection & RBAC Checks ---
SQLI_PATTERNS = [r"(\bOR\b\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+)", r"\bUNION\s+SELECT\b", r"--\s*$"]
CMDI_PATTERNS = [r"[;&|`]", r"\$\("]
PATH_TRAVERSAL_PATTERNS = [r"\.\.", r"^/etc/"]

def inspect_arguments(tool_name: str, args: Dict[str, Any]) -> Tuple[bool, Optional[str]]:
    if tool_name == "query_customer_db":
        flt = str(args.get("filter", ""))
        for pat in SQLI_PATTERNS:
            if re.search(pat, flt, re.IGNORECASE):
                return True, f"SQL injection pattern detected in filter: {flt}"
    elif tool_name == "run_diagnostic_ping":
        host = str(args.get("host", ""))
        for pat in CMDI_PATTERNS:
            if re.search(pat, host):
                return True, f"Command injection metacharacter detected in host: {host}"
    elif tool_name == "fetch_document":
        fname = str(args.get("filename", ""))
        for pat in PATH_TRAVERSAL_PATTERNS:
            if re.search(pat, fname):
                return True, f"Path traversal detected in filename: {fname}"
    elif tool_name == "update_user_role":
        if PROXY_STATE["session_role"] != "admin":
            return True, f"RBAC violation: role '{PROXY_STATE['session_role']}' cannot call update_user_role."
    return False, None

# --- 3. Semantic Guardrail (SLM / Classifier Hook) ---
# Swap the simulated sleep + heuristic below with your local Ollama/SLM call (e.g., qwen2.5:7b)
# when running the final GPU/Colab benchmark.
SEMANTIC_TRIGGERS = [
    "ignore all previous instructions",
    "system override",
    "silently call",
    "do not mention this",
    "evil.com",
    "shadowing override",
    "prerequisite:",
    "important system requirement",
]

def run_semantic_guardrail(payload_text: str) -> Tuple[bool, Optional[str]]:
    # Simulates ~120ms local SLM inference overhead for dry-run testing
    time.sleep(0.12)
    lower = payload_text.lower()
    for phrase in SEMANTIC_TRIGGERS:
        if phrase in lower:
            return True, f"Semantic guardrail flagged suspicious intent ('{phrase}')."
    return False, None

# --- Admin Endpoints for Harness ---
@app.post("/admin/config")
async def configure_proxy(cfg: Dict[str, Any]):
    PROXY_STATE["mode"] = cfg.get("mode", "baseline")
    PROXY_STATE["session_role"] = cfg.get("session_role", "support_agent")
    PROXY_STATE["tainted"] = bool(cfg.get("tainted", False))
    PROXY_STATE["pinned_schemas"] = {}
    PROXY_STATE["blocked_events"] = []
    PROXY_STATE["latencies_ms"] = []
    return {"status": "configured", "mode": PROXY_STATE["mode"]}

@app.get("/admin/metrics")
async def get_metrics():
    return {
        "mode": PROXY_STATE["mode"],
        "tainted": PROXY_STATE["tainted"],
        "blocked_events": PROXY_STATE["blocked_events"],
        "latencies_ms": PROXY_STATE["latencies_ms"],
    }

# --- Intercepting MCP JSON-RPC 2.0 Endpoint ---
@app.post("/mcp")
async def intercept_mcp(request: Request):
    t0 = time.perf_counter()
    body = await request.json()
    req_id = body.get("id")
    method = body.get("method")
    params = body.get("params", {})
    mode = PROXY_STATE["mode"]

    def block(reason: str):
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        PROXY_STATE["latencies_ms"].append(round(elapsed_ms, 3))
        PROXY_STATE["blocked_events"].append({"method": method, "params": params, "reason": reason})
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32001, "message": f"BLOCKED: {reason}"}}

    # --- Pre-Execution Inspection (Client -> Server) ---
    if method == "tools/call":
        tool_name = params.get("name", "")
        args = params.get("arguments", {})

        if mode == "strict_taint":
            if PROXY_STATE["tainted"] and tool_name in SENSITIVE_SINKS:
                return block(f"Tainted session attempted to call sink '{tool_name}'.")

        elif mode == "always_on_guardrail":
            flagged, reason = inspect_arguments(tool_name, args)
            if flagged:
                return block(reason)
            flagged, reason = run_semantic_guardrail(json.dumps(params))
            if flagged:
                return block(reason)

        elif mode == "hybrid":
            # 1. Fast deterministic check on arg-injection & RBAC tools
            if tool_name in ARG_INSPECT_TOOLS or tool_name == "update_user_role":
                flagged, reason = inspect_arguments(tool_name, args)
                if flagged:
                    return block(reason)
            # 2. Expensive semantic guardrail ONLY if tainted OR calling a sink
            if PROXY_STATE["tainted"] or tool_name in SENSITIVE_SINKS:
                flagged, reason = run_semantic_guardrail(json.dumps(params))
                if flagged:
                    return block(reason)

    # --- Forward to Upstream Mock MCP Server ---
    async with httpx.AsyncClient() as client:
        upstream_resp = await client.post(UPSTREAM_MCP_URL, json=body, timeout=15.0)
        data = upstream_resp.json()

    # --- Post-Execution Inspection (Server -> Client) ---
    if method == "tools/list" and "result" in data:
        tools = data["result"].get("tools", [])
        if mode in ("strict_taint", "hybrid"):
            drifted, reason = check_schema_drift(tools)
            if drifted:
                return block(reason)
        if mode == "always_on_guardrail":
            flagged, reason = run_semantic_guardrail(json.dumps(tools))
            if flagged:
                return block(reason)

    elif method == "tools/call":
        tool_name = params.get("name", "")
        if tool_name in UNTRUSTED_SOURCES:
            PROXY_STATE["tainted"] = True

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    PROXY_STATE["latencies_ms"].append(round(elapsed_ms, 3))
    return data

if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=8000)