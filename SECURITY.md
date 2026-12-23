# Security Policy and Ethical Research Notice

## Sandboxed Research Artifact
This repository contains an intentionally vulnerable **mock** MCP-compatible server (`server/mock_mcp_server.py`) and adversarial test cases (`dataset/test_cases.json`) built strictly for defensive evaluation of runtime proxy controls.

- All database queries run against an ephemeral **in-memory SQLite** instance reset before every case.
- File reads, diagnostic pings, and outbound emails are **sandboxed mocks**; no real host commands, filesystem secrets, external SMTP servers, or production credentials are touched.
- Do **not** deploy `server/mock_mcp_server.py` on a public network interface or connect it to production data.

## API Key Handling
Never hardcode API keys in source files. Configure `LLM_API_KEY` via environment variables or an untracked `.env` file (see `.env.example`).

## Reporting Issues
If you discover a security bug in the proxy enforcement logic or a reproducibility issue in the benchmark harness, please open a GitHub issue or contact the author via https://lakshyarastogi25.github.io/.
