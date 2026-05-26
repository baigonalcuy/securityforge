<p align="center">
  <img src="proofs/screenshots/ui_main.png" alt="SecurityForge" width="100%">
</p>

<h1 align="center">SecurityForge</h1>

<p align="center">
  <strong>Multi-agent AI vulnerability scanner</strong><br>
  5 specialist agents. Parallel analysis. Actionable remediation.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.11+-3776AB?style=flat-square&logo=python&logoColor=white" alt="Python 3.11+">
  <img src="https://img.shields.io/badge/FastAPI-0.115+-009688?style=flat-square&logo=fastapi&logoColor=white" alt="FastAPI">
  <img src="https://img.shields.io/badge/MiMo-v2.5_Pro-6c63ff?style=flat-square" alt="MiMo v2.5 Pro">
  <img src="https://img.shields.io/badge/License-MIT-green?style=flat-square" alt="MIT License">
  <img src="https://img.shields.io/badge/Tests-30/30-brightgreen?style=flat-square" alt="Tests 30/30">
</p>

---

## The Problem

Security audits are manual, expensive, and slow. A single codebase review takes a security engineer 4-8 hours. Most teams skip it entirely until after a breach.

## The Solution

SecurityForge runs **5 specialist AI agents in parallel** on any code or configuration. Each agent focuses on a distinct attack surface. A synthesis compiler merges findings into a prioritized security report with remediation steps.

## Architecture

```
                    +-----------------+
                    |   Code Input    |
                    +--------+--------+
                             |
                    +--------v--------+
                    |   Scanner       |
                    | (AST + detect)  |
                    +--------+--------+
                             |
           +--------+--------+--------+--------+
           |        |        |        |        |
     +-----v--+ +---v---+ +-v------+ +v-------+ +---v------+
     |  Vuln  | | Dep   | |Secrets | |Config  | | Exploit  |
     | Agent  | | Agent | | Agent  | | Agent  | | Chain    |
     +--------+ +-------+ +--------+ +--------+ +----------+
           |        |        |        |        |
           +--------+--------+--------+--------+
                             |
                    +--------v--------+
                    | Synthesis       |
                    | Compiler        |
                    +--------+--------+
                             |
                    +--------v--------+
                    | Security Report |
                    | Grade A-F       |
                    +-----------------+
```

## Agents

| Agent | Focus | Detection |
|-------|-------|-----------|
| **VulnAgent** | OWASP Top 10 | SQL injection, XSS, CSRF, SSRF, path traversal, command injection, XXE, insecure deserialization |
| **DependencyAgent** | Supply chain | Vulnerable versions (CVE patterns), unpinned deps, typosquatting risks, outdated packages |
| **SecretsAgent** | Credential leaks | API keys, passwords, tokens, private keys, JWT secrets, connection strings, .env exposure |
| **ConfigAgent** | Infrastructure | Dockerfile hardening, exposed ports, running as root, missing health checks, k8s misconfigs |
| **ExploitChainAgent** | Attack paths | Chains findings into attack vectors, rates exploitability, prioritizes remediation |

## Quick Start

```bash
# Clone
git clone https://github.com/baigonalcuy/securityforge.git
cd securityforge

# Setup
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# Configure
cp .env.example .env
# Edit .env with your MiMo API key

# Run
uvicorn api.main:app --reload --port 8000
# Open http://localhost:8000
```

## API

### POST /api/scan

Stream security analysis via SSE.

```bash
curl -N http://localhost:8000/api/scan \
  -H "Content-Type: application/json" \
  -d '{"code": "cursor.execute(f\"SELECT * FROM users WHERE id = {user_id}\")", "language": "python"}'
```

**SSE Events:**
- `progress` — agent status updates
- `agent_result` — per-agent findings + score
- `complete` — final grade, risk score, full report

### GET /api/history

Returns past scan results with grades and finding counts.

### GET /api/health

Service health check.

## Project Structure

```
securityforge/
├── core/
│   ├── scanner.py        # AST parsing, language detection
│   ├── mimo_client.py    # MiMo API with SSE + reasoning_content
│   ├── orchestrator.py   # Parallel agent dispatch
│   ├── agent.py          # Base agent + Finding/Severity models
│   └── synthesizer.py    # Merge findings, compute grades
├── agents/
│   ├── vuln_agent.py     # OWASP Top 10 detection
│   ├── dependency_agent.py # Supply chain analysis
│   ├── secrets_agent.py  # Credential leak detection
│   ├── config_agent.py   # Infrastructure hardening
│   └── exploit_chain_agent.py # Attack path analysis
├── eval/scorer.py        # LLM-as-judge quality scorer
├── db/cache.py           # SQLite history + SHA256 dedup
├── api/main.py           # FastAPI + SSE streaming
├── api/models.py         # Pydantic models
├── web/static/           # Dark theme SPA (Inter + JetBrains Mono)
├── tests/                # 30 tests (scanner, cache, mimo_client)
└── proofs/               # Real run artifacts
```

## Token Usage

| Metric | Value |
|--------|-------|
| Tokens per scan | ~80K-120K (5 agents + synthesis) |
| Small team (10 scans/day) | ~24M-36M tokens/month |
| Medium team (50 scans/day) | ~120M-180M tokens/month |
| CI/CD pipeline (200/day) | ~480M-720M tokens/month |

## Real Run

Vulnerable Python sample (22 lines: SQL injection, hardcoded secrets, command injection, SSRF, path traversal, insecure deserialization):

- **Grade:** F
- **Risk Score:** 70.6/100
- **Findings:** 44 total (16 Critical, 7 High, 19 Medium, 1 Low, 1 Info)
- **Duration:** ~240s
- **All 5 agents:** completed
- **Model:** MiMo v2.5 Pro

![SecurityForge Results](proofs/screenshots/ui_results.png)

## License

MIT
