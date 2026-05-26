"""FastAPI application — SSE streaming + static file serving."""

import os
import json
import asyncio

from dotenv import load_dotenv
load_dotenv()

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from sse_starlette.sse import EventSourceResponse

from api.models import ScanRequest, HealthResponse
from core.scanner import detect_language
from core.mimo_client import mimo_client
from core.synthesizer import synthesize
from core.agent import AgentResult, Finding
from db.cache import save_scan, get_cached, get_history, init_db

# Import agents
from agents.vuln_agent import VulnAgent
from agents.dependency_agent import DependencyAgent
from agents.secrets_agent import SecretsAgent
from agents.config_agent import ConfigAgent
from agents.exploit_chain_agent import ExploitChainAgent

app = FastAPI(title="SecurityForge", version="0.1.0")

# Mount static files
static_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), "web", "static")
app.mount("/static", StaticFiles(directory=static_dir), name="static")

AGENTS = [VulnAgent(), DependencyAgent(), SecretsAgent(), ConfigAgent(), ExploitChainAgent()]


@app.on_event("startup")
async def startup():
    await init_db()


@app.get("/", response_class=HTMLResponse)
async def index():
    index_path = os.path.join(static_dir, "index.html")
    with open(index_path, "r") as f:
        return HTMLResponse(content=f.read())


@app.get("/api/health", response_model=HealthResponse)
async def health():
    return HealthResponse()


@app.post("/api/scan")
async def scan_route(request: Request):
    body = await request.json()
    req = ScanRequest(**body)

    code = req.code
    language = req.language

    if language == "auto":
        language = detect_language(code)

    # Check cache
    cached = await get_cached(code)
    if cached:
        async def cached_stream():
            yield {"event": "cached", "data": json.dumps({"scan_id": cached["id"]})}
            yield {"event": "complete", "data": json.dumps({
                "grade": cached["grade"],
                "risk_score": cached["risk_score"],
                "total_findings": cached["total_findings"],
                "severity_counts": json.loads(cached["severity_counts"]),
            })}
        return EventSourceResponse(cached_stream())

    async def stream():
        results = []

        for agent in AGENTS:
            yield {
                "event": "progress",
                "data": json.dumps({"agent": agent.name, "status": "running"}),
            }

            try:
                result = await agent.analyze(code, language)
                results.append(result)
                yield {
                    "event": "agent_result",
                    "data": json.dumps(result.to_dict()),
                }
            except Exception as e:
                err_result = AgentResult(
                    agent_name=agent.name,
                    findings=[Finding(
                        title=f"Analysis Error: {str(e)[:100]}",
                        severity="Info",
                        description=f"Agent failed to analyze: {str(e)}",
                    )],
                    summary=f"Error: {str(e)[:200]}",
                )
                results.append(err_result)
                yield {
                    "event": "agent_result",
                    "data": json.dumps(err_result.to_dict()),
                }

        report = synthesize(results)
        scan_id = await save_scan(code, language, report)

        yield {
            "event": "complete",
            "data": json.dumps({
                "scan_id": scan_id,
                "grade": report["grade"],
                "grade_color": report["grade_color"],
                "risk_score": report["risk_score"],
                "total_findings": report["total_findings"],
                "severity_counts": report["severity_counts"],
                "agent_summaries": report["agent_summaries"],
                "findings": report["findings"],
            }),
        }

    return EventSourceResponse(stream())


@app.get("/api/history")
async def history():
    items = await get_history()
    return JSONResponse(content={"history": items})
