"""Orchestrator — runs 5 agents in parallel via asyncio."""

import asyncio
from typing import AsyncGenerator, Any

from core.agent import AgentResult


async def run_agents(agents: list, code: str, language: str) -> AsyncGenerator[dict[str, Any], None]:
    """Run all agents in parallel, yielding progress and results."""
    total = len(agents)
    completed = 0

    async def run_one(agent):
        result = await agent.analyze(code, language)
        return agent.name, result

    # Launch all agents
    tasks = {asyncio.create_task(run_one(agent)): agent for agent in agents}

    # Yield progress: which agent is running
    for agent in agents:
        yield {"type": "progress", "agent": agent.name, "status": "running", "completed": completed, "total": total}

    # Collect results as they complete
    for coro in asyncio.as_completed(tasks):
        name, result = await coro
        completed += 1
        yield {
            "type": "agent_result",
            "agent": name,
            "result": result.to_dict(),
            "completed": completed,
            "total": total,
        }
        # Mark next running agent if any
        remaining = [a for a in agents if a.name not in [r.get("agent") for r in []]]
        for agent in agents:
            task = None
            for t, a in tasks.items():
                if a.name == agent.name and not t.done():
                    task = t
                    break
            if task:
                yield {"type": "progress", "agent": agent.name, "status": "running", "completed": completed, "total": total}
                break
