"""MiMo API client with SSE streaming and reasoning_content handling."""

import os
import json
import httpx
from typing import AsyncGenerator, Optional


class MiMoClient:
    """Client for MiMo v2.5 Pro API with SSE streaming support."""

    def __init__(
        self,
        api_key: Optional[str] = None,
        base_url: Optional[str] = None,
        model: Optional[str] = None,
    ):
        self.api_key = api_key or os.getenv("MIMO_API_KEY", "")
        self.base_url = (base_url or os.getenv("MIMO_BASE_URL", "http://127.0.0.1:20128/v1")).rstrip("/")
        self.model = model or os.getenv("MIMO_MODEL", "xmtp/mimo-v2.5-pro")

    async def stream_chat(
        self,
        messages: list[dict],
        temperature: float = 0.3,
        max_tokens: int = 4096,
    ) -> AsyncGenerator[str, None]:
        """Stream chat completion with reasoning_content handling."""
        url = f"{self.base_url}/chat/completions"
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
        }
        payload = {
            "model": self.model,
            "messages": messages,
            "temperature": temperature,
            "max_tokens": max_tokens,
            "stream": True,
        }

        content_buf = []
        reasoning_buf = []

        async with httpx.AsyncClient(timeout=120.0) as client:
            async with client.stream("POST", url, json=payload, headers=headers) as response:
                response.raise_for_status()
                async for line in response.aiter_lines():
                    line = line.strip()
                    if not line:
                        continue
                    if line == "data: [DONE]":
                        break
                    if not line.startswith("data: "):
                        continue

                    data_str = line[6:]
                    try:
                        data = json.loads(data_str)
                    except json.JSONDecodeError:
                        continue

                    choices = data.get("choices", [])
                    if not choices:
                        continue

                    delta = choices[0].get("delta", {})
                    content = delta.get("content") or ""
                    reasoning = delta.get("reasoning_content") or ""

                    if content:
                        content_buf.append(content)
                        yield content
                    if reasoning:
                        reasoning_buf.append(reasoning)

        # If content was empty but reasoning had data, use reasoning as response
        full_content = "".join(content_buf)
        full_reasoning = "".join(reasoning_buf)

        if not full_content.strip() and full_reasoning.strip():
            # Yield reasoning as the actual response (already not streamed, so yield in chunks)
            chunk_size = 100
            for i in range(0, len(full_reasoning), chunk_size):
                yield full_reasoning[i:i + chunk_size]

    async def complete(
        self,
        messages: list[dict],
        temperature: float = 0.3,
        max_tokens: int = 4096,
    ) -> str:
        """Non-streaming completion — collects full response."""
        chunks = []
        async for chunk in self.stream_chat(messages, temperature, max_tokens):
            chunks.append(chunk)
        return "".join(chunks)


# Module-level singleton
mimo_client = MiMoClient()
