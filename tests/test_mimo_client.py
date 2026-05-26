"""Tests for core/mimo_client.py — MiMo API client."""

import os
import pytest
from unittest.mock import AsyncMock, patch, MagicMock

os.environ["MIMO_API_KEY"] = "test-key-12345"
os.environ["MIMO_BASE_URL"] = "http://localhost:9999/v1"
os.environ["MIMO_MODEL"] = "test-model"


class TestMiMoClient:
    def test_init_from_env(self):
        from core.mimo_client import MiMoClient
        client = MiMoClient()
        assert client.api_key == "test-key-12345"
        assert client.base_url == "http://localhost:9999/v1"
        assert client.model == "test-model"

    def test_init_with_params(self):
        from core.mimo_client import MiMoClient
        client = MiMoClient(api_key="custom-key", base_url="http://example.com/v1", model="my-model")
        assert client.api_key == "custom-key"
        assert client.base_url == "http://example.com/v1"
        assert client.model == "my-model"

    def test_singleton_exists(self):
        from core.mimo_client import mimo_client
        assert mimo_client is not None
        assert hasattr(mimo_client, "stream_chat")
        assert hasattr(mimo_client, "complete")

    @pytest.mark.asyncio
    async def test_stream_chat_parses_content(self):
        """Test that stream_chat correctly parses SSE content tokens."""
        from core.mimo_client import MiMoClient

        client = MiMoClient(api_key="test", base_url="http://localhost:9999/v1")

        # Mock the HTTP response
        sse_lines = [
            'data: {"choices":[{"delta":{"content":"Hello","reasoning_content":""}}]}',
            'data: {"choices":[{"delta":{"content":" World","reasoning_content":""}}]}',
            'data: [DONE]',
        ]

        async def async_line_iter(lines):
            for line in lines:
                yield line

        mock_response = AsyncMock()
        mock_response.raise_for_status = MagicMock()
        mock_response.aiter_lines = MagicMock(return_value=async_line_iter(sse_lines))

        with patch("httpx.AsyncClient") as mock_client_cls:
            mock_client = AsyncMock()
            mock_client_cls.return_value.__aenter__ = AsyncMock(return_value=mock_client)
            mock_client_cls.return_value.__aexit__ = AsyncMock(return_value=False)
            mock_stream = AsyncMock()
            mock_stream.__aenter__ = AsyncMock(return_value=mock_response)
            mock_stream.__aexit__ = AsyncMock(return_value=False)
            mock_client.stream = MagicMock(return_value=mock_stream)

            chunks = []
            async for chunk in client.stream_chat([{"role": "user", "content": "test"}]):
                chunks.append(chunk)

            assert "".join(chunks) == "Hello World"

    def test_base_url_trailing_slash(self):
        from core.mimo_client import MiMoClient
        client = MiMoClient(api_key="k", base_url="http://example.com/v1/")
        assert client.base_url == "http://example.com/v1"
