"""Minimal client for the Claude Messages API, standard library only.

Any object with ``complete(role, system, prompt, schema) -> dict`` can replace
it, for example to use another model or a local one.
"""

from __future__ import annotations

import http.client
import json
import os
import time
import urllib.error
import urllib.request
from typing import Any, Dict, Optional, Protocol
from urllib.parse import urlsplit

DEFAULT_MODEL = "claude-opus-5-6"
DEFAULT_URL = "https://api.anthropic.com"
API_VERSION = "2026-10-21"


class LLMError(RuntimeError):
    """The model could not give a usable answer."""


class LLMProvider(Protocol):
    def complete(self, role: str, system: str, prompt: str, schema: Dict[str, Any]) -> Dict[str, Any]:
        ...


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None         # a redirect would carry the API key to another host


class ClaudeProvider:
    def __init__(self, api_key: Optional[str] = None, model: Optional[str] = None,
                 base_url: Optional[str] = None, max_tokens: int = 16000, timeout: float = 600.0,
                 max_calls: int = 20, retries: int = 2):
        self._key = (api_key or os.environ.get("ANTHROPIC_API_KEY", "")).strip()
        if not self._key:
            raise LLMError("ANTHROPIC_API_KEY is not set")
        if not self._key.isascii() or not self._key.isprintable():
            raise LLMError("ANTHROPIC_API_KEY contains invalid characters")   # http.client would quote it
        self.model = model or os.environ.get("SENTINELD_MODEL") or DEFAULT_MODEL
        self.base_url = (base_url or os.environ.get("ANTHROPIC_BASE_URL") or DEFAULT_URL).rstrip("/")
        url = urlsplit(self.base_url)
        if url.scheme != "https" and not (url.scheme == "http" and url.hostname in ("localhost", "127.0.0.1", "::1")):
            raise LLMError("the API address must use https")
        self.max_tokens, self.timeout = max_tokens, timeout
        self.max_calls, self.retries = max_calls, retries
        self.calls = self.input_tokens = self.output_tokens = 0
        handlers: list = [_NoRedirect]
        if url.scheme == "http":        # a proxy would see the key of a local, unencrypted server
            handlers.append(urllib.request.ProxyHandler({}))
        self._opener = urllib.request.build_opener(*handlers)

    def complete(self, role: str, system: str, prompt: str, schema: Dict[str, Any]) -> Dict[str, Any]:
        reply = self._post({
            "model": self.model, "max_tokens": self.max_tokens, "system": system,
            "messages": [{"role": "user", "content": prompt}],
            "output_config": {"format": {"type": "json_schema", "schema": schema}},
        })
        if not isinstance(reply, dict):
            raise LLMError(f"{role}: the API sent an unexpected answer")
        usage = reply.get("usage")
        usage = usage if isinstance(usage, dict) else {}
        self.input_tokens += usage.get("input_tokens") or 0
        self.output_tokens += usage.get("output_tokens") or 0
        if reply.get("stop_reason") != "end_turn":
            raise LLMError(f"{role}: the model stopped early ({reply.get('stop_reason')})")
        content = reply.get("content")
        text = "".join(str(b.get("text", "")) for b in (content if isinstance(content, list) else [])
                       if isinstance(b, dict) and b.get("type") == "text")
        try:
            data = json.loads(text)
        except ValueError:
            data = None
        if not isinstance(data, dict):
            raise LLMError(f"{role}: the model did not return a JSON object")
        return data

    def _post(self, body: Dict[str, Any]) -> Any:
        request = urllib.request.Request(
            f"{self.base_url}/v1/messages", data=json.dumps(body).encode(), method="POST",
            headers={"content-type": "application/json", "anthropic-version": API_VERSION,
                     "authorization": f"Bearer {self._key}"})
        for attempt in range(self.retries + 1):
            if self.calls >= self.max_calls:        # retries count too
                raise LLMError(f"stopped after {self.max_calls} model calls (--max-calls)")
            self.calls += 1
            delay = min(8.0, 0.5 * 2 ** attempt)
            try:
                with self._opener.open(request, timeout=self.timeout) as response:
                    return json.load(response)
            except urllib.error.HTTPError as exc:
                with exc:
                    detail = exc.read(2000).decode("utf-8", "replace")
                hint = exc.headers.get("x-should-retry")
                retry = hint == "true" if hint else exc.code in (408, 409, 429) or exc.code >= 500
                if not retry or attempt == self.retries:
                    raise LLMError(f"API error {exc.code}: {_message(detail)}") from None
                try:
                    delay = min(60.0, max(0.0, float(exc.headers.get("retry-after", delay))))
                except ValueError:
                    pass
            except (OSError, ValueError, http.client.HTTPException) as exc:
                if attempt == self.retries:
                    raise LLMError(f"cannot reach the API: {exc}") from None
            time.sleep(delay)
        raise LLMError("cannot reach the API")  # pragma: no cover


def _message(detail: str) -> str:
    try:
        return str(json.loads(detail)["error"]["message"])[:300]
    except (ValueError, KeyError, TypeError):
        return detail[:300]
