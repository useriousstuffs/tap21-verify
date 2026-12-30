"""Read-only JSON-RPC transport with a method allowlist and a 4 MiB response cap (TAP-21 §9.2)."""
from __future__ import annotations

import http.client
import json
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Sequence
from typing import Any, Protocol, runtime_checkable

from .errors import ConfigurationError, ResponseTooLarge, RevertError, RpcError, TransportError

MAX_RESPONSE_BYTES = 4 * 1024 * 1024
RPC_ID = 1

#: The only methods this client may ever send (TAP-10 + TAP-21 reads; all read-only).
ALLOWED_METHODS: frozenset[str] = frozenset(
    {
        "eth_blockNumber",
        "eth_getBlockByNumber",
        "eth_getProof",
        "eth_call",
        "eth_getStorageAt",
    }
)


@runtime_checkable
class Transport(Protocol):
    """Injectable JSON-RPC transport used by the session layer."""

    def call(self, url: str, method: str, params: Sequence[Any]) -> Any:
        """Send one JSON-RPC request and return its ``result``.

        Raises :class:`RevertError` for an execution revert, :class:`RpcError`
        for other JSON-RPC errors, :class:`ResponseTooLarge` over the cap and
        :class:`TransportError` for network or malformed-envelope failures.
        """
        ...


def validate_url(url: str) -> str:
    """Check that *url* is an http(s) URL with a host; return it unchanged."""
    if not isinstance(url, str):
        raise ConfigurationError("RPC URL must be a string")
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ConfigurationError(f"RPC URL must be http(s)://host[/path], got {url!r}")
    return url


def _reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise TransportError(f"malformed JSON-RPC response: duplicate key {key!r}")
        out[key] = value
    return out


def _reject_constant(name: str) -> Any:
    raise TransportError(f"malformed JSON-RPC response: invalid constant {name}")


def _parse_response(raw: bytes) -> Any:
    """Parse a JSON-RPC envelope (already bounded to the response cap)."""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise TransportError(f"malformed JSON-RPC response: invalid UTF-8 ({exc})") from exc
    try:
        envelope = json.loads(text, object_pairs_hook=_reject_duplicates, parse_constant=_reject_constant)
    except json.JSONDecodeError as exc:
        raise TransportError(f"malformed JSON-RPC response: {exc}") from exc
    if not isinstance(envelope, dict):
        raise TransportError("malformed JSON-RPC response: not an object")
    if envelope.get("jsonrpc") != "2.0":
        raise TransportError("malformed JSON-RPC response: jsonrpc is not '2.0'")
    if envelope.get("id") != RPC_ID:
        raise TransportError("malformed JSON-RPC response: id does not match the request")
    has_result = "result" in envelope
    has_error = "error" in envelope
    if has_result == has_error:
        raise TransportError("malformed JSON-RPC response: exactly one of result or error is required")
    if has_error:
        error = envelope["error"]
        if not isinstance(error, dict):
            raise TransportError("malformed JSON-RPC response: error is not an object")
        code = error.get("code")
        message = error.get("message")
        if isinstance(code, bool) or not isinstance(code, int) or not isinstance(message, str):
            raise TransportError("malformed JSON-RPC response: error lacks code/message")
        data = error.get("data")
        if code == 3 or "revert" in message.lower():
            raise RevertError(code, message, data)
        raise RpcError(code, message, data)
    return envelope["result"]


class StdlibTransport:
    """Zero-dependency JSON-RPC client built on :mod:`urllib.request`."""

    def __init__(
        self,
        *,
        timeout: float = 10.0,
        max_response_bytes: int = MAX_RESPONSE_BYTES,
        opener: Any = None,
    ) -> None:
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or timeout <= 0:
            raise ConfigurationError("timeout must be a positive number of seconds")
        if isinstance(max_response_bytes, bool) or not isinstance(max_response_bytes, int) or max_response_bytes <= 0:
            raise ConfigurationError("max_response_bytes must be a positive integer")
        self._timeout = float(timeout)
        self._max = max_response_bytes
        self._opener: Any = opener if opener is not None else urllib.request.build_opener()

    def call(self, url: str, method: str, params: Sequence[Any]) -> Any:
        if method not in ALLOWED_METHODS:
            raise ConfigurationError(f"RPC method {method!r} is not allowlisted")
        validate_url(url)
        payload = json.dumps({"jsonrpc": "2.0", "id": RPC_ID, "method": method, "params": list(params)}).encode("utf-8")
        request = urllib.request.Request(
            url,
            data=payload,
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
                "User-Agent": "tap21-verify/0.1.0",
            },
            method="POST",
        )
        try:
            with self._opener.open(request, timeout=self._timeout) as response:
                declared = response.headers.get("Content-Length")
                if declared is not None:
                    try:
                        length = int(declared)
                    except ValueError:
                        length = -1
                    if length > self._max:
                        raise ResponseTooLarge(
                            f"provider response Content-Length {length} exceeds the {self._max} byte cap"
                        )
                raw = response.read(self._max + 1)
        except ResponseTooLarge:
            raise
        except urllib.error.HTTPError as exc:
            exc.close()
            raise TransportError(f"HTTP error {exc.code} from provider") from exc
        except (urllib.error.URLError, TimeoutError, OSError, http.client.HTTPException) as exc:
            raise TransportError(f"provider request failed: {exc}") from exc
        if len(raw) > self._max:
            raise ResponseTooLarge(f"provider response exceeds the {self._max} byte cap (TAP-21 §9.2)")
        return _parse_response(raw)
