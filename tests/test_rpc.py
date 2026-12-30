"""Tests for the read-only JSON-RPC transport (allowlist, envelope, 4 MiB cap)."""
from __future__ import annotations

import http.client
import io
import json
import urllib.error
from dataclasses import dataclass, field
from typing import Any

import pytest

from tap21_verify.errors import (
    ConfigurationError,
    ProviderError,
    ResponseTooLarge,
    RevertError,
    RpcError,
    TransportError,
)
from tap21_verify.rpc import (
    ALLOWED_METHODS,
    MAX_RESPONSE_BYTES,
    RPC_ID,
    StdlibTransport,
    Transport,
    _parse_response,
    validate_url,
)

URL = "https://rpc.example/v1?key=abc"


@dataclass
class FakeHeaders:
    values: dict[str, str] = field(default_factory=dict)

    def get(self, name: str, default: Any = None) -> Any:
        for key, value in self.values.items():
            if key.lower() == name.lower():
                return value
        return default


class FakeResponse:
    """Mimics the small part of ``http.client.HTTPResponse`` that the transport uses."""

    def __init__(
        self,
        body: bytes = b"",
        headers: dict[str, str] | None = None,
        *,
        chunks: list[bytes] | None = None,
        read_error: BaseException | None = None,
    ) -> None:
        self._body = body
        self._chunks = list(chunks) if chunks is not None else None
        self._read_error = read_error
        self.headers = FakeHeaders(dict(headers or {}))
        self.read_sizes: list[int] = []
        self.entered = False
        self.exited = False

    def __enter__(self) -> FakeResponse:
        self.entered = True
        return self

    def __exit__(self, *exc_info: Any) -> None:
        self.exited = True

    def read(self, size: int = -1) -> bytes:
        self.read_sizes.append(size)
        if self._read_error is not None:
            raise self._read_error
        if self._chunks is None:
            if size < 0:
                return self._body
            return self._body[:size]
        out = b""
        while self._chunks and (size < 0 or len(out) < size):
            chunk = self._chunks.pop(0)
            if size >= 0:
                need = size - len(out)
                if len(chunk) > need:
                    self._chunks.insert(0, chunk[need:])
                    chunk = chunk[:need]
            out += chunk
        return out


class FakeOpener:
    def __init__(self, result: Any) -> None:
        self.result = result
        self.calls: list[tuple[Any, Any]] = []

    def open(self, request: Any, timeout: Any = None) -> Any:
        self.calls.append((request, timeout))
        if isinstance(self.result, BaseException):
            raise self.result
        return self.result


def _transport(response: Any, **kwargs: Any) -> tuple[StdlibTransport, FakeOpener]:
    opener = FakeOpener(response)
    return StdlibTransport(opener=opener, **kwargs), opener


def _envelope(result: Any = None, **extra: Any) -> bytes:
    doc: dict[str, Any] = {"jsonrpc": "2.0", "id": 1, "result": result}
    doc.update(extra)
    return json.dumps(doc).encode("utf-8")


# ---------------------------------------------------------------------------
# Constants, protocol and URL validation
# ---------------------------------------------------------------------------


def test_allowlist_and_constants() -> None:
    assert frozenset(
        {"eth_blockNumber", "eth_getBlockByNumber", "eth_getProof", "eth_call", "eth_getStorageAt"}
    ) == ALLOWED_METHODS
    assert MAX_RESPONSE_BYTES == 4 * 1024 * 1024
    assert RPC_ID == 1
    assert isinstance(StdlibTransport(), Transport)
    assert isinstance(_transport(FakeResponse())[0], Transport)
    assert not isinstance(object(), Transport)


@pytest.mark.parametrize(
    "url",
    [
        "http://localhost:8545",
        "https://rpc.example/v1?key=abc",
        "http://127.0.0.1:8545/path",
        "https://user:pass@rpc.example/",
        "http://[::1]:8545",
    ],
)
def test_validate_url_accepts_http_and_https(url: str) -> None:
    assert validate_url(url) == url


@pytest.mark.parametrize(
    "url",
    [
        "",
        "rpc.example",
        "ftp://rpc.example/",
        "file:///etc/passwd",
        "ws://rpc.example/",
        "wss://rpc.example/",
        "http://",
        "https:///path",
        "http://:8545",
        "https://user:pass@/path",
        "http://rpc.example:0/",
        "http://rpc.example:99999/",
        "http://rpc.example:notaport/",
        "http://[::1",
        "//rpc.example/path",
        "javascript:alert(1)",
        None,
        123,
        b"https://rpc.example",
    ],
)
def test_validate_url_rejects_non_http(url: Any) -> None:
    with pytest.raises(ConfigurationError, match="RPC URL"):
        validate_url(url)


def test_transport_constructor_validation() -> None:
    for timeout in (0, -1, -0.5, True, False, "10", None):
        with pytest.raises(ConfigurationError, match="timeout"):
            StdlibTransport(timeout=timeout)  # type: ignore[arg-type]
    for cap in (0, -1, True, False, 1.5, "10", None):
        with pytest.raises(ConfigurationError, match="max_response_bytes"):
            StdlibTransport(max_response_bytes=cap)  # type: ignore[arg-type]
    # valid custom values
    transport, _ = _transport(FakeResponse(_envelope("0x1")), timeout=2, max_response_bytes=1024)
    assert transport.call(URL, "eth_blockNumber", []) == "0x1"


def test_disallowed_method_and_bad_url_never_touch_opener() -> None:
    transport, opener = _transport(FakeResponse(_envelope("0x1")))
    for method in ("eth_sendRawTransaction", "eth_accounts", "eth_getBalance", "", "eth_call ", None, 5):
        with pytest.raises(ConfigurationError, match="not allowlisted"):
            transport.call(URL, method, [])  # type: ignore[arg-type]
    with pytest.raises(ConfigurationError):
        transport.call("ftp://rpc.example", "eth_blockNumber", [])
    assert opener.calls == []
    # every allowlisted method is actually accepted by the allowlist check
    for method in sorted(ALLOWED_METHODS):
        transport.call(URL, method, [])
    assert len(opener.calls) == len(ALLOWED_METHODS)


# ---------------------------------------------------------------------------
# Request shape and result handling
# ---------------------------------------------------------------------------


def test_request_shape_and_timeout() -> None:
    response = FakeResponse(_envelope({"ok": True}))
    transport, opener = _transport(response, timeout=3.5)
    result = transport.call(URL, "eth_getProof", ["0xabc", ["0x1"], "0x10"])
    assert result == {"ok": True}
    assert len(opener.calls) == 1
    request, timeout = opener.calls[0]
    assert timeout == 3.5
    assert request.full_url == URL
    assert request.get_method() == "POST"
    assert request.get_header("Content-type") == "application/json"
    assert request.get_header("Accept") == "application/json"
    assert request.get_header("User-agent") == "tap21-verify/0.1.0"
    payload = json.loads(request.data.decode("utf-8"))
    assert payload == {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "eth_getProof",
        "params": ["0xabc", ["0x1"], "0x10"],
    }
    # params are sent as a JSON list even when a tuple is supplied
    transport.call(URL, "eth_call", ("a", "b"))
    assert json.loads(opener.calls[1][0].data)["params"] == ["a", "b"]
    assert response.entered and response.exited
    assert response.read_sizes == [MAX_RESPONSE_BYTES + 1, MAX_RESPONSE_BYTES + 1]


@pytest.mark.parametrize("result", [None, "0x1", 0, False, [], {}, [1, {"a": "b"}]])
def test_result_values_pass_through(result: Any) -> None:
    transport, _ = _transport(FakeResponse(_envelope(result)))
    assert transport.call(URL, "eth_call", []) == result


# ---------------------------------------------------------------------------
# Envelope strictness (direct _parse_response and through the transport)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "message"),
    [
        (b"\xff\xfe", "invalid UTF-8"),
        (b"{", "malformed JSON-RPC response"),
        (b"[]", "not an object"),
        (b'"text"', "not an object"),
        (b"123", "not an object"),
        (b'{"jsonrpc":"1.0","id":1,"result":null}', "jsonrpc is not '2.0'"),
        (b'{"id":1,"result":null}', "jsonrpc is not '2.0'"),
        (b'{"jsonrpc":"2.0","id":2,"result":null}', "id does not match"),
        (b'{"jsonrpc":"2.0","id":"1","result":null}', "id does not match"),
        (b'{"jsonrpc":"2.0","id":true,"result":null}', "id does not match"),
        (b'{"jsonrpc":"2.0","id":1.0,"result":null}', "id does not match"),
        (b'{"jsonrpc":"2.0","id":null,"result":null}', "id does not match"),
        (b'{"jsonrpc":"2.0","result":null}', "id does not match"),
        (b'{"jsonrpc":"2.0","id":1}', "exactly one of result or error"),
        (b'{"jsonrpc":"2.0","id":1,"result":null,"error":{"code":1,"message":"x"}}', "exactly one of result or error"),
        (b'{"jsonrpc":"2.0","id":1,"error":null}', "error is not an object"),
        (b'{"jsonrpc":"2.0","id":1,"error":[]}', "error is not an object"),
        (b'{"jsonrpc":"2.0","id":1,"error":{"message":"x"}}', "error lacks code/message"),
        (b'{"jsonrpc":"2.0","id":1,"error":{"code":1}}', "error lacks code/message"),
        (b'{"jsonrpc":"2.0","id":1,"error":{"code":"1","message":"x"}}', "error lacks code/message"),
        (b'{"jsonrpc":"2.0","id":1,"error":{"code":true,"message":"x"}}', "error lacks code/message"),
        (b'{"jsonrpc":"2.0","id":1,"error":{"code":1.5,"message":"x"}}', "error lacks code/message"),
        (b'{"jsonrpc":"2.0","id":1,"error":{"code":1,"message":5}}', "error lacks code/message"),
        (b'{"jsonrpc":"2.0","id":1,"result":NaN}', "invalid constant"),
        (b'{"jsonrpc":"2.0","id":1,"result":Infinity}', "invalid constant"),
        (b'{"jsonrpc":"2.0","id":1,"result":-Infinity}', "invalid constant"),
        (b'{"jsonrpc":"2.0","id":1,"result":{"a":1,"a":2}}', "duplicate key"),
        (b'{"jsonrpc":"2.0","id":1,"result":null,"jsonrpc":"2.0"}', "duplicate key"),
        (b'{"jsonrpc":"2.0","id":1,"result":' + b"9" * 5000 + b"}", "integer literal exceeds 1000 digits"),
        (b'{"jsonrpc":"2.0","id":1,"result":{"a":' + b"-" + b"9" * 1001 + b"}}", "integer literal exceeds 1000 digits"),
        (b'{"jsonrpc":"2.0","id":1,"result":1e999}', "non-finite number"),
        (b'{"jsonrpc":"2.0","id":1,"result":' + b"[" * 100_000 + b"]" * 100_000 + b"}", "nesting is too deep"),
    ],
)
def test_malformed_envelopes_raise_transport_error(raw: bytes, message: str) -> None:
    with pytest.raises(TransportError, match=message):
        _parse_response(raw)
    # the same malformed payload through the transport raises the same error
    transport, _ = _transport(FakeResponse(raw))
    with pytest.raises(TransportError, match=message):
        transport.call(URL, "eth_call", [])


def test_rpc_error_classification() -> None:
    with pytest.raises(RpcError) as excinfo:
        _parse_response(b'{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"boom","data":{"x":1}}}')
    err = excinfo.value
    assert type(err) is RpcError
    assert (err.code, err.message, err.data) == (-32000, "boom", {"x": 1})
    assert str(err) == "JSON-RPC error -32000: boom"
    assert isinstance(err, ProviderError) and isinstance(err, Exception)


@pytest.mark.parametrize(
    ("code", "message"),
    [
        (3, "execution error"),
        (3, ""),
        (-32000, "execution reverted"),
        (-32000, "Execution Reverted: reason"),
        (-32000, "REVERT inside"),
        (-32603, "reverted by EVM"),
    ],
)
def test_revert_detection(code: int, message: str) -> None:
    payload = json.dumps({"jsonrpc": "2.0", "id": 1, "error": {"code": code, "message": message}}).encode()
    with pytest.raises(RevertError) as excinfo:
        _parse_response(payload)
    err = excinfo.value
    assert isinstance(err, RpcError)
    assert (err.code, err.message) == (code, message)


@pytest.mark.parametrize("message", ["out of gas", "nonce too low", "execution error", ""])
def test_other_errors_are_not_reverts(message: str) -> None:
    payload = json.dumps({"jsonrpc": "2.0", "id": 1, "error": {"code": -32000, "message": message}}).encode()
    with pytest.raises(RpcError) as excinfo:
        _parse_response(payload)
    assert type(excinfo.value) is RpcError


def test_error_envelope_with_extra_fields_tolerated() -> None:
    with pytest.raises(RpcError, match="boom"):
        _parse_response(
            b'{"jsonrpc":"2.0","id":1,"error":{"code":-1,"message":"boom","extra":true},"extra":"x"}'
        )


# ---------------------------------------------------------------------------
# Response cap and HTTP/network failures
# ---------------------------------------------------------------------------


def test_response_at_cap_is_accepted_and_one_over_is_rejected() -> None:
    doc = _envelope("0x" + "00" * 16)
    limit = len(doc)
    transport, _ = _transport(FakeResponse(doc), max_response_bytes=limit)
    assert transport.call(URL, "eth_call", []) == "0x" + "00" * 16

    over = doc + b" "  # still valid JSON whitespace, one byte over the cap
    transport, _ = _transport(FakeResponse(over), max_response_bytes=limit)
    with pytest.raises(ResponseTooLarge, match="exceeds"):
        transport.call(URL, "eth_call", [])
    assert isinstance(ResponseTooLarge("x"), ProviderError)


def test_response_cap_streamed_chunks() -> None:
    doc = _envelope("0x2a")
    limit = len(doc)
    chunks = [doc[:10], doc[10:20], doc[20:], b" "]
    transport, _ = _transport(FakeResponse(chunks=chunks), max_response_bytes=limit)
    with pytest.raises(ResponseTooLarge):
        transport.call(URL, "eth_call", [])
    # exactly the cap across chunks succeeds
    transport, _ = _transport(FakeResponse(chunks=[doc[:10], doc[10:], b"x"]), max_response_bytes=limit)
    # trailing "x" is ignored because read(limit + 1) only sees the first limit+1
    # bytes: the extra byte is exactly at index limit, so it is detected.
    with pytest.raises(ResponseTooLarge):
        transport.call(URL, "eth_call", [])
    transport, _ = _transport(FakeResponse(chunks=[doc[:10], doc[10:]]), max_response_bytes=limit)
    assert transport.call(URL, "eth_call", []) == "0x2a"


def test_declared_content_length_over_cap_is_rejected_before_read() -> None:
    body = _envelope("0x1")
    response = FakeResponse(body, {"Content-Length": str(len(body) + 10)})
    transport, _ = _transport(response, max_response_bytes=len(body))
    with pytest.raises(ResponseTooLarge, match="Content-Length"):
        transport.call(URL, "eth_call", [])
    assert response.read_sizes == []
    assert response.exited is True


def test_declared_content_length_malformed_or_small_is_not_trusted() -> None:
    body = _envelope("0x1")
    # unparseable Content-Length: ignored, the streaming cap still applies
    for declared in ("not-a-number", "", "1.5"):
        response = FakeResponse(body, {"Content-Length": declared})
        transport, _ = _transport(response, max_response_bytes=len(body))
        assert transport.call(URL, "eth_call", []) == "0x1"
        response = FakeResponse(body + b" ", {"Content-Length": declared})
        transport, _ = _transport(response, max_response_bytes=len(body))
        with pytest.raises(ResponseTooLarge):
            transport.call(URL, "eth_call", [])
    # declared too small: not trusted; body at the cap still parses
    response = FakeResponse(body, {"Content-Length": "1"})
    transport, _ = _transport(response, max_response_bytes=len(body))
    assert transport.call(URL, "eth_call", []) == "0x1"
    # header lookup is case-insensitive
    response = FakeResponse(body, {"content-length": str(len(body) + 1)})
    transport, _ = _transport(response, max_response_bytes=len(body))
    with pytest.raises(ResponseTooLarge):
        transport.call(URL, "eth_call", [])


def test_default_cap_is_four_mib() -> None:
    assert MAX_RESPONSE_BYTES == 4 * 1024 * 1024
    body = b" " * MAX_RESPONSE_BYTES + b"{}"
    transport, opener = _transport(FakeResponse(body))
    with pytest.raises(ResponseTooLarge):
        transport.call(URL, "eth_call", [])
    assert len(opener.calls) == 1


def test_http_error_is_wrapped_as_transport_error() -> None:
    fp = io.BytesIO(b"upstream failure")
    http_error = urllib.error.HTTPError(URL, 503, "Service Unavailable", FakeHeaders({}), fp)  # type: ignore[arg-type]
    transport, _ = _transport(http_error)
    with pytest.raises(TransportError, match="HTTP error 503") as excinfo:
        transport.call(URL, "eth_call", [])
    assert excinfo.value.__cause__ is http_error
    assert fp.closed  # HTTPError.close() was called


@pytest.mark.parametrize(
    ("exc", "fragment"),
    [
        (urllib.error.URLError("connection refused"), "provider request failed"),
        (TimeoutError("timed out"), "provider request failed"),
        (OSError("network down"), "provider request failed"),
        (http.client.RemoteDisconnected("gone"), "provider request failed"),
        (http.client.IncompleteRead(b"x"), "provider request failed"),
    ],
)
def test_network_failures_are_wrapped_as_transport_error(exc: BaseException, fragment: str) -> None:
    transport, _ = _transport(exc)
    with pytest.raises(TransportError, match=fragment) as excinfo:
        transport.call(URL, "eth_call", [])
    assert excinfo.value.__cause__ is exc


def test_read_failure_is_wrapped_and_context_exited() -> None:
    response = FakeResponse(read_error=OSError("connection reset"))
    transport, _ = _transport(response)
    with pytest.raises(TransportError, match="provider request failed"):
        transport.call(URL, "eth_call", [])
    assert response.exited is True


def test_parse_failure_still_exits_context_manager() -> None:
    response = FakeResponse(b"not json")
    transport, _ = _transport(response)
    with pytest.raises(TransportError):
        transport.call(URL, "eth_call", [])
    assert response.entered and response.exited
