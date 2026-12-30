"""Exception hierarchy for tap21-verify.

Untrusted proof material (RLP, trie nodes, proof answers, words) is rejected with
a subclass of :class:`Reject`.  Operational failures (configuration, capture
documents, RPC/transport) use separate :class:`Tap21Error` branches so callers
can always distinguish "this proof is invalid" from "the tool could not run".
"""
from __future__ import annotations

from typing import Any


class Tap21Error(Exception):
    """Base class for operational errors raised by the library or CLI."""


class Reject(Tap21Error, ValueError):
    """A malformed or invalid proof input (TAP-21 §4-§7.1)."""


class InvalidRlp(Reject):
    """Non-canonical or malformed RLP (TAP-21 §4)."""


class InvalidTrie(Reject):
    """Invalid Merkle-Patricia proof (TAP-21 §5)."""


class InvalidProof(Reject):
    """Invalid EIP-1186 account or storage proof answer (TAP-21 §6)."""


class InvalidWord(Reject):
    """A value that is not a 32-byte word (TAP-21 §1, §7.1)."""


class LayoutError(Reject):
    """A proven word cannot be decoded by the TAP-21 §7 layout."""


class LayoutUnavailable(Tap21Error):
    """A slot needed by a layout is not available in the proven data."""


class ConfigurationError(Tap21Error):
    """Invalid command-line or library configuration."""


class CaptureError(Tap21Error):
    """A capture document is structurally invalid."""


class ProviderError(Tap21Error):
    """An RPC provider failed, refused or returned an unusable response."""


class RpcError(ProviderError):
    """A JSON-RPC error object returned by a provider."""

    def __init__(self, code: int, message: str, data: Any = None) -> None:
        super().__init__(f"JSON-RPC error {code}: {message}")
        self.code = code
        self.message = message
        self.data = data


class RevertError(RpcError):
    """A JSON-RPC error that reports an EVM execution revert."""


class TransportError(ProviderError):
    """A network, timeout or malformed-envelope failure."""


class ResponseTooLarge(ProviderError):
    """A provider response exceeded the 4 MiB cap (TAP-21 §9.2)."""


class AbiError(ProviderError, ValueError):
    """A contract call result could not be decoded by the expected ABI."""
