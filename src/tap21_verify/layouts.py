"""TAP-21 §7 storage layouts: slot arithmetic and fileInfo decoding."""
from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from .chains import get_chain
from .errors import LayoutError, LayoutUnavailable, Reject
from .hex import is_uint256, normalize_address, to_hex
from .keccak import keccak256

MODULUS = 1 << 256

# TAP-21 §7.1 (ERC-1967 slots) and §7.5 (ERC-7201 namespace base).
IMPLEMENTATION_SLOT = int("360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc", 16)
BEACON_SLOT = int("a3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50", 16)
ERC721_BASE = int("80bb2b638cc20bc4d0a60d66940f3ab4a00c1d7b313497ca82fb0b4ab0079300", 16)
OWNER_OF_MAPPING_SLOT = (ERC721_BASE + 2) % MODULUS
CPU_COUNT_SLOT = 6
BEACON_IMPLEMENTATION_SLOT = 1

#: Resource bound for reading a long Solidity string from proven slots.
MAX_CONTENT_CHUNKS = 4096


def uint256_bytes(value: int) -> bytes:
    """32-byte big-endian encoding of a uint256 (validated, not reduced)."""
    if not is_uint256(value):
        raise Reject("uint256 value out of range")
    return value.to_bytes(32, "big")


def _address_int(value: object) -> int:
    return int(normalize_address(value), 16)


def site_record_slot(container: object) -> int:
    """``S = keccak256(uint256(c) || uint256(1))`` (TAP-21 §7.4)."""
    return int.from_bytes(keccak256(uint256_bytes(_address_int(container)) + uint256_bytes(1)), "big")


def files_mapping_slot(container: object) -> int:
    """``S + 2`` (mod 2^256): the ``mapping(bytes32 => File)`` slot."""
    return (site_record_slot(container) + 2) % MODULUS


def file_record_slot(container: object, path: str) -> int:
    """``F = keccak256(keccak256(p) || uint256(S + 2))`` (TAP-21 §7.4)."""
    if not isinstance(path, str):
        raise Reject("path must be a string")
    container_value = _address_int(container)
    s = int.from_bytes(keccak256(uint256_bytes(container_value) + uint256_bytes(1)), "big")
    files_slot = (s + 2) % MODULUS
    path_hash = keccak256(path.encode("utf-8"))
    return int.from_bytes(keccak256(path_hash + uint256_bytes(files_slot)), "big")


def cpu_at_slot(index: int) -> int:
    """``keccak256(uint256(6)) + index`` (mod 2^256) (TAP-21 §7.3)."""
    if not is_uint256(index):
        raise Reject("processor number out of range")
    return (int.from_bytes(keccak256(uint256_bytes(CPU_COUNT_SLOT)), "big") + index) % MODULUS


def is_cpu_slot(processor: object) -> int:
    """``keccak256(uint256(a) || uint256(7))`` (TAP-21 §7.3)."""
    return int.from_bytes(keccak256(uint256_bytes(_address_int(processor)) + uint256_bytes(7)), "big")


def owner_of_slot(token_id: int) -> int:
    """``keccak256(uint256(t) || uint256(ERC721_base + 2))`` (TAP-21 §7.5)."""
    if not is_uint256(token_id):
        raise Reject("token id out of range")
    return int.from_bytes(keccak256(uint256_bytes(token_id) + uint256_bytes(OWNER_OF_MAPPING_SLOT)), "big")


def slot_hex(slot: int) -> str:
    """Canonical 32-byte slot hex: ``0x`` plus 64 lowercase hex digits."""
    if not is_uint256(slot):
        raise Reject("slot out of range")
    return "0x" + format(slot, "064x")


@dataclass(frozen=True)
class LayoutSlots:
    """Slots required by a TAP-21 §8.1 read set for one site."""

    site: int
    files: int
    file: int
    cpu_at: int | None = None
    is_cpu: int | None = None
    owner_of: int | None = None

    @property
    def chunk_count(self) -> int:
        return self.file

    @property
    def size_and_updated_at(self) -> int:
        return (self.file + 1) % MODULUS

    @property
    def sha256_hash(self) -> int:
        return (self.file + 2) % MODULUS

    @property
    def content_type(self) -> int:
        return (self.file + 3) % MODULUS

    def to_dict(self) -> dict[str, str]:
        """Vector-compatible slot map (all 32-byte hex)."""
        out: dict[str, str] = {
            "site": slot_hex(self.site),
            "files": slot_hex(self.files),
            "file": slot_hex(self.file),
            "chunkCount": slot_hex(self.chunk_count),
            "sizeAndUpdatedAt": slot_hex(self.size_and_updated_at),
            "sha256Hash": slot_hex(self.sha256_hash),
            "contentType": slot_hex(self.content_type),
            "cpuCount": slot_hex(CPU_COUNT_SLOT),
        }
        if self.cpu_at is not None:
            out["cpuAt"] = slot_hex(self.cpu_at)
        if self.is_cpu is not None:
            out["isCPU"] = slot_hex(self.is_cpu)
        if self.owner_of is not None:
            out["ownerOf"] = slot_hex(self.owner_of)
        return out


def compute_slots(
    chain_id: int,
    container: object,
    path: str,
    *,
    token_id: int | None = None,
    processor: object | None = None,
    processor_number: int | None = None,
) -> LayoutSlots:
    """Compute the TAP-21 §7 slots for the given inputs.

    Site-store slots are always present.  ``cpuAt``, ``isCPU`` and ``ownerOf``
    are filled when their inputs (processor number, processor contract, token
    id) are supplied.  ``token_id``/``processor_number`` default to ``None`` so
    the CLI can show the always-defined slots on their own.
    """
    get_chain(chain_id)
    if not isinstance(path, str):
        raise Reject("path must be a string")
    site = site_record_slot(container)
    files = (site + 2) % MODULUS
    file_slot = file_record_slot(container, path)
    cpu_at: int | None = None
    is_cpu: int | None = None
    owner_of: int | None = None
    if processor_number is not None:
        cpu_at = cpu_at_slot(processor_number)
    if processor is not None:
        is_cpu = is_cpu_slot(processor)
    if token_id is not None:
        owner_of = owner_of_slot(token_id)
    return LayoutSlots(site=site, files=files, file=file_slot, cpu_at=cpu_at, is_cpu=is_cpu, owner_of=owner_of)


def _proven(get_word: Callable[[int], int], slot: int) -> int:
    word = get_word(slot)
    if not is_uint256(word):
        raise LayoutError("layout reader did not return a 32-byte word")
    return word


def content_type_chunk_slots(
    file_slot: int,
    content_word: int,
    *,
    max_chunks: int = MAX_CONTENT_CHUNKS,
) -> list[int] | None:
    """Slots holding a long ``contentType`` string, or ``None`` if over the chunk bound.

    The returned slots are ``keccak256(uint256(F + 3)) + k`` (mod 2^256), 32
    bytes per slot.  A short string returns an empty list.
    """
    if not is_uint256(file_slot) or not is_uint256(content_word):
        raise Reject("file slot or content word out of range")
    if content_word & 1 == 0:
        return []
    length = (content_word - 1) // 2
    chunks = (length + 31) // 32
    if chunks > max_chunks:
        return None
    data_base = int.from_bytes(keccak256(uint256_bytes((file_slot + 3) % MODULUS)), "big")
    return [(data_base + k) % MODULUS for k in range(chunks)]


def decode_file_info(
    get_word: Callable[[int], int],
    file_slot: int,
    *,
    max_chunks: int = MAX_CONTENT_CHUNKS,
) -> dict[str, Any]:
    """Decode TAP-21 §7.4 ``fileInfo`` from words supplied by *get_word*.

    ``get_word(slot)`` returns the proven 32-byte word at ``slot`` and must
    raise :class:`LayoutUnavailable` for a slot that is not proven.  Long
    Solidity strings are read from ``keccak256(uint256(F + 3)) + k`` with
    32 bytes per slot.  Invalid string encodings raise :class:`LayoutError`.
    """
    if not is_uint256(file_slot):
        raise Reject("file slot out of range")
    base_file = file_slot
    chunk_count = _proven(get_word, base_file)
    size_and_updated = _proven(get_word, (base_file + 1) % MODULUS)
    sha256_word = _proven(get_word, (base_file + 2) % MODULUS)
    content_word = _proven(get_word, (base_file + 3) % MODULUS)

    if content_word & 1 == 0:
        length = (content_word & 0xFF) // 2
        if length > 31:
            raise LayoutError("short string length exceeds 31 bytes")
        raw = content_word.to_bytes(32, "big")[:length]
    else:
        length = (content_word - 1) // 2
        chunks = (length + 31) // 32
        if chunks > max_chunks:
            raise LayoutUnavailable("contentType exceeds the supported chunk bound")
        data_base = int.from_bytes(keccak256(uint256_bytes((base_file + 3) % MODULUS)), "big")
        raw = b"".join(
            _proven(get_word, (data_base + k) % MODULUS).to_bytes(32, "big") for k in range(chunks)
        )[:length]
    try:
        content_type = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise LayoutError("contentType is not valid UTF-8") from exc

    return {
        "size": size_and_updated % (1 << 32),
        "updatedAt": (size_and_updated >> 32) % (1 << 40),
        "sha256Hash": to_hex(sha256_word.to_bytes(32, "big")),
        "chunkCount": chunk_count,
        "contentType": content_type,
    }


def decode_file_info_from_mapping(
    words: Mapping[int, int],
    file_slot: int,
    *,
    max_chunks: int = MAX_CONTENT_CHUNKS,
) -> dict[str, Any]:
    """Decode ``fileInfo`` from a mapping of proven slot -> word.

    Unlike a plain dict lookup, a slot absent from *words* is treated as not
    proven (``LayoutUnavailable``), never as a zero word.
    """

    def get_word(slot: int) -> int:
        if slot not in words:
            raise LayoutUnavailable(f"slot {slot:#x} is not proven")
        return words[slot]

    return decode_file_info(get_word, file_slot, max_chunks=max_chunks)
