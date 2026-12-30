# Storage layouts (TAP-21 §7.1–§7.5)

This document describes the TAP-21 storage layout slot arithmetic implemented
in `tap21_verify.layouts`. All slot helpers are pure functions of their
arguments; `compute_slots` composes them for one site resolution.

## Slot constants

| Constant | Meaning |
|---|---|
| `MODULUS` | `2**256`: all slot arithmetic is mod `2**256` |
| `IMPLEMENTATION_SLOT` | ERC-1967 implementation slot constant for the factory and site store contracts |
| `BEACON_SLOT` | slot in the processor account holding the beacon address |
| `ERC721_BASE` | base of the `ownerOf` mapping (ERC-7201 namespace base) |
| `OWNER_OF_MAPPING_SLOT` | `(ERC721_BASE + 2) % MODULUS`: the `ownerOf` mapping slot |
| `CPU_COUNT_SLOT` (6) | slot holding the factory's `cpuCount` word |
| `BEACON_IMPLEMENTATION_SLOT` (1) | ERC-1967 implementation slot constant for the beacon contract |
| `MAX_CONTENT_CHUNKS` (4096) | resource bound when reading a long Solidity string from proven slots |

Address words must be 20 bytes: the upper 96 bits of the 32-byte word must be
zero, otherwise the word does not decode as an address (TAP-21 §1, §7.1).

## Slots for a site

```python
from tap21_verify.layouts import compute_slots

slots = compute_slots(
    chain_id=56,
    container="0x86ddaef00401e3f10418398d67d7189fc458ea95",
    path="index.html",
    token_id=4246,
    processor="0x50a994e71615474b55559ff4f500928fbc339dd9",
    processor_number=0,
)
slots.to_dict()
```

`compute_slots(chain_id, container, path, *, token_id=None, processor=None,
processor_number=None)` returns a `LayoutSlots` dataclass with `site`,
`files` and `file` slots always present, plus `cpu_at`, `is_cpu` and
`owner_of` when the corresponding inputs are supplied. `LayoutSlots`
exposes `chunk_count` (equals `file`), `size_and_updated_at`
(`(file + 1) % MODULUS`), `sha256_hash` (`(file + 2) % MODULUS`) and
`content_type` (`(file + 3) % MODULUS`) as convenience properties.

## Formulas

- Site record slot: `S = site_record_slot(container)` = `keccak256(uint256(c) || uint256(1))`
- Files mapping slot: `files_mapping_slot(container)` = `(S + 2) % MODULUS`
- File record slot: `F = file_record_slot(container, path)` = `keccak256(keccak256(p) || uint256(S + 2))`, where `p` is the UTF-8 path
- CPU count slot: `CPU_COUNT_SLOT` (constant 6)
- CPU-at slots: `cpu_at_slot(index)` = `keccak256(uint256(6)) + index` (mod `2**256`)
- isCPU slot: `is_cpu_slot(processor)` = `keccak256(uint256(a) || uint256(7))`
- ownerOf slot: `owner_of_slot(token_id)` = `keccak256(uint256(t) || uint256(OWNER_OF_MAPPING_SLOT))`
- beacon implementation slot: `BEACON_IMPLEMENTATION_SLOT` (constant 1)

`slot_hex(slot)` renders any slot as canonical 32-byte hex: `"0x"` plus 64
lowercase hex digits.

## `fileInfo` decoding (TAP-21 §7.4)

`decode_file_info(get_word, file_slot, *, max_chunks=MAX_CONTENT_CHUNKS)`
reads the file slot `F = file_record_slot(container, path)` and:

- the chunk count word at `F`;
- the `sizeAndUpdatedAt` word at `(F + 1) % MODULUS` (low 32 bits: size,
  next 40 bits: updatedAt);
- the `sha256Hash` word at `(F + 2) % MODULUS`;
- the content word at `(F + 3) % MODULUS`.

The content word encodes the `contentType`:

- even (bit 0 == 0): short string; `length = (content_word & 0xFF) // 2`;
  a length above 31 raises `LayoutError`; the string bytes are the low
  `length` bytes of the word;
- odd (bit 0 == 1): long string; `length = (content_word - 1) // 2`;
  `chunks = (length + 31) // 32`; if `chunks > max_chunks` (default
  `MAX_CONTENT_CHUNKS = 4096`) it raises `LayoutUnavailable`;
  the string bytes come from the chunk slots returned by
  `content_type_chunk_slots(F, content_word)`, which are
  `(keccak256(uint256(F + 3)) + k) % MODULUS` for `k in range(chunks)`
  (32 bytes per slot), truncated to `length`.

An invalid UTF-8 string raises `LayoutError`.

## Gates (TAP-21 §7.2–§7.5)

`tap21_verify.gates.evaluate_gates(chain, *, factory, site_store, processor,
beacon)` compares the proven values against the chain spec:

- factory implementation (word at `IMPLEMENTATION_SLOT` in the factory
  account) == `chain.factory_implementation`;
- site store implementation (same slot) == `chain.site_store_implementation`;
- processor code hash == `chain.processor_code_hash`;
- processor beacon address (word at `BEACON_SLOT` in the processor
  account) == `chain.beacon`;
- beacon code hash == `chain.beacon_code_hash` and beacon implementation
  (word at `BEACON_IMPLEMENTATION_SLOT`) == `chain.beacon_implementation`.

A read whose layout cannot be decoded, or whose gate fails, is never
`proof-verified`; its outcome is `proof-unavailable` with reason
`gate-failed` or `layout-error` (TAP-21 §8.2).
