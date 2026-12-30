"""Chain registry for TAP-21 §7.3-§7.5 and TAP-10 §2.1."""
from __future__ import annotations

from dataclasses import dataclass

from .errors import ConfigurationError
from .hex import normalize_address


@dataclass(frozen=True)
class ChainSpec:
    """Constants TAP-21 relies on for one chain."""

    chain_id: int
    name: str
    short_name: str
    finality_tag: str
    max_pin_lag: int
    factory: str
    factory_implementation: str
    site_store: str
    site_store_implementation: str
    processor_code_hash: str
    beacon: str
    beacon_code_hash: str
    beacon_implementation: str


def _spec(
    chain_id: int,
    name: str,
    short_name: str,
    finality_tag: str,
    max_pin_lag: int,
    factory: str,
    factory_implementation: str,
    site_store: str,
    site_store_implementation: str,
    processor_code_hash: str,
    beacon: str,
    beacon_code_hash: str,
    beacon_implementation: str,
) -> ChainSpec:
    return ChainSpec(
        chain_id=chain_id,
        name=name,
        short_name=short_name,
        finality_tag=finality_tag,
        max_pin_lag=max_pin_lag,
        factory=normalize_address(factory),
        factory_implementation=normalize_address(factory_implementation),
        site_store=normalize_address(site_store),
        site_store_implementation=normalize_address(site_store_implementation),
        processor_code_hash=processor_code_hash.lower(),
        beacon=normalize_address(beacon),
        beacon_code_hash=beacon_code_hash.lower(),
        beacon_implementation=normalize_address(beacon_implementation),
    )


_BSC = _spec(
    56,
    "BNB Smart Chain",
    "bnb",
    "finalized",
    400,
    "0x68224F668083c29e9800Be2a646d42d18cedF7e2",
    "0xa68cCF4931d98ad0A4BE15eE40542eDc0DEc6422",
    "0xd006ffdd5Ae313B17729621A00999cD3C71CE5e6",
    "0x1d279D138A4D803378a7d4557c056f1beD53c261",
    "0xd8c4b0216e0aadd615fbd134465b6af060a11769edc7c844d8f14d1b8a783992",
    "0xf8D6d8EB894d6971c8976Ad8b4971cbEFE028156",
    "0x964014cd563c5bc62e1f8a3b2995969d6385f25da1e4efa353a01a62e0b75cca",
    "0x8E1D125Def6d3826C278299273a0760D47626068",
)

_BASE = _spec(
    8453,
    "Base",
    "base",
    "safe",
    150,
    "0x1f09DAeFA827f02CBb40967cc91b259763760761",
    "0x74956236Ab64eD143933040B4137E8A352e4d17b",
    "0xd6EFb7adCc9c83dC4924Ad56f6a8E4e969b9ADB6",
    "0xa85c4143d1D4A77f54b8e4ecC9E6D1418Afea45f",
    "0x57aa306fd0be97087da3534e03398f5ff4efd533b5be4e45a405ce86fa6717d5",
    "0xf70d1ed4f62CF3780157B0b421b7E2F45bD0991C",
    "0xc7cc9854e1465f48d6d8d6d220c04efa6509939832930be4b04ee7fe86575362",
    "0x977f217887E085D298Cb3819cDAD5A0ee35F29B2",
)

_XLAYER = _spec(
    196,
    "X Layer",
    "xlayer",
    "safe",
    300,
    "0x1f09DAeFA827f02CBb40967cc91b259763760761",
    "0x74956236Ab64eD143933040B4137E8A352e4d17b",
    "0xd6EFb7adCc9c83dC4924Ad56f6a8E4e969b9ADB6",
    "0xa85c4143d1D4A77f54b8e4ecC9E6D1418Afea45f",
    "0x57aa306fd0be97087da3534e03398f5ff4efd533b5be4e45a405ce86fa6717d5",
    "0xf70d1ed4f62CF3780157B0b421b7E2F45bD0991C",
    "0xc7cc9854e1465f48d6d8d6d220c04efa6509939832930be4b04ee7fe86575362",
    "0x977f217887E085D298Cb3819cDAD5A0ee35F29B2",
)

CHAINS: dict[int, ChainSpec] = {56: _BSC, 8453: _BASE, 196: _XLAYER}
SUPPORTED_CHAIN_IDS: tuple[int, ...] = (56, 8453, 196)


def get_chain(chain_id: int) -> ChainSpec:
    """Return the registry entry for *chain_id* or raise :class:`ConfigurationError`."""
    if isinstance(chain_id, bool) or not isinstance(chain_id, int) or chain_id not in CHAINS:
        raise ConfigurationError(f"unsupported chain id {chain_id!r}; supported: 56, 8453, 196")
    return CHAINS[chain_id]
