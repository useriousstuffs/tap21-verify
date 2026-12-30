"""TAP-21 §7.2-§7.5 layout gates."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .chains import ChainSpec
from .hex import to_hex
from .layouts import BEACON_IMPLEMENTATION_SLOT, BEACON_SLOT, IMPLEMENTATION_SLOT
from .proof import AccountProof
from .words import address_word_hex


@dataclass(frozen=True)
class GateCheck:
    """One named gate comparison, in the shape used by the TAP-21 vectors."""

    proven: str | None
    required: str
    holds: bool

    def to_dict(self) -> dict[str, Any]:
        return {"proven": self.proven, "required": self.required, "holds": self.holds}


@dataclass(frozen=True)
class GateResults:
    """The five gate entries of TAP-21 §7.3-§7.5 for one site resolution.

    ``beaconImplementation.holds`` also requires the beacon's proven code hash
    to equal the chain's listed beacon code hash; the TAP-21 vector shape has
    no separate field for that condition.  The full §7.5 processor gate is
    ``processorCodeHash and processorBeacon and beaconImplementation``.
    """

    factory_implementation: GateCheck
    site_store_implementation: GateCheck
    processor_code_hash: GateCheck
    processor_beacon: GateCheck
    beacon_implementation: GateCheck

    @property
    def factory_holds(self) -> bool:
        return self.factory_implementation.holds

    @property
    def site_store_holds(self) -> bool:
        return self.site_store_implementation.holds

    @property
    def beacon_holds(self) -> bool:
        return self.beacon_implementation.holds

    @property
    def processor_holds(self) -> bool:
        return (
            self.processor_code_hash.holds
            and self.processor_beacon.holds
            and self.beacon_implementation.holds
        )

    def to_dict(self) -> dict[str, dict[str, Any]]:
        return {
            "factoryImplementation": self.factory_implementation.to_dict(),
            "siteStoreImplementation": self.site_store_implementation.to_dict(),
            "processorCodeHash": self.processor_code_hash.to_dict(),
            "processorBeacon": self.processor_beacon.to_dict(),
            "beaconImplementation": self.beacon_implementation.to_dict(),
        }


def _address_at(account: AccountProof | None, slot: int) -> str | None:
    """Address-word at *slot* as lowercase hex, or None if unproven/not an address."""
    if account is None:
        return None
    word = account.values.get(slot)
    if word is None:
        return None
    return address_word_hex(word)


def evaluate_gates(
    chain: ChainSpec,
    *,
    factory: AccountProof | None,
    site_store: AccountProof | None,
    processor: AccountProof | None,
    beacon: AccountProof | None,
) -> GateResults:
    """Evaluate all layout gates from verified account proofs at the pinned block."""
    factory_impl = _address_at(factory, IMPLEMENTATION_SLOT)
    factory_check = GateCheck(
        proven=factory_impl,
        required=chain.factory_implementation,
        holds=factory_impl is not None and factory_impl == chain.factory_implementation,
    )

    site_impl = _address_at(site_store, IMPLEMENTATION_SLOT)
    site_check = GateCheck(
        proven=site_impl,
        required=chain.site_store_implementation,
        holds=site_impl is not None and site_impl == chain.site_store_implementation,
    )

    processor_code = None if processor is None else to_hex(processor.code_hash)
    code_check = GateCheck(
        proven=processor_code,
        required=chain.processor_code_hash,
        holds=processor_code is not None and processor_code == chain.processor_code_hash,
    )

    processor_beacon = _address_at(processor, BEACON_SLOT)
    beacon_slot_check = GateCheck(
        proven=processor_beacon,
        required=chain.beacon,
        holds=processor_beacon is not None and processor_beacon == chain.beacon,
    )

    beacon_code_ok = beacon is not None and to_hex(beacon.code_hash) == chain.beacon_code_hash
    beacon_impl = _address_at(beacon, BEACON_IMPLEMENTATION_SLOT)
    beacon_impl_check = GateCheck(
        proven=beacon_impl,
        required=chain.beacon_implementation,
        holds=beacon_impl is not None and beacon_impl == chain.beacon_implementation and beacon_code_ok,
    )

    return GateResults(
        factory_implementation=factory_check,
        site_store_implementation=site_check,
        processor_code_hash=code_check,
        processor_beacon=beacon_slot_check,
        beacon_implementation=beacon_impl_check,
    )
