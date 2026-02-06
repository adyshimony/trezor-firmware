"""
Miniscript signing integration.

Provides functions for integrating miniscript-based inputs/outputs with
the existing Bitcoin transaction signing pipeline.
"""

from trezor.crypto.hashlib import sha256
from trezor.wire import DataError

from .compiler import compile_to_witness_script
from .policy import WalletPolicy
from .satisfier import SatisfactionContext, satisfy


def create_miniscript_witness(
    policy: WalletPolicy,
    change: int,
    address_index: int,
    signatures: dict[bytes, bytes],
    preimages: dict[bytes, bytes] | None = None,
    check_older: object = None,
    check_after: object = None,
) -> list[bytes]:
    """Create the full witness stack for a miniscript input.

    Args:
        policy: The wallet policy for this input.
        change: 0 for receive, 1 for change.
        address_index: Address index.
        signatures: Map of pubkey -> DER signature (with sighash byte).
        preimages: Optional map of hash -> preimage.
        check_older: Optional callable for sequence lock validation.
        check_after: Optional callable for locktime validation.

    Returns:
        List of witness stack items, ending with the witness script.
    """
    from .parser import parse

    # Get the witness script
    witness_script = policy.get_witness_script(change, address_index)

    # Parse the miniscript expression
    ms_expr = policy._extract_miniscript()
    node = parse(ms_expr)

    # Create satisfaction context
    ctx = SatisfactionContext(
        signatures=signatures,
        preimages=preimages or {},
        check_older=check_older,
        check_after=check_after,
    )

    # Derive keys for this address
    derived_keys = policy._derive_keys(change, address_index)

    # Satisfy the miniscript
    stack_items = satisfy(node, ctx, derived_keys)
    if stack_items is None:
        raise DataError("Cannot satisfy miniscript with available data")

    # Full witness: satisfaction items + witness script
    return stack_items + [witness_script]


def write_miniscript_witness(
    w: object,
    witness_items: list[bytes],
) -> None:
    """Write the miniscript witness to a writer.

    Args:
        w: Writer (bytearray-like with append and extend).
        witness_items: List of witness stack items (from create_miniscript_witness).
    """
    from apps.common.writers import write_compact_size

    # Number of witness stack items
    write_compact_size(w, len(witness_items))

    # Each item: length-prefixed bytes
    for item in witness_items:
        write_compact_size(w, len(item))
        w.extend(item)


def verify_miniscript_output(
    policy: WalletPolicy,
    change: int,
    address_index: int,
    script_pubkey: bytes,
) -> bool:
    """Verify that a scriptPubKey matches a miniscript policy at the given derivation.

    Args:
        policy: The wallet policy.
        change: 0 for receive, 1 for change.
        address_index: Address index.
        script_pubkey: The scriptPubKey to verify.

    Returns:
        True if the scriptPubKey matches.
    """
    expected = policy.get_script_pubkey(change, address_index)
    return script_pubkey == expected


def compute_miniscript_script_code(
    policy: WalletPolicy,
    change: int,
    address_index: int,
) -> bytes:
    """Compute the scriptCode for BIP-143 signing of a miniscript input.

    For P2WSH, the scriptCode is the witness script serialized as:
    <varint length> <witness script>

    Args:
        policy: The wallet policy.
        change: 0 for receive, 1 for change.
        address_index: Address index.

    Returns:
        The scriptCode bytes for BIP-143 sig hashing.
    """
    witness_script = policy.get_witness_script(change, address_index)
    return witness_script
