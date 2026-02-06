"""
Handler for RegisterMiniscriptPolicy message.

Validates a miniscript wallet policy, displays it to the user for
confirmation, and returns an HMAC for subsequent use.
"""

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from trezor.messages import MiniscriptPolicyRegistered, RegisterMiniscriptPolicy


async def register_miniscript_policy(
    msg: RegisterMiniscriptPolicy,
) -> MiniscriptPolicyRegistered:
    from trezor import TR, wire
    from trezor.crypto import random
    from trezor.messages import MiniscriptPolicyRegistered
    from trezor.ui.layouts import confirm_action, confirm_blob

    from apps.common import coininfo
    from apps.common.keychain import get_keychain
    from apps.common.paths import AlwaysMatchingSchema

    from .miniscript.descriptor import (
        extract_key_placeholders,
        validate_descriptor_template,
    )
    from .miniscript.policy import WalletPolicy, parse_key_origin

    coin_name = msg.coin_name or "Bitcoin"
    coin = coininfo.by_name(coin_name)

    # Validate inputs
    if not msg.policy_name:
        raise wire.DataError("Policy name is required")
    if len(msg.policy_name) > 64:
        raise wire.DataError("Policy name too long (max 64 chars)")
    if not msg.descriptor_template:
        raise wire.DataError("Descriptor template is required")
    if len(msg.descriptor_template) > 512:
        raise wire.DataError("Descriptor template too long (max 512 chars)")
    if not msg.key_origins:
        raise wire.DataError("At least one key origin is required")
    if len(msg.key_origins) > 20:
        raise wire.DataError("Too many keys (max 20)")

    # Validate descriptor template
    validate_descriptor_template(msg.descriptor_template, len(msg.key_origins))

    # Parse key origins and derive pubkeys
    keychain = await get_keychain(coin.curve_name, [AlwaysMatchingSchema])

    derived_keys: list[bytes] = []
    key_origin_strs: list[str] = []
    our_key_index = -1

    for i, ko in enumerate(msg.key_origins):
        fingerprint, path, xpub_str = parse_key_origin(ko)
        key_origin_strs.append(ko)

        if fingerprint == keychain.root_fingerprint():
            if our_key_index != -1:
                raise wire.DataError(
                    "Multiple keys with device fingerprint"
                )
            our_key_index = i
            # Derive the key from our keychain
            node = keychain.derive(path)
            derived_keys.append(node.public_key())
        else:
            # External key: deserialize from xpub
            from trezor.crypto import bip32

            try:
                node = bip32.deserialize(xpub_str, coin.xpub_magic, False)
                derived_keys.append(node.public_key())
            except Exception:
                raise wire.DataError(f"Invalid xpub in key origin {i}")

    if our_key_index == -1:
        raise wire.DataError("No key matching device fingerprint found")

    # Create and validate the wallet policy
    policy = WalletPolicy(
        name=msg.policy_name,
        descriptor_template=msg.descriptor_template,
        keys=derived_keys,
        key_origins=key_origin_strs,
    )
    policy.validate()

    # Show the policy to the user for confirmation
    await confirm_action(
        "register_miniscript",
        "Register wallet",
        description=f"Register miniscript wallet policy '{msg.policy_name}'?",
    )

    # Show the descriptor template
    await confirm_blob(
        "miniscript_descriptor",
        "Wallet policy",
        msg.descriptor_template,
        verb="Confirm",
    )

    # Show key origins
    for i, ko in enumerate(msg.key_origins):
        label = "Your key" if i == our_key_index else f"Cosigner {i}"
        # Truncate for display
        display_ko = ko if len(ko) <= 64 else ko[:32] + "..." + ko[-29:]
        await confirm_blob(
            f"miniscript_key_{i}",
            label,
            display_ko,
            verb="Confirm",
        )

    # Compute the HMAC
    # Use a device-specific secret derived from the seed
    secret_node = keychain.derive([])
    hmac_secret = secret_node.private_key()
    hmac_val = policy.compute_hmac(hmac_secret)
    policy.hmac = hmac_val

    return MiniscriptPolicyRegistered(policy_hmac=hmac_val)
