"""
Handler for GetMiniscriptAddress message.

Derives and returns an address for a registered miniscript wallet policy.
Verifies the HMAC to ensure the policy was previously approved by the user.
"""

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from trezor.messages import Address, GetMiniscriptAddress


async def get_miniscript_address(
    msg: GetMiniscriptAddress,
) -> Address:
    from trezor import wire
    from trezor.messages import Address
    from trezor.ui.layouts import show_address

    from apps.common import coininfo
    from apps.common.keychain import get_keychain
    from apps.common.paths import AlwaysMatchingSchema

    from .miniscript.policy import WalletPolicy, parse_key_origin

    coin_name = msg.coin_name or "Bitcoin"
    coin = coininfo.by_name(coin_name)

    if not coin.segwit or not coin.bech32_prefix:
        raise wire.ProcessError("Segwit not enabled on this coin")

    # Reconstruct the wallet policy
    keychain = await get_keychain(coin.curve_name, [AlwaysMatchingSchema])

    derived_keys: list[bytes] = []
    key_origin_strs: list[str] = []

    for i, ko in enumerate(msg.key_origins):
        fingerprint, path, xpub_str = parse_key_origin(ko)
        key_origin_strs.append(ko)

        if fingerprint == keychain.root_fingerprint():
            node = keychain.derive(path)
            derived_keys.append(node.public_key())
        else:
            from trezor.crypto import bip32

            try:
                node = bip32.deserialize(xpub_str, coin.xpub_magic, False)
                derived_keys.append(node.public_key())
            except Exception:
                raise wire.DataError(f"Invalid xpub in key origin {i}")

    policy = WalletPolicy(
        name=msg.policy_name,
        descriptor_template=msg.descriptor_template,
        keys=derived_keys,
        key_origins=key_origin_strs,
    )

    # Verify the HMAC
    secret_node = keychain.derive([])
    hmac_secret = secret_node.private_key()
    expected_hmac = policy.compute_hmac(hmac_secret)

    if msg.policy_hmac != expected_hmac:
        raise wire.DataError(
            "Invalid policy HMAC. Register the policy first."
        )

    # Derive the address
    address = policy.get_address(
        msg.change, msg.address_index, coin.bech32_prefix
    )

    if msg.show_display:
        await show_address(
            address,
            case_sensitive=False,
            title=f"{msg.policy_name}",
            chunkify=bool(msg.chunkify),
        )

    return Address(address=address)
