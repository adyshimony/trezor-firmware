"""
BIP-388 Wallet Policy support for Miniscript.

Wallet policies separate the descriptor template from the key information,
making it practical for hardware wallets to display and verify complex
miniscript-based descriptors.

A wallet policy consists of:
- A descriptor template with @N key placeholders (e.g., "wsh(and_v(v:pk(@0),older(12960)))")
- A list of key expressions (e.g., ["[fingerprint/path]xpub/0/*", ...])
- A policy name for on-device identification
- An HMAC for re-verification without re-displaying the full policy

The registration flow:
1. Host sends RegisterMiniscriptPolicy with template, keys, and name.
2. Device validates the miniscript, computes the HMAC.
3. Device displays the policy to the user for confirmation.
4. If confirmed, device returns the HMAC.
5. For subsequent signing, the host includes the HMAC to prove registration.
"""

from trezor.crypto.hashlib import sha256
from trezor.wire import DataError

from .compiler import compile_to_witness_script
from .parser import parse


class WalletPolicy:
    """Represents a BIP-388 wallet policy."""

    __slots__ = (
        "name",
        "descriptor_template",
        "keys",
        "key_origins",
        "hmac",
    )

    def __init__(
        self,
        name: str,
        descriptor_template: str,
        keys: list[bytes],
        key_origins: list[str],
    ) -> None:
        self.name = name
        self.descriptor_template = descriptor_template
        self.keys = keys  # list of 33-byte compressed pubkeys (derived)
        self.key_origins = key_origins  # list of "[fingerprint/path]xpub" strings
        self.hmac = b""

    def validate(self) -> None:
        """Validate the miniscript in the descriptor template."""
        ms_expr = self._extract_miniscript()
        # Parse to validate syntax
        node = parse(ms_expr)
        # Compile to validate semantics
        script = compile_to_witness_script(ms_expr, self.keys)
        if len(script) > 3600:
            raise DataError("Miniscript too large for P2WSH (>3600 bytes)")

    def _extract_miniscript(self) -> str:
        """Extract the miniscript expression from the descriptor template.

        Supports wsh(...) descriptors.
        """
        tmpl = self.descriptor_template.strip()
        if tmpl.startswith("wsh(") and tmpl.endswith(")"):
            return tmpl[4:-1]
        raise DataError(
            "Unsupported descriptor template (expected wsh(...))"
        )

    def get_witness_script(self, change: int, address_index: int) -> bytes:
        """Derive the witness script for a specific address.

        Args:
            change: 0 for receive, 1 for change.
            address_index: Address index in the derivation.

        Returns:
            The compiled witness script bytes.
        """
        derived_keys = self._derive_keys(change, address_index)
        ms_expr = self._extract_miniscript()
        return compile_to_witness_script(ms_expr, derived_keys)

    def _derive_keys(self, change: int, address_index: int) -> list[bytes]:
        """Derive keys for a specific change/index pair.

        In a full implementation, this would derive child keys from the
        xpubs at the /<change>/<index> path. For now, returns the base keys.
        """
        # In production, each key origin specifies an xpub and the template
        # specifies the derivation suffix (e.g., /<0;1>/*).
        # The device would derive the child pubkey for each xpub.
        return self.keys

    def get_script_pubkey(self, change: int, address_index: int) -> bytes:
        """Get the P2WSH scriptPubKey for a specific address.

        Returns:
            bytes: 0x00 0x20 <32-byte-SHA256(witness_script)>
        """
        witness_script = self.get_witness_script(change, address_index)
        script_hash = sha256(witness_script).digest()
        # P2WSH: OP_0 <32-byte-hash>
        result = bytearray(34)
        result[0] = 0x00  # witness version 0
        result[1] = 0x20  # push 32 bytes
        result[2:34] = script_hash
        return bytes(result)

    def compute_hmac(self, secret: bytes) -> bytes:
        """Compute the HMAC for this wallet policy using the device secret.

        This HMAC is used to verify a previously registered policy
        without requiring the user to re-confirm the full descriptor.
        """
        import hmac

        msg = self._policy_digest()
        return hmac.new(secret, msg, sha256).digest()

    def _policy_digest(self) -> bytes:
        """Compute the canonical digest of this wallet policy."""
        h = sha256()
        h.update(self.name.encode())
        h.update(self.descriptor_template.encode())
        for ko in self.key_origins:
            h.update(ko.encode())
        return h.digest()

    def get_address(self, change: int, address_index: int, hrp: str) -> str:
        """Get the bech32 address for a specific change/index pair."""
        from trezor.crypto import bech32

        witness_script = self.get_witness_script(change, address_index)
        script_hash = sha256(witness_script).digest()
        address = bech32.encode(hrp, 0, script_hash)
        if address is None:
            raise DataError("Failed to encode bech32 address")
        return address


def parse_key_origin(key_origin: str) -> tuple[int, list[int], str]:
    """Parse a key origin string like "[deadbeef/44h/0h/0h]xpub...".

    Returns:
        (fingerprint, derivation_path, xpub_string)
    """
    if not key_origin.startswith("["):
        raise DataError("Key origin must start with '['")

    bracket_end = key_origin.find("]")
    if bracket_end == -1:
        raise DataError("Key origin missing closing ']'")

    origin_info = key_origin[1:bracket_end]
    xpub = key_origin[bracket_end + 1 :]

    parts = origin_info.split("/")
    if len(parts) < 1:
        raise DataError("Key origin missing fingerprint")

    try:
        fingerprint = int(parts[0], 16)
    except ValueError:
        raise DataError("Invalid fingerprint in key origin")

    path = []
    for p in parts[1:]:
        hardened = p.endswith("h") or p.endswith("'")
        if hardened:
            p = p[:-1]
        try:
            idx = int(p)
        except ValueError:
            raise DataError("Invalid path element in key origin")
        if hardened:
            idx |= 0x80000000
        path.append(idx)

    return fingerprint, path, xpub


def validate_policy_keys(
    key_origins: list[str],
    root_fingerprint: int,
) -> int:
    """Validate key origins and find which key belongs to this device.

    Returns the index of the key that belongs to this device,
    or -1 if none found.
    """
    our_key_index = -1
    for i, ko in enumerate(key_origins):
        fp, _path, _xpub = parse_key_origin(ko)
        if fp == root_fingerprint:
            if our_key_index != -1:
                raise DataError(
                    "Multiple keys with device fingerprint in policy"
                )
            our_key_index = i
    return our_key_index
