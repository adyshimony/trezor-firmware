"""
Miniscript witness satisfier.

Given a MiniscriptNode AST, signing context, and available signatures/preimages,
this module produces the witness stack needed to satisfy the miniscript.

Follows the satisfaction rules from BIP-379:
- Each fragment type has defined satisfaction and dissatisfaction witnesses.
- The satisfier picks the minimal-cost valid satisfaction.
"""

from trezor.wire import DataError

from .types import (
    FRAG_AFTER,
    FRAG_AND_B,
    FRAG_AND_V,
    FRAG_ANDOR,
    FRAG_HASH160,
    FRAG_HASH256,
    FRAG_JUST_0,
    FRAG_JUST_1,
    FRAG_MULTI,
    FRAG_OLDER,
    FRAG_OR_B,
    FRAG_OR_C,
    FRAG_OR_D,
    FRAG_OR_I,
    FRAG_PK_H,
    FRAG_PK_K,
    FRAG_RIPEMD160,
    FRAG_SHA256,
    FRAG_THRESH,
    WRAP_A,
    WRAP_C,
    WRAP_D,
    WRAP_J,
    WRAP_L,
    WRAP_N,
    WRAP_S,
    WRAP_T,
    WRAP_U,
    WRAP_V,
    MiniscriptNode,
)


class SatisfactionContext:
    """Context providing available data for witness satisfaction.

    Attributes:
        signatures: dict mapping key bytes (33-byte compressed pubkey) to
            DER-encoded signature bytes (without sighash byte).
        preimages: dict mapping hash bytes to preimage bytes.
        check_older: callable taking sequence value, returns True if satisfied.
        check_after: callable taking locktime value, returns True if satisfied.
    """

    def __init__(
        self,
        signatures: dict[bytes, bytes] | None = None,
        preimages: dict[bytes, bytes] | None = None,
        check_older: object = None,
        check_after: object = None,
    ) -> None:
        self.signatures = signatures or {}
        self.preimages = preimages or {}
        self.check_older = check_older
        self.check_after = check_after

    def has_sig(self, key: bytes) -> bool:
        return key in self.signatures

    def get_sig(self, key: bytes) -> bytes:
        return self.signatures[key]

    def has_preimage(self, hash_val: bytes) -> bool:
        return hash_val in self.preimages

    def get_preimage(self, hash_val: bytes) -> bytes:
        return self.preimages[hash_val]

    def older_satisfied(self, n: int) -> bool:
        if self.check_older is None:
            return False
        return self.check_older(n)

    def after_satisfied(self, n: int) -> bool:
        if self.check_after is None:
            return False
        return self.check_after(n)


# Satisfaction result: list of witness stack items (bytes), or None if not satisfiable
SatResult = list[bytes] | None


def _resolve_key(key_arg: str | int, keys: list[bytes] | None) -> bytes:
    """Resolve a key expression to 33-byte compressed public key."""
    if isinstance(key_arg, int):
        if keys is None or key_arg < 0 or key_arg >= len(keys):
            raise DataError("Invalid key reference")
        return keys[key_arg]
    if len(key_arg) == 66:
        result = bytearray(33)
        for i in range(33):
            result[i] = int(key_arg[i * 2 : i * 2 + 2], 16)
        return bytes(result)
    raise DataError("Invalid key in miniscript")


def satisfy(
    node: MiniscriptNode,
    ctx: SatisfactionContext,
    keys: list[bytes] | None = None,
) -> SatResult:
    """Produce the witness stack items to satisfy a miniscript expression.

    Returns a list of bytes (witness stack items) in the order they should
    appear on the witness stack, or None if the expression cannot be satisfied
    with the available data.
    """
    result = _satisfy_node(node, ctx, keys)
    return result


def dissatisfy(
    node: MiniscriptNode,
    ctx: SatisfactionContext,
    keys: list[bytes] | None = None,
) -> SatResult:
    """Produce the witness stack items to dissatisfy a miniscript expression.

    Returns a list of bytes (witness stack items), or None if the expression
    cannot be dissatisfied.
    """
    return _dissatisfy_node(node, ctx, keys)


def _satisfy_node(
    node: MiniscriptNode,
    ctx: SatisfactionContext,
    keys: list[bytes] | None,
) -> SatResult:
    """Satisfy the inner fragment, then handle wrappers."""
    result = _satisfy_fragment(node, ctx, keys)
    if result is None:
        return None
    # Wrappers don't change witness stack items for satisfaction
    # (they only affect the script structure). The witness is the same.
    # However, some wrappers affect satisfaction:
    for wrapper in reversed(node.wrappers):
        result = _satisfy_wrapper(result, wrapper, node, ctx, keys)
        if result is None:
            return None
    return result


def _dissatisfy_node(
    node: MiniscriptNode,
    ctx: SatisfactionContext,
    keys: list[bytes] | None,
) -> SatResult:
    """Dissatisfy the inner fragment, handling wrappers."""
    result = _dissatisfy_fragment(node, ctx, keys)
    if result is None:
        return None
    for wrapper in reversed(node.wrappers):
        result = _dissatisfy_wrapper(result, wrapper, node, ctx, keys)
        if result is None:
            return None
    return result


def _satisfy_fragment(
    node: MiniscriptNode,
    ctx: SatisfactionContext,
    keys: list[bytes] | None,
) -> SatResult:
    """Produce satisfaction witness for a fragment (without wrappers)."""
    frag = node.fragment

    if frag == FRAG_JUST_1:
        return []

    if frag == FRAG_JUST_0:
        return None  # Cannot satisfy "0"

    if frag == FRAG_PK_K:
        key = _resolve_key(node.args[0], keys)
        if ctx.has_sig(key):
            return [ctx.get_sig(key)]
        return None

    if frag == FRAG_PK_H:
        key = _resolve_key(node.args[0], keys)
        if ctx.has_sig(key):
            return [ctx.get_sig(key), key]
        return None

    if frag == FRAG_OLDER:
        if ctx.older_satisfied(node.args[0]):
            return []
        return None

    if frag == FRAG_AFTER:
        if ctx.after_satisfied(node.args[0]):
            return []
        return None

    if frag in (FRAG_SHA256, FRAG_HASH256, FRAG_RIPEMD160, FRAG_HASH160):
        hash_val = node.args[0]
        if ctx.has_preimage(hash_val):
            return [ctx.get_preimage(hash_val)]
        return None

    if frag == FRAG_MULTI:
        k = node.args[0]
        sigs_found = []
        for i in range(1, len(node.args)):
            key = _resolve_key(node.args[i], keys)
            if ctx.has_sig(key):
                sigs_found.append((i - 1, ctx.get_sig(key)))
        if len(sigs_found) < k:
            return None
        # Use the first k signatures, in order matching the keys
        sigs_found = sigs_found[:k]
        # Witness: OP_0 <sig1> ... <sigk>
        # (OP_0 is the dummy for CHECKMULTISIG bug)
        result: list[bytes] = [b""]  # empty bytes = OP_0
        for _, sig in sigs_found:
            result.append(sig)
        return result

    if frag == FRAG_AND_V:
        sat_y = _satisfy_node(node.children[1], ctx, keys)
        if sat_y is None:
            return None
        sat_x = _satisfy_node(node.children[0], ctx, keys)
        if sat_x is None:
            return None
        return sat_y + sat_x

    if frag == FRAG_AND_B:
        sat_y = _satisfy_node(node.children[1], ctx, keys)
        if sat_y is None:
            return None
        sat_x = _satisfy_node(node.children[0], ctx, keys)
        if sat_x is None:
            return None
        return sat_y + sat_x

    if frag == FRAG_OR_B:
        # Try satisfy both: sat(X) + sat(Y)
        # Try satisfy X, dissatisfy Y: sat(X) + dsat(Y)
        # Try dissatisfy X, satisfy Y: dsat(X) + sat(Y)
        option1 = _try_or_b_sat_dsat(node, ctx, keys)
        option2 = _try_or_b_dsat_sat(node, ctx, keys)
        return _pick_smaller(option1, option2)

    if frag == FRAG_OR_C:
        # Try satisfy X
        sat_x = _satisfy_node(node.children[0], ctx, keys)
        if sat_x is not None:
            return sat_x
        # Try dissatisfy X, satisfy Y
        dsat_x = _dissatisfy_node(node.children[0], ctx, keys)
        if dsat_x is None:
            return None
        sat_y = _satisfy_node(node.children[1], ctx, keys)
        if sat_y is None:
            return None
        return sat_y + dsat_x

    if frag == FRAG_OR_D:
        # Try satisfy X
        sat_x = _satisfy_node(node.children[0], ctx, keys)
        if sat_x is not None:
            return sat_x
        # Try dissatisfy X, satisfy Y
        dsat_x = _dissatisfy_node(node.children[0], ctx, keys)
        if dsat_x is None:
            return None
        sat_y = _satisfy_node(node.children[1], ctx, keys)
        if sat_y is None:
            return None
        return sat_y + dsat_x

    if frag == FRAG_OR_I:
        # Try: satisfy X with IF=1
        sat_x = _satisfy_node(node.children[0], ctx, keys)
        if sat_x is not None:
            return sat_x + [b"\x01"]
        # Try: satisfy Y with IF=0
        sat_y = _satisfy_node(node.children[1], ctx, keys)
        if sat_y is not None:
            return sat_y + [b""]
        return None

    if frag == FRAG_ANDOR:
        # Try: satisfy X and Y
        sat_x = _satisfy_node(node.children[0], ctx, keys)
        if sat_x is not None:
            sat_y = _satisfy_node(node.children[1], ctx, keys)
            if sat_y is not None:
                return sat_y + sat_x
        # Try: dissatisfy X, satisfy Z
        dsat_x = _dissatisfy_node(node.children[0], ctx, keys)
        if dsat_x is not None:
            sat_z = _satisfy_node(node.children[2], ctx, keys)
            if sat_z is not None:
                return sat_z + dsat_x
        return None

    if frag == FRAG_THRESH:
        k = node.args[0]
        n = len(node.children)
        # Try to satisfy exactly k children and dissatisfy the rest
        sats = []
        for i in range(n):
            sat = _satisfy_node(node.children[i], ctx, keys)
            dsat = _dissatisfy_node(node.children[i], ctx, keys)
            sats.append((sat, dsat))

        # Pick k children to satisfy (greedy: prefer those that can be satisfied)
        satisfied_indices = []
        for i in range(n):
            if sats[i][0] is not None:
                satisfied_indices.append(i)

        if len(satisfied_indices) < k:
            return None

        satisfied_indices = satisfied_indices[:k]
        satisfied_set = set(satisfied_indices)

        # Check all non-satisfied can be dissatisfied
        for i in range(n):
            if i not in satisfied_set and sats[i][1] is None:
                return None

        # Build witness: items from last child to first
        result = []
        for i in range(n - 1, -1, -1):
            if i in satisfied_set:
                if sats[i][0] is not None:
                    result.extend(sats[i][0])
            else:
                if sats[i][1] is not None:
                    result.extend(sats[i][1])
        return result

    return None


def _dissatisfy_fragment(
    node: MiniscriptNode,
    ctx: SatisfactionContext,
    keys: list[bytes] | None,
) -> SatResult:
    """Produce dissatisfaction witness for a fragment (without wrappers)."""
    frag = node.fragment

    if frag == FRAG_JUST_0:
        return []

    if frag == FRAG_JUST_1:
        return None  # Cannot dissatisfy "1"

    if frag == FRAG_PK_K:
        return [b""]  # empty signature

    if frag == FRAG_PK_H:
        key = _resolve_key(node.args[0], keys)
        return [b"", key]  # empty sig + pubkey

    if frag in (FRAG_SHA256, FRAG_HASH256, FRAG_RIPEMD160, FRAG_HASH160):
        return [b"" * 32]  # 32 zero bytes

    if frag == FRAG_MULTI:
        k = node.args[0]
        # Push k+1 empty items (OP_0 dummy + k empty sigs)
        return [b""] * (k + 1)

    if frag == FRAG_AND_V:
        # Cannot dissatisfy and_v (verify will abort)
        return None

    if frag == FRAG_AND_B:
        # dsat(X) + dsat(Y)
        dsat_y = _dissatisfy_node(node.children[1], ctx, keys)
        if dsat_y is None:
            return None
        dsat_x = _dissatisfy_node(node.children[0], ctx, keys)
        if dsat_x is None:
            return None
        return dsat_y + dsat_x

    if frag == FRAG_OR_B:
        # dsat(X) + dsat(Y)
        dsat_y = _dissatisfy_node(node.children[1], ctx, keys)
        if dsat_y is None:
            return None
        dsat_x = _dissatisfy_node(node.children[0], ctx, keys)
        if dsat_x is None:
            return None
        return dsat_y + dsat_x

    if frag == FRAG_OR_I:
        # dissatisfy X with IF=1, or dissatisfy Y with IF=0
        dsat_x = _dissatisfy_node(node.children[0], ctx, keys)
        if dsat_x is not None:
            return dsat_x + [b"\x01"]
        dsat_y = _dissatisfy_node(node.children[1], ctx, keys)
        if dsat_y is not None:
            return dsat_y + [b""]
        return None

    if frag == FRAG_THRESH:
        # Dissatisfy all children
        result: list[bytes] = []
        for i in range(len(node.children) - 1, -1, -1):
            dsat = _dissatisfy_node(node.children[i], ctx, keys)
            if dsat is None:
                return None
            result.extend(dsat)
        return result

    # older, after cannot be dissatisfied (they are timelocks)
    # or_c, or_d, andor - dissatisfaction depends on sub-expressions
    return None


def _satisfy_wrapper(
    stack: list[bytes],
    wrapper: int,
    node: MiniscriptNode,
    ctx: SatisfactionContext,
    keys: list[bytes] | None,
) -> SatResult:
    """Adjust witness stack for wrapper on satisfaction. Most wrappers are transparent."""
    # Most wrappers don't change the witness stack
    if wrapper in (WRAP_A, WRAP_S, WRAP_C, WRAP_V, WRAP_J, WRAP_N, WRAP_T):
        return stack
    if wrapper == WRAP_D:
        return stack  # The DUP/IF structure uses the existing top of stack
    if wrapper == WRAP_L:
        # or_i(0, X) - IF branch not taken, pass through X's satisfaction
        return stack + [b""]
    if wrapper == WRAP_U:
        # or_i(X, 0) - IF branch taken, pass through X's satisfaction
        return stack + [b"\x01"]
    return stack


def _dissatisfy_wrapper(
    stack: list[bytes],
    wrapper: int,
    node: MiniscriptNode,
    ctx: SatisfactionContext,
    keys: list[bytes] | None,
) -> SatResult:
    """Adjust witness stack for wrapper on dissatisfaction."""
    if wrapper in (WRAP_A, WRAP_S, WRAP_N):
        return stack
    if wrapper == WRAP_D:
        return [b""]  # Push 0 for the DUP, skipping the IF
    if wrapper == WRAP_L:
        return stack + [b"\x01"]
    if wrapper == WRAP_U:
        return stack + [b""]
    # v, c, j, t wrappers: cannot be dissatisfied in general
    return None


def _try_or_b_sat_dsat(
    node: MiniscriptNode,
    ctx: SatisfactionContext,
    keys: list[bytes] | None,
) -> SatResult:
    """or_b: satisfy X, dissatisfy Y."""
    dsat_y = _dissatisfy_node(node.children[1], ctx, keys)
    if dsat_y is None:
        return None
    sat_x = _satisfy_node(node.children[0], ctx, keys)
    if sat_x is None:
        return None
    return dsat_y + sat_x


def _try_or_b_dsat_sat(
    node: MiniscriptNode,
    ctx: SatisfactionContext,
    keys: list[bytes] | None,
) -> SatResult:
    """or_b: dissatisfy X, satisfy Y."""
    sat_y = _satisfy_node(node.children[1], ctx, keys)
    if sat_y is None:
        return None
    dsat_x = _dissatisfy_node(node.children[0], ctx, keys)
    if dsat_x is None:
        return None
    return sat_y + dsat_x


def _pick_smaller(a: SatResult, b: SatResult) -> SatResult:
    """Pick the smaller witness from two satisfaction options."""
    if a is None:
        return b
    if b is None:
        return a
    size_a = sum(len(item) for item in a)
    size_b = sum(len(item) for item in b)
    return a if size_a <= size_b else b
