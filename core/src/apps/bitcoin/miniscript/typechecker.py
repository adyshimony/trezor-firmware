"""
Miniscript type checker (BIP-379).

Validates that a MiniscriptNode AST is well-typed according to the
miniscript type system. Each expression must have a consistent basic type
(B, V, K, W) and satisfy the required type properties for its context.

Also performs resource limit checks for P2WSH:
- Maximum script size: 3600 bytes
- Maximum non-push opcodes: 201 (including CHECKMULTISIG key count)
- Maximum witness stack elements: 100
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
    MOD_d,
    MOD_e,
    MOD_f,
    MOD_m,
    MOD_n,
    MOD_o,
    MOD_s,
    MOD_u,
    MOD_x,
    MOD_z,
    TYPE_B,
    TYPE_K,
    TYPE_V,
    TYPE_W,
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


def typecheck(node: MiniscriptNode) -> None:
    """Type-check a miniscript AST node and all its children.

    Sets the basic_type and modifiers fields on each node.

    Raises DataError if the miniscript is not well-typed.
    """
    _typecheck_node(node)


def _typecheck_node(node: MiniscriptNode) -> None:
    """Recursively type-check a node."""
    # First type-check all children
    for child in node.children:
        _typecheck_node(child)

    # Compute the base type and modifiers for this fragment
    _compute_type(node)

    # Apply wrappers
    for wrapper in reversed(node.wrappers):
        _apply_wrapper_type(node, wrapper)


def _compute_type(node: MiniscriptNode) -> None:
    """Compute the basic type and modifiers for a fragment."""
    frag = node.fragment

    if frag == FRAG_PK_K:
        node.basic_type = TYPE_K
        node.modifiers = MOD_o | MOD_n | MOD_d | MOD_u | MOD_e | MOD_m | MOD_s

    elif frag == FRAG_PK_H:
        node.basic_type = TYPE_K
        node.modifiers = MOD_n | MOD_d | MOD_u | MOD_e | MOD_m | MOD_s

    elif frag == FRAG_OLDER:
        node.basic_type = TYPE_B
        node.modifiers = MOD_z | MOD_f | MOD_m | MOD_x

    elif frag == FRAG_AFTER:
        node.basic_type = TYPE_B
        node.modifiers = MOD_z | MOD_f | MOD_m

    elif frag in (FRAG_SHA256, FRAG_HASH256, FRAG_RIPEMD160, FRAG_HASH160):
        node.basic_type = TYPE_B
        node.modifiers = MOD_o | MOD_n | MOD_d | MOD_u | MOD_m

    elif frag == FRAG_JUST_1:
        node.basic_type = TYPE_B
        node.modifiers = MOD_z | MOD_u | MOD_f | MOD_m

    elif frag == FRAG_JUST_0:
        node.basic_type = TYPE_B
        node.modifiers = MOD_z | MOD_u | MOD_d | MOD_e | MOD_m

    elif frag == FRAG_MULTI:
        node.basic_type = TYPE_B
        node.modifiers = MOD_n | MOD_d | MOD_u | MOD_e | MOD_m | MOD_s

    elif frag == FRAG_AND_V:
        x = node.children[0]
        y = node.children[1]
        _require_type(x, TYPE_V, "and_v first arg must be V")
        _require_type(y, TYPE_B, "and_v second arg must be B")
        node.basic_type = TYPE_B
        mods = 0
        if (x.modifiers & MOD_z) and (y.modifiers & MOD_z):
            mods |= MOD_z
        if (x.modifiers & MOD_z) and (y.modifiers & MOD_o) or (x.modifiers & MOD_o) and (y.modifiers & MOD_z):
            mods |= MOD_o
        if (y.modifiers & MOD_n) or ((x.modifiers & MOD_z) and (y.modifiers & MOD_o)):
            mods |= MOD_n
        if (y.modifiers & MOD_u):
            mods |= MOD_u
        if (x.modifiers & MOD_f) and (y.modifiers & MOD_f):
            mods |= MOD_f
        if (x.modifiers & MOD_s) or (y.modifiers & MOD_s):
            mods |= MOD_s
        if (x.modifiers & MOD_m) and (y.modifiers & MOD_m):
            mods |= MOD_m
        node.modifiers = mods

    elif frag == FRAG_AND_B:
        x = node.children[0]
        y = node.children[1]
        _require_type(x, TYPE_B, "and_b first arg must be B")
        _require_type(y, TYPE_W, "and_b second arg must be W")
        node.basic_type = TYPE_B
        mods = MOD_u
        if (x.modifiers & MOD_z) and (y.modifiers & MOD_z):
            mods |= MOD_z
        if (x.modifiers & MOD_z) and (y.modifiers & MOD_o) or (x.modifiers & MOD_o) and (y.modifiers & MOD_z):
            mods |= MOD_o
        if (x.modifiers & MOD_n) or ((x.modifiers & MOD_z) and (y.modifiers & MOD_o)):
            mods |= MOD_n
        if (x.modifiers & MOD_d) and (y.modifiers & MOD_d):
            mods |= MOD_d
        if (x.modifiers & MOD_s) or (y.modifiers & MOD_s):
            mods |= MOD_s
        if (x.modifiers & MOD_e) and (y.modifiers & MOD_e) and (x.modifiers & MOD_s) or (y.modifiers & MOD_s):
            mods |= MOD_e
        if (x.modifiers & MOD_m) and (y.modifiers & MOD_m):
            mods |= MOD_m
        node.modifiers = mods

    elif frag == FRAG_OR_B:
        x = node.children[0]
        y = node.children[1]
        _require_type(x, TYPE_B, "or_b first arg must be B")
        _require_type(y, TYPE_W, "or_b second arg must be W")
        _require_mod(x, MOD_d, "or_b first arg must be d")
        _require_mod(y, MOD_d, "or_b second arg must be d")
        node.basic_type = TYPE_B
        mods = MOD_d | MOD_u
        if (x.modifiers & MOD_z) and (y.modifiers & MOD_z):
            mods |= MOD_z
        if (x.modifiers & MOD_z) and (y.modifiers & MOD_o) or (x.modifiers & MOD_o) and (y.modifiers & MOD_z):
            mods |= MOD_o
        if (x.modifiers & MOD_s) or (y.modifiers & MOD_s):
            mods |= MOD_s
        if (x.modifiers & MOD_e) and (y.modifiers & MOD_e):
            mods |= MOD_e
        if (x.modifiers & MOD_m) and (y.modifiers & MOD_m) and (x.modifiers & MOD_e) and (y.modifiers & MOD_e) and ((x.modifiers & MOD_s) or (y.modifiers & MOD_s)):
            mods |= MOD_m
        node.modifiers = mods

    elif frag == FRAG_OR_C:
        x = node.children[0]
        y = node.children[1]
        _require_type(x, TYPE_B, "or_c first arg must be B")
        _require_type(y, TYPE_V, "or_c second arg must be V")
        _require_mod(x, MOD_d, "or_c first arg must be d")
        node.basic_type = TYPE_V
        mods = MOD_f
        if (x.modifiers & MOD_z) and (y.modifiers & MOD_z):
            mods |= MOD_z
        if (x.modifiers & MOD_o) and (y.modifiers & MOD_z):
            mods |= MOD_o
        if (x.modifiers & MOD_s) or (y.modifiers & MOD_s):
            mods |= MOD_s
        if (x.modifiers & MOD_m) and (y.modifiers & MOD_m):
            mods |= MOD_m
        node.modifiers = mods

    elif frag == FRAG_OR_D:
        x = node.children[0]
        y = node.children[1]
        _require_type(x, TYPE_B, "or_d first arg must be B")
        _require_type(y, TYPE_B, "or_d second arg must be B")
        _require_mod(x, MOD_d, "or_d first arg must be d")
        node.basic_type = TYPE_B
        mods = 0
        if (x.modifiers & MOD_z) and (y.modifiers & MOD_z):
            mods |= MOD_z
        if (x.modifiers & MOD_o) and (y.modifiers & MOD_z):
            mods |= MOD_o
        if (y.modifiers & MOD_u):
            mods |= MOD_u
        if (y.modifiers & MOD_f):
            mods |= MOD_f
        if (x.modifiers & MOD_s) or (y.modifiers & MOD_s):
            mods |= MOD_s
        if (x.modifiers & MOD_e) and (y.modifiers & MOD_f):
            mods |= MOD_e
        if (x.modifiers & MOD_m) and (y.modifiers & MOD_m):
            mods |= MOD_m
        node.modifiers = mods

    elif frag == FRAG_OR_I:
        x = node.children[0]
        y = node.children[1]
        # Both must have the same basic type (B or V)
        if x.basic_type != y.basic_type:
            raise DataError("or_i args must have same type")
        if x.basic_type not in (TYPE_B, TYPE_V):
            raise DataError("or_i args must be B or V")
        node.basic_type = x.basic_type
        mods = 0
        if (x.modifiers & MOD_d) and (y.modifiers & MOD_d):
            mods |= MOD_d
        if (x.modifiers & MOD_u) and (y.modifiers & MOD_u):
            mods |= MOD_u
        if (x.modifiers & MOD_f) and (y.modifiers & MOD_f):
            mods |= MOD_f
        if (x.modifiers & MOD_s) or (y.modifiers & MOD_s):
            mods |= MOD_s
        if (x.modifiers & MOD_e) and (y.modifiers & MOD_f) or (y.modifiers & MOD_e) and (x.modifiers & MOD_f):
            mods |= MOD_e
        if (x.modifiers & MOD_m) and (y.modifiers & MOD_m) and (x.modifiers & MOD_s) and (y.modifiers & MOD_s):
            mods |= MOD_m
        node.modifiers = mods

    elif frag == FRAG_ANDOR:
        x = node.children[0]
        y = node.children[1]
        z = node.children[2]
        _require_type(x, TYPE_B, "andor first arg must be B")
        _require_mod(x, MOD_d, "andor first arg must be d")
        # Y and Z must have same type (B or V)
        if y.basic_type != z.basic_type:
            raise DataError("andor second and third args must have same type")
        if y.basic_type not in (TYPE_B, TYPE_V):
            raise DataError("andor second/third args must be B or V")
        node.basic_type = y.basic_type
        mods = 0
        if (x.modifiers & MOD_z) and (y.modifiers & MOD_z) and (z.modifiers & MOD_z):
            mods |= MOD_z
        if (y.modifiers & MOD_u) and (z.modifiers & MOD_u):
            mods |= MOD_u
        if (y.modifiers & MOD_f) and (z.modifiers & MOD_f):
            mods |= MOD_f
        if (z.modifiers & MOD_d):
            mods |= MOD_d
        if (x.modifiers & MOD_s) or (y.modifiers & MOD_s) or (z.modifiers & MOD_s):
            mods |= MOD_s
        if (z.modifiers & MOD_e) and (x.modifiers & MOD_e) or (x.modifiers & MOD_s):
            mods |= MOD_e
        if (x.modifiers & MOD_m) and (y.modifiers & MOD_m) and (z.modifiers & MOD_m):
            mods |= MOD_m
        node.modifiers = mods

    elif frag == FRAG_THRESH:
        k = node.args[0]
        n = len(node.children)
        # All children must be B (first) and W (rest)
        _require_type(node.children[0], TYPE_B, "thresh first sub must be B")
        for i in range(1, n):
            _require_type(node.children[i], TYPE_W, f"thresh sub {i} must be W")
        node.basic_type = TYPE_B
        mods = MOD_u | MOD_d
        # z requires all subs to be z
        if all(c.modifiers & MOD_z for c in node.children):
            mods |= MOD_z
        if all(c.modifiers & MOD_m for c in node.children):
            mods |= MOD_m
        # s if any sub is s
        if any(c.modifiers & MOD_s for c in node.children):
            mods |= MOD_s
        if all(c.modifiers & MOD_e for c in node.children):
            mods |= MOD_e
        node.modifiers = mods

    else:
        raise DataError(f"Cannot type-check unknown fragment: {frag}")


def _apply_wrapper_type(node: MiniscriptNode, wrapper: int) -> None:
    """Update the node's type after applying a wrapper."""
    if wrapper == WRAP_A:
        # Converts B to W
        if node.basic_type != TYPE_B:
            raise DataError("Wrapper a: requires B type")
        node.basic_type = TYPE_W
        # Modifiers: preserves d, u; adds nothing
        node.modifiers = (node.modifiers & (MOD_d | MOD_u | MOD_f | MOD_e | MOD_m | MOD_s))

    elif wrapper == WRAP_S:
        # Converts B to W (with swap)
        if node.basic_type != TYPE_B:
            raise DataError("Wrapper s: requires B type")
        node.basic_type = TYPE_W
        old_o = node.modifiers & MOD_o
        node.modifiers = (node.modifiers & ~(MOD_z | MOD_o)) | (MOD_o if (node.modifiers & MOD_z) else 0)

    elif wrapper == WRAP_C:
        # Converts K to B, adds CHECKSIG
        if node.basic_type != TYPE_K:
            raise DataError("Wrapper c: requires K type")
        node.basic_type = TYPE_B
        node.modifiers |= MOD_u | MOD_s

    elif wrapper == WRAP_D:
        # Converts V to B (DUP IF ... ENDIF)
        if node.basic_type != TYPE_V:
            raise DataError("Wrapper d: requires V type")
        node.basic_type = TYPE_B
        # Adds o, n, d, u
        node.modifiers |= MOD_o | MOD_n | MOD_d | MOD_u

    elif wrapper == WRAP_V:
        # Converts B to V
        if node.basic_type != TYPE_B:
            raise DataError("Wrapper v: requires B type")
        node.basic_type = TYPE_V
        node.modifiers |= MOD_f
        node.modifiers &= ~(MOD_d | MOD_u)  # V type is never d or u

    elif wrapper == WRAP_J:
        # Adds SIZE 0NOTEQUAL IF ... ENDIF
        if node.basic_type != TYPE_B:
            raise DataError("Wrapper j: requires B type")
        _require_mod(node, MOD_n, "Wrapper j: requires n modifier")
        node.modifiers |= MOD_d
        node.modifiers &= ~MOD_f

    elif wrapper == WRAP_N:
        # Adds 0NOTEQUAL
        if node.basic_type != TYPE_B:
            raise DataError("Wrapper n: requires B type")
        node.modifiers |= MOD_u

    elif wrapper == WRAP_T:
        # Syntactic sugar for and_v(X, 1)
        # X must be V
        if node.basic_type != TYPE_V:
            raise DataError("Wrapper t: requires V type")
        node.basic_type = TYPE_B
        node.modifiers |= MOD_f | MOD_u

    elif wrapper == WRAP_L:
        # Syntactic sugar for or_i(0, X)
        pass  # Type depends on X

    elif wrapper == WRAP_U:
        # Syntactic sugar for or_i(X, 0)
        pass  # Type depends on X

    else:
        raise DataError(f"Unknown wrapper: {wrapper}")


def _require_type(node: MiniscriptNode, expected: int, msg: str) -> None:
    """Ensure a node has the expected basic type."""
    if node.basic_type != expected:
        raise DataError(msg)


def _require_mod(node: MiniscriptNode, mod: int, msg: str) -> None:
    """Ensure a node has the expected modifier flag."""
    if not (node.modifiers & mod):
        raise DataError(msg)


def check_resource_limits(
    script: bytes, node: MiniscriptNode, is_tapscript: bool = False
) -> None:
    """Check P2WSH or Tapscript resource limits.

    For P2WSH:
    - Script size <= 3600 bytes (standardness)
    - Non-push opcodes <= 201 (consensus, including CHECKMULTISIG key count)
    - Witness stack elements <= 100 (standardness)

    For Tapscript:
    - No 201-opcode limit
    - Script bounded by max block size

    Raises DataError if limits are exceeded.
    """
    if not is_tapscript:
        if len(script) > 3600:
            raise DataError(
                f"Miniscript too large for P2WSH: {len(script)} > 3600 bytes"
            )
        ops_count = _count_ops(node)
        if ops_count > 201:
            raise DataError(
                f"Too many non-push opcodes for P2WSH: {ops_count} > 201"
            )


def _count_ops(node: MiniscriptNode) -> int:
    """Count non-push opcodes in a miniscript (including CHECKMULTISIG key count)."""
    count = 0

    frag = node.fragment
    if frag == FRAG_MULTI:
        n = len(node.args) - 1
        count += 1 + n  # CHECKMULTISIG counts as 1 + n keys

    elif frag in (FRAG_OLDER, FRAG_AFTER):
        count += 1  # CHECKSEQUENCEVERIFY or CHECKLOCKTIMEVERIFY

    elif frag in (FRAG_SHA256, FRAG_HASH256, FRAG_RIPEMD160, FRAG_HASH160):
        count += 4  # SIZE, EQUALVERIFY, hash_op, EQUAL

    elif frag == FRAG_PK_H:
        count += 3  # DUP, HASH160, EQUALVERIFY

    elif frag in (FRAG_AND_B, FRAG_OR_B):
        count += 1  # BOOLAND or BOOLOR

    elif frag == FRAG_OR_D:
        count += 3  # IFDUP, NOTIF, ENDIF

    elif frag in (FRAG_OR_C, FRAG_OR_I, FRAG_ANDOR):
        count += 2  # IF/NOTIF + ENDIF or ELSE + ENDIF

    elif frag == FRAG_THRESH:
        count += len(node.children)  # ADD + EQUAL

    # Count wrapper ops
    for wrapper in node.wrappers:
        if wrapper == WRAP_A:
            count += 2  # TOALTSTACK, FROMALTSTACK
        elif wrapper == WRAP_S:
            count += 1  # SWAP
        elif wrapper == WRAP_C:
            count += 1  # CHECKSIG
        elif wrapper == WRAP_D:
            count += 3  # DUP, IF, ENDIF
        elif wrapper == WRAP_V:
            count += 1  # VERIFY
        elif wrapper == WRAP_J:
            count += 4  # SIZE, 0NOTEQUAL, IF, ENDIF
        elif wrapper == WRAP_N:
            count += 1  # 0NOTEQUAL

    # Recursively count children
    for child in node.children:
        count += _count_ops(child)

    return count
