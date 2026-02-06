"""
Miniscript expression parser (BIP-379).

Parses miniscript descriptor strings into a MiniscriptNode AST.
Supports all standard fragments and wrappers defined in BIP-379
for P2WSH context.

Key references use BIP-388 style @N placeholders that index into
a separate key list, or raw hex-encoded 33-byte compressed public keys.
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

_WRAPPER_MAP = {
    "a": WRAP_A,
    "s": WRAP_S,
    "c": WRAP_C,
    "d": WRAP_D,
    "v": WRAP_V,
    "j": WRAP_J,
    "n": WRAP_N,
    "t": WRAP_T,
    "l": WRAP_L,
    "u": WRAP_U,
}

# Fragments that take a fixed number of children
_BINARY_FRAGMENTS = {
    "and_v": (FRAG_AND_V, 2),
    "and_b": (FRAG_AND_B, 2),
    "or_b": (FRAG_OR_B, 2),
    "or_c": (FRAG_OR_C, 2),
    "or_d": (FRAG_OR_D, 2),
    "or_i": (FRAG_OR_I, 2),
}

# Fragments that take a single key argument
_KEY_FRAGMENTS = {
    "pk_k": FRAG_PK_K,
    "pk_h": FRAG_PK_H,
}

# Hash fragments - name to (fragment_type, expected_hash_length)
_HASH_FRAGMENTS = {
    "sha256": (FRAG_SHA256, 32),
    "hash256": (FRAG_HASH256, 32),
    "ripemd160": (FRAG_RIPEMD160, 20),
    "hash160": (FRAG_HASH160, 20),
}

# Convenience aliases
_ALIASES = {
    "pk": "pk_k",   # pk(key) = c:pk_k(key)
    "pkh": "pk_h",  # pkh(key) = c:pk_h(key)
}


def _parse_hex(s: str) -> bytes:
    """Parse a hex string into bytes."""
    if len(s) % 2 != 0:
        raise DataError("Invalid hex string in miniscript")
    result = bytearray(len(s) // 2)
    for i in range(0, len(s), 2):
        try:
            result[i // 2] = int(s[i : i + 2], 16)
        except ValueError:
            raise DataError("Invalid hex character in miniscript")
    return bytes(result)


def _parse_key_expr(expr: str) -> str | int:
    """Parse a key expression.

    Returns either:
    - int: a BIP-388 key reference index (@N)
    - str: a hex-encoded public key
    """
    expr = expr.strip()
    if expr.startswith("@"):
        try:
            return int(expr[1:])
        except ValueError:
            raise DataError("Invalid key reference in miniscript")
    # Treat as hex-encoded public key
    if len(expr) == 66:  # 33 bytes compressed
        return expr
    raise DataError("Invalid key expression in miniscript")


def _find_matching_paren(s: str, start: int) -> int:
    """Find the matching closing parenthesis for the opening one at start."""
    depth = 1
    i = start + 1
    while i < len(s):
        if s[i] == "(":
            depth += 1
        elif s[i] == ")":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    raise DataError("Unmatched parenthesis in miniscript")


def _split_args(s: str) -> list[str]:
    """Split a comma-separated argument list, respecting parentheses nesting."""
    result = []
    depth = 0
    current_start = 0
    for i, ch in enumerate(s):
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif ch == "," and depth == 0:
            result.append(s[current_start:i].strip())
            current_start = i + 1
    result.append(s[current_start:].strip())
    return result


def parse(expr: str) -> MiniscriptNode:
    """Parse a miniscript expression string into a MiniscriptNode.

    The expression should be the content inside wsh() or tr() script leaf,
    not including the descriptor wrapper itself.
    """
    expr = expr.strip()
    if not expr:
        raise DataError("Empty miniscript expression")

    # Check for literal "0" or "1"
    if expr == "0":
        return MiniscriptNode(FRAG_JUST_0)
    if expr == "1":
        return MiniscriptNode(FRAG_JUST_1)

    # Extract wrappers (prefix letters followed by colon)
    wrappers = []
    while len(expr) > 1 and expr[1] == ":":
        w = expr[0]
        if w not in _WRAPPER_MAP:
            raise DataError(f"Unknown wrapper '{w}' in miniscript")
        wrappers.append(_WRAPPER_MAP[w])
        expr = expr[2:]

    # Check for aliases (pk, pkh -> c:pk_k, c:pk_h)
    for alias, target in _ALIASES.items():
        if expr.startswith(alias + "(") and alias not in _KEY_FRAGMENTS:
            # pk(key) -> c:pk_k(key)
            expr = target + expr[len(alias) :]
            wrappers.append(WRAP_C)
            break

    # Find the fragment name (everything before the first parenthesis)
    paren_pos = expr.find("(")
    if paren_pos == -1:
        raise DataError(f"Invalid miniscript fragment: {expr}")

    frag_name = expr[:paren_pos]
    close_paren = _find_matching_paren(expr, paren_pos)
    if close_paren != len(expr) - 1:
        raise DataError("Trailing characters after miniscript expression")

    inner = expr[paren_pos + 1 : close_paren]

    # Key fragments
    if frag_name in _KEY_FRAGMENTS:
        frag_type = _KEY_FRAGMENTS[frag_name]
        key = _parse_key_expr(inner)
        return MiniscriptNode(frag_type, args=[key], wrappers=wrappers)

    # Hash fragments
    if frag_name in _HASH_FRAGMENTS:
        frag_type, expected_len = _HASH_FRAGMENTS[frag_name]
        hash_bytes = _parse_hex(inner)
        if len(hash_bytes) != expected_len:
            raise DataError(f"Invalid hash length for {frag_name}")
        return MiniscriptNode(frag_type, args=[hash_bytes], wrappers=wrappers)

    # Timelock fragments
    if frag_name == "older":
        try:
            n = int(inner)
        except ValueError:
            raise DataError("Invalid older() argument")
        if n < 1 or n >= (1 << 31):
            raise DataError("older() value out of range")
        return MiniscriptNode(FRAG_OLDER, args=[n], wrappers=wrappers)

    if frag_name == "after":
        try:
            n = int(inner)
        except ValueError:
            raise DataError("Invalid after() argument")
        if n < 1 or n >= (1 << 31):
            raise DataError("after() value out of range")
        return MiniscriptNode(FRAG_AFTER, args=[n], wrappers=wrappers)

    # Binary (two children) fragments
    if frag_name in _BINARY_FRAGMENTS:
        frag_type, expected_children = _BINARY_FRAGMENTS[frag_name]
        child_strs = _split_args(inner)
        if len(child_strs) != expected_children:
            raise DataError(
                f"{frag_name} expects {expected_children} arguments"
            )
        children = [parse(cs) for cs in child_strs]
        return MiniscriptNode(frag_type, children=children, wrappers=wrappers)

    # andor(X, Y, Z) - three children
    if frag_name == "andor":
        child_strs = _split_args(inner)
        if len(child_strs) != 3:
            raise DataError("andor expects 3 arguments")
        children = [parse(cs) for cs in child_strs]
        return MiniscriptNode(FRAG_ANDOR, children=children, wrappers=wrappers)

    # multi(k, key1, ..., keyn)
    if frag_name == "multi":
        arg_strs = _split_args(inner)
        if len(arg_strs) < 2:
            raise DataError("multi requires at least k and one key")
        try:
            k = int(arg_strs[0])
        except ValueError:
            raise DataError("Invalid threshold in multi()")
        keys = [_parse_key_expr(a) for a in arg_strs[1:]]
        n = len(keys)
        if k < 1 or k > n or n > 20:
            raise DataError("Invalid multi() parameters")
        return MiniscriptNode(FRAG_MULTI, args=[k] + keys, wrappers=wrappers)

    # thresh(k, X1, ..., Xn)
    if frag_name == "thresh":
        arg_strs = _split_args(inner)
        if len(arg_strs) < 2:
            raise DataError("thresh requires at least k and one sub-expression")
        try:
            k = int(arg_strs[0])
        except ValueError:
            raise DataError("Invalid threshold in thresh()")
        children = [parse(cs) for cs in arg_strs[1:]]
        n = len(children)
        if k < 1 or k > n:
            raise DataError("Invalid thresh() parameters")
        return MiniscriptNode(FRAG_THRESH, args=[k], children=children, wrappers=wrappers)

    raise DataError(f"Unknown miniscript fragment: {frag_name}")
