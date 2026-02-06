"""
Miniscript-to-Bitcoin Script compiler (BIP-379).

Compiles a MiniscriptNode AST into raw Bitcoin Script bytes for P2WSH.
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
    OP_0,
    OP_0NOTEQUAL,
    OP_1,
    OP_ADD,
    OP_BOOLAND,
    OP_BOOLOR,
    OP_CHECKMULTISIG,
    OP_CHECKMULTISIGVERIFY,
    OP_CHECKLOCKTIMEVERIFY,
    OP_CHECKSEQUENCEVERIFY,
    OP_CHECKSIG,
    OP_CHECKSIGVERIFY,
    OP_DUP,
    OP_ELSE,
    OP_ENDIF,
    OP_EQUAL,
    OP_EQUALVERIFY,
    OP_FROMALTSTACK,
    OP_HASH160,
    OP_HASH256,
    OP_IF,
    OP_IFDUP,
    OP_NOTIF,
    OP_RIPEMD160,
    OP_SHA256,
    OP_SIZE,
    OP_SWAP,
    OP_TOALTSTACK,
    OP_VERIFY,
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


def _push_int(w: bytearray, n: int) -> None:
    """Push a Script number onto the script."""
    if n == 0:
        w.append(OP_0)
    elif 1 <= n <= 16:
        w.append(OP_1 + n - 1)
    elif n == -1:
        w.append(0x4F)  # OP_1NEGATE
    else:
        # Encode as minimal CScriptNum
        neg = n < 0
        if neg:
            n = -n
        data = bytearray()
        while n > 0:
            data.append(n & 0xFF)
            n >>= 8
        if data[-1] & 0x80:
            data.append(0x80 if neg else 0x00)
        elif neg:
            data[-1] |= 0x80
        w.append(len(data))
        w.extend(data)


def _push_bytes(w: bytearray, data: bytes) -> None:
    """Push raw bytes onto the script with proper OP_PUSH encoding."""
    length = len(data)
    if length < 0x4C:
        w.append(length)
    elif length < 0x100:
        w.append(0x4C)  # OP_PUSHDATA1
        w.append(length)
    elif length < 0x10000:
        w.append(0x4D)  # OP_PUSHDATA2
        w.append(length & 0xFF)
        w.append((length >> 8) & 0xFF)
    else:
        raise DataError("Script data too large")
    w.extend(data)


def _resolve_key(key_arg: str | int, keys: list[bytes] | None) -> bytes:
    """Resolve a key expression to a 33-byte compressed public key."""
    if isinstance(key_arg, int):
        if keys is None:
            raise DataError("Key list required for @N references")
        if key_arg < 0 or key_arg >= len(keys):
            raise DataError(f"Key index @{key_arg} out of range")
        return keys[key_arg]
    # Hex-encoded key
    if len(key_arg) == 66:
        result = bytearray(33)
        for i in range(33):
            result[i] = int(key_arg[i * 2 : i * 2 + 2], 16)
        return bytes(result)
    raise DataError("Invalid key in miniscript")


def compile_node(node: MiniscriptNode, keys: list[bytes] | None = None) -> bytearray:
    """Compile a MiniscriptNode to Bitcoin Script bytes.

    Args:
        node: The miniscript AST node to compile.
        keys: Optional list of 33-byte compressed public keys for @N references.

    Returns:
        bytearray containing the compiled Bitcoin Script.
    """
    w = bytearray()
    _compile_inner(w, node, keys)
    return w


def _compile_inner(
    w: bytearray, node: MiniscriptNode, keys: list[bytes] | None
) -> None:
    """Recursively compile a node, applying wrappers from innermost to outermost."""
    # First compile the core fragment into a temporary buffer
    core = bytearray()
    _compile_fragment(core, node, keys)

    # Apply wrappers in reverse order (innermost first, wrappers list is outermost first)
    result = core
    for wrapper in reversed(node.wrappers):
        result = _apply_wrapper(result, wrapper)

    w.extend(result)


def _compile_fragment(
    w: bytearray, node: MiniscriptNode, keys: list[bytes] | None
) -> None:
    """Compile the core fragment (without wrappers)."""
    frag = node.fragment

    if frag == FRAG_JUST_0:
        w.append(OP_0)

    elif frag == FRAG_JUST_1:
        w.append(OP_1)

    elif frag == FRAG_PK_K:
        # <key>
        key = _resolve_key(node.args[0], keys)
        _push_bytes(w, key)

    elif frag == FRAG_PK_H:
        # OP_DUP OP_HASH160 <HASH160(key)> OP_EQUALVERIFY
        from trezor.crypto.hashlib import ripemd160, sha256

        key = _resolve_key(node.args[0], keys)
        h = ripemd160(sha256(key).digest()).digest()
        w.append(OP_DUP)
        w.append(OP_HASH160)
        _push_bytes(w, h)
        w.append(OP_EQUALVERIFY)

    elif frag == FRAG_OLDER:
        # <n> OP_CHECKSEQUENCEVERIFY
        _push_int(w, node.args[0])
        w.append(OP_CHECKSEQUENCEVERIFY)

    elif frag == FRAG_AFTER:
        # <n> OP_CHECKLOCKTIMEVERIFY
        _push_int(w, node.args[0])
        w.append(OP_CHECKLOCKTIMEVERIFY)

    elif frag == FRAG_SHA256:
        # OP_SIZE <20> OP_EQUALVERIFY OP_SHA256 <hash> OP_EQUAL
        w.append(OP_SIZE)
        _push_int(w, 32)
        w.append(OP_EQUALVERIFY)
        w.append(OP_SHA256)
        _push_bytes(w, node.args[0])
        w.append(OP_EQUAL)

    elif frag == FRAG_HASH256:
        # OP_SIZE <20> OP_EQUALVERIFY OP_HASH256 <hash> OP_EQUAL
        w.append(OP_SIZE)
        _push_int(w, 32)
        w.append(OP_EQUALVERIFY)
        w.append(OP_HASH256)
        _push_bytes(w, node.args[0])
        w.append(OP_EQUAL)

    elif frag == FRAG_RIPEMD160:
        # OP_SIZE <20> OP_EQUALVERIFY OP_RIPEMD160 <hash> OP_EQUAL
        w.append(OP_SIZE)
        _push_int(w, 32)
        w.append(OP_EQUALVERIFY)
        w.append(OP_RIPEMD160)
        _push_bytes(w, node.args[0])
        w.append(OP_EQUAL)

    elif frag == FRAG_HASH160:
        # OP_SIZE <20> OP_EQUALVERIFY OP_HASH160 <hash> OP_EQUAL
        w.append(OP_SIZE)
        _push_int(w, 32)
        w.append(OP_EQUALVERIFY)
        w.append(OP_HASH160)
        _push_bytes(w, node.args[0])
        w.append(OP_EQUAL)

    elif frag == FRAG_MULTI:
        # <k> <key1> ... <keyn> <n> OP_CHECKMULTISIG
        k = node.args[0]
        _push_int(w, k)
        for i in range(1, len(node.args)):
            key = _resolve_key(node.args[i], keys)
            _push_bytes(w, key)
        n = len(node.args) - 1
        _push_int(w, n)
        w.append(OP_CHECKMULTISIG)

    elif frag == FRAG_AND_V:
        # [X] [Y]
        _compile_inner(w, node.children[0], keys)
        _compile_inner(w, node.children[1], keys)

    elif frag == FRAG_AND_B:
        # [X] [Y] OP_BOOLAND
        _compile_inner(w, node.children[0], keys)
        _compile_inner(w, node.children[1], keys)
        w.append(OP_BOOLAND)

    elif frag == FRAG_OR_B:
        # [X] [Y] OP_BOOLOR
        _compile_inner(w, node.children[0], keys)
        _compile_inner(w, node.children[1], keys)
        w.append(OP_BOOLOR)

    elif frag == FRAG_OR_C:
        # [X] OP_NOTIF [Y] OP_ENDIF
        _compile_inner(w, node.children[0], keys)
        w.append(OP_NOTIF)
        _compile_inner(w, node.children[1], keys)
        w.append(OP_ENDIF)

    elif frag == FRAG_OR_D:
        # [X] OP_IFDUP OP_NOTIF [Y] OP_ENDIF
        _compile_inner(w, node.children[0], keys)
        w.append(OP_IFDUP)
        w.append(OP_NOTIF)
        _compile_inner(w, node.children[1], keys)
        w.append(OP_ENDIF)

    elif frag == FRAG_OR_I:
        # OP_IF [X] OP_ELSE [Y] OP_ENDIF
        w.append(OP_IF)
        _compile_inner(w, node.children[0], keys)
        w.append(OP_ELSE)
        _compile_inner(w, node.children[1], keys)
        w.append(OP_ENDIF)

    elif frag == FRAG_ANDOR:
        # [X] OP_NOTIF [Z] OP_ELSE [Y] OP_ENDIF
        _compile_inner(w, node.children[0], keys)
        w.append(OP_NOTIF)
        _compile_inner(w, node.children[2], keys)
        w.append(OP_ELSE)
        _compile_inner(w, node.children[1], keys)
        w.append(OP_ENDIF)

    elif frag == FRAG_THRESH:
        # [X1] [X2] OP_ADD ... [Xn] OP_ADD <k> OP_EQUAL
        k = node.args[0]
        _compile_inner(w, node.children[0], keys)
        for i in range(1, len(node.children)):
            _compile_inner(w, node.children[i], keys)
            w.append(OP_ADD)
        _push_int(w, k)
        w.append(OP_EQUAL)

    else:
        raise DataError(f"Unsupported miniscript fragment: {frag}")


def _apply_wrapper(script: bytearray, wrapper: int) -> bytearray:
    """Apply a wrapper transformation to compiled script bytes."""
    w = bytearray()

    if wrapper == WRAP_A:
        # OP_TOALTSTACK [X] OP_FROMALTSTACK
        w.append(OP_TOALTSTACK)
        w.extend(script)
        w.append(OP_FROMALTSTACK)

    elif wrapper == WRAP_S:
        # OP_SWAP [X]
        w.append(OP_SWAP)
        w.extend(script)

    elif wrapper == WRAP_C:
        # [X] OP_CHECKSIG
        w.extend(script)
        w.append(OP_CHECKSIG)

    elif wrapper == WRAP_D:
        # OP_DUP OP_IF [X] OP_ENDIF
        w.append(OP_DUP)
        w.append(OP_IF)
        w.extend(script)
        w.append(OP_ENDIF)

    elif wrapper == WRAP_V:
        # [X] OP_VERIFY  (or convert last CHECKSIG to CHECKSIGVERIFY, etc.)
        if script and script[-1] == OP_CHECKSIG:
            w.extend(script[:-1])
            w.append(OP_CHECKSIGVERIFY)
        elif script and script[-1] == OP_CHECKMULTISIG:
            w.extend(script[:-1])
            w.append(OP_CHECKMULTISIGVERIFY)
        elif script and script[-1] == OP_EQUAL:
            w.extend(script[:-1])
            w.append(OP_EQUALVERIFY)
        else:
            w.extend(script)
            w.append(OP_VERIFY)

    elif wrapper == WRAP_J:
        # OP_SIZE OP_0NOTEQUAL OP_IF [X] OP_ENDIF
        w.append(OP_SIZE)
        w.append(OP_0NOTEQUAL)
        w.append(OP_IF)
        w.extend(script)
        w.append(OP_ENDIF)

    elif wrapper == WRAP_N:
        # [X] OP_0NOTEQUAL
        w.extend(script)
        w.append(OP_0NOTEQUAL)

    elif wrapper == WRAP_T:
        # [X] OP_1  (syntactic sugar, same as and_v(X, 1))
        w.extend(script)
        w.append(OP_1)

    elif wrapper == WRAP_L:
        # OP_IF OP_0 OP_ELSE [X] OP_ENDIF  (= or_i(0, X))
        w.append(OP_IF)
        w.append(OP_0)
        w.append(OP_ELSE)
        w.extend(script)
        w.append(OP_ENDIF)

    elif wrapper == WRAP_U:
        # OP_IF [X] OP_ELSE OP_0 OP_ENDIF  (= or_i(X, 0))
        w.append(OP_IF)
        w.extend(script)
        w.append(OP_ELSE)
        w.append(OP_0)
        w.append(OP_ENDIF)

    else:
        raise DataError(f"Unknown wrapper type: {wrapper}")

    return w


def compile_to_witness_script(
    miniscript_expr: str, keys: list[bytes] | None = None
) -> bytes:
    """Convenience: parse and compile a miniscript expression to witness script bytes.

    Args:
        miniscript_expr: The miniscript expression string.
        keys: Optional list of 33-byte compressed public keys for @N references.

    Returns:
        bytes containing the compiled witness script.
    """
    from .parser import parse

    node = parse(miniscript_expr)
    return bytes(compile_node(node, keys))
