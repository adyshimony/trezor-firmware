"""
Miniscript type system (BIP-379).

Every miniscript expression has a basic type (B, V, K, W) and type modifiers
(z, o, n, d, u, f, e, m, s, x) that encode semantic properties used for
correctness validation and witness construction.
"""

from micropython import const

# Basic types - every expression has exactly one
TYPE_B = const(0x01)  # Base: consumes input from stack top, pushes 0 or 1
TYPE_V = const(0x02)  # Verify: consumes input, pushes nothing (aborts on failure)
TYPE_K = const(0x04)  # Key: consumes nothing, pushes a key
TYPE_W = const(0x08)  # Wrapped: consumes input from alt-stack position

# Type modifier flags
MOD_z = const(0x0001)  # Zero-arg: consumes exactly 0 stack elements
MOD_o = const(0x0002)  # One-arg: consumes exactly 1 stack element
MOD_n = const(0x0004)  # Nonzero: satisfying this always produces nonzero
MOD_d = const(0x0008)  # Dissatisfiable: can be dissatisfied (push 0)
MOD_u = const(0x0010)  # Unit: on satisfaction, pushes exactly 1
MOD_f = const(0x0020)  # Forced: cannot be dissatisfied
MOD_e = const(0x0040)  # Expressive: either forced or dissatisfiable
MOD_m = const(0x0080)  # Non-malleable
MOD_s = const(0x0100)  # Safe: satisfaction requires a signature
MOD_x = const(0x0200)  # Expiry: contains a relative timelock

# Bitcoin Script opcodes used by Miniscript
OP_0 = const(0x00)
OP_FALSE = const(0x00)
OP_PUSHDATA1 = const(0x4C)
OP_PUSHDATA2 = const(0x4D)
OP_1NEGATE = const(0x4F)
OP_1 = const(0x51)
OP_2 = const(0x52)
OP_3 = const(0x53)
OP_16 = const(0x60)
OP_IF = const(0x63)
OP_NOTIF = const(0x64)
OP_ELSE = const(0x65)
OP_ENDIF = const(0x68)
OP_VERIFY = const(0x69)
OP_RETURN = const(0x6A)
OP_TOALTSTACK = const(0x6B)
OP_FROMALTSTACK = const(0x6C)
OP_IFDUP = const(0x73)
OP_SIZE = const(0x82)
OP_EQUAL = const(0x87)
OP_EQUALVERIFY = const(0x88)
OP_0NOTEQUAL = const(0x92)
OP_ADD = const(0x93)
OP_DUP = const(0x76)
OP_DROP = const(0x75)
OP_SWAP = const(0xAC - 0x19)  # 0x7C
OP_BOOLAND = const(0x9A)
OP_BOOLOR = const(0x9B)
OP_LESSTHAN = const(0x9F)
OP_GREATERTHANOREQUAL = const(0xA2)
OP_RIPEMD160 = const(0xA6)
OP_HASH160 = const(0xA9)
OP_HASH256 = const(0xAA)
OP_SHA256 = const(0xA8)
OP_CHECKSIG = const(0xAC)
OP_CHECKSIGVERIFY = const(0xAD)
OP_CHECKMULTISIG = const(0xAE)
OP_CHECKMULTISIGVERIFY = const(0xAF)
OP_CHECKSEQUENCEVERIFY = const(0xB2)
OP_CHECKLOCKTIMEVERIFY = const(0xB1)

# Miniscript fragment types (node kinds)
FRAG_PK_K = const(0)       # pk_k(key)
FRAG_PK_H = const(1)       # pk_h(key)
FRAG_OLDER = const(2)      # older(n)
FRAG_AFTER = const(3)      # after(n)
FRAG_SHA256 = const(4)     # sha256(hash)
FRAG_HASH256 = const(5)    # hash256(hash)
FRAG_RIPEMD160 = const(6)  # ripemd160(hash)
FRAG_HASH160 = const(7)    # hash160(hash)
FRAG_MULTI = const(8)      # multi(k, key1, ..., keyn)
FRAG_MULTI_A = const(9)    # multi_a(k, key1, ..., keyn) - tapscript only
FRAG_AND_V = const(10)     # and_v(X, Y)
FRAG_AND_B = const(11)     # and_b(X, Y)
FRAG_OR_B = const(12)      # or_b(X, Y)
FRAG_OR_C = const(13)      # or_c(X, Y)
FRAG_OR_D = const(14)      # or_d(X, Y)
FRAG_OR_I = const(15)      # or_i(X, Y)
FRAG_ANDOR = const(16)     # andor(X, Y, Z)
FRAG_THRESH = const(17)    # thresh(k, X1, ..., Xn)
FRAG_JUST_1 = const(18)    # 1
FRAG_JUST_0 = const(19)    # 0

# Wrapper types
WRAP_A = const(0)   # a: -> TOALTSTACK ... FROMALTSTACK
WRAP_S = const(1)   # s: -> SWAP ...
WRAP_C = const(2)   # c: -> ... CHECKSIG
WRAP_D = const(3)   # d: -> DUP IF ... ENDIF
WRAP_V = const(4)   # v: -> ... VERIFY (or combine with CHECKSIG -> CHECKSIGVERIFY)
WRAP_J = const(5)   # j: -> SIZE 0NOTEQUAL IF ... ENDIF
WRAP_N = const(6)   # n: -> ... 0NOTEQUAL
WRAP_T = const(7)   # t: -> ... 1 (syntactic sugar for and_v(X, 1))
WRAP_L = const(8)   # l: -> IF 0 ELSE ... ENDIF (syntactic sugar for or_i(0, X))
WRAP_U = const(9)   # u: -> IF ... ELSE 0 ENDIF (syntactic sugar for or_i(X, 0))


class MiniscriptNode:
    """Represents a node in the miniscript AST."""

    __slots__ = ("fragment", "args", "children", "wrappers", "basic_type", "modifiers")

    def __init__(
        self,
        fragment: int,
        args: list | None = None,
        children: list | None = None,
        wrappers: list[int] | None = None,
    ) -> None:
        self.fragment = fragment
        self.args = args or []      # leaf arguments (keys, hashes, numbers)
        self.children = children or []  # child MiniscriptNode instances
        self.wrappers = wrappers or []  # wrapper chain applied (outermost first)
        self.basic_type = 0
        self.modifiers = 0
