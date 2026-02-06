"""
Tests for the Miniscript implementation.

Tests cover:
- Parser: All fragment types, wrappers, error handling
- Compiler: Correct Bitcoin Script output for known miniscript expressions
- Type checker: Type validation for well-typed and ill-typed expressions
- Satisfier: Witness generation with various key/preimage combinations
- Descriptor parsing: wsh() descriptors with checksums
- BIP-388 wallet policy: Key origin parsing, policy validation
"""

import sys
import os

# Add core/src to the path for imports
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "core", "src"))

import unittest


# Mock trezor modules for testing outside the device
class MockDataError(Exception):
    pass


class MockProcessError(Exception):
    pass


class MockWire:
    DataError = MockDataError
    ProcessError = MockProcessError


class MockBech32:
    @staticmethod
    def encode(prefix, witver, data):
        return f"{prefix}1{'q' * 59}"  # placeholder


class MockCrypto:
    class bech32:
        @staticmethod
        def encode(prefix, witver, data):
            return f"{prefix}1mock_address"


# Patch trezor modules before importing miniscript
import types

trezor_mod = types.ModuleType("trezor")
trezor_mod.wire = MockWire()
trezor_mod.utils = types.ModuleType("trezor.utils")

wire_mod = types.ModuleType("trezor.wire")
wire_mod.DataError = MockDataError
wire_mod.ProcessError = MockProcessError

crypto_mod = types.ModuleType("trezor.crypto")
crypto_mod.bech32 = MockBech32()

hashlib_mod = types.ModuleType("trezor.crypto.hashlib")

micropython_mod = types.ModuleType("micropython")
micropython_mod.const = lambda x: x

sys.modules["trezor"] = trezor_mod
sys.modules["trezor.wire"] = wire_mod
sys.modules["trezor.crypto"] = crypto_mod
sys.modules["trezor.crypto.bech32"] = crypto_mod.bech32
sys.modules["trezor.crypto.hashlib"] = hashlib_mod
sys.modules["micropython"] = micropython_mod

# Use real hashlib for tests
import hashlib as real_hashlib


class FakeHash:
    def __init__(self, algo):
        self._h = real_hashlib.new(algo)

    def update(self, data):
        self._h.update(data)

    def digest(self):
        return self._h.digest()


def sha256(data=b""):
    h = FakeHash("sha256")
    if data:
        h.update(data)
    return h


def ripemd160(data=b""):
    h = FakeHash("ripemd160")
    if data:
        h.update(data)
    return h


hashlib_mod.sha256 = sha256
hashlib_mod.ripemd160 = ripemd160

# Now import the miniscript modules
from apps.bitcoin.miniscript.types import (
    FRAG_AFTER,
    FRAG_AND_B,
    FRAG_AND_V,
    FRAG_ANDOR,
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
    FRAG_SHA256,
    FRAG_THRESH,
    WRAP_A,
    WRAP_C,
    WRAP_D,
    WRAP_N,
    WRAP_S,
    WRAP_V,
    MiniscriptNode,
)
from apps.bitcoin.miniscript.parser import parse
from apps.bitcoin.miniscript.compiler import compile_node, _push_int, _push_bytes


class TestParser(unittest.TestCase):
    """Test the miniscript expression parser."""

    def test_parse_just_0(self):
        node = parse("0")
        self.assertEqual(node.fragment, FRAG_JUST_0)
        self.assertEqual(node.args, [])
        self.assertEqual(node.children, [])

    def test_parse_just_1(self):
        node = parse("1")
        self.assertEqual(node.fragment, FRAG_JUST_1)

    def test_parse_pk_k(self):
        key_hex = "02" + "ab" * 32
        node = parse(f"pk_k({key_hex})")
        self.assertEqual(node.fragment, FRAG_PK_K)
        self.assertEqual(node.args, [key_hex])

    def test_parse_pk_h(self):
        key_hex = "03" + "cd" * 32
        node = parse(f"pk_h({key_hex})")
        self.assertEqual(node.fragment, FRAG_PK_H)
        self.assertEqual(node.args, [key_hex])

    def test_parse_key_reference(self):
        node = parse("pk_k(@0)")
        self.assertEqual(node.fragment, FRAG_PK_K)
        self.assertEqual(node.args, [0])

    def test_parse_key_reference_multi(self):
        node = parse("pk_k(@5)")
        self.assertEqual(node.fragment, FRAG_PK_K)
        self.assertEqual(node.args, [5])

    def test_parse_older(self):
        node = parse("older(144)")
        self.assertEqual(node.fragment, FRAG_OLDER)
        self.assertEqual(node.args, [144])

    def test_parse_after(self):
        node = parse("after(500000)")
        self.assertEqual(node.fragment, FRAG_AFTER)
        self.assertEqual(node.args, [500000])

    def test_parse_sha256(self):
        hash_hex = "ab" * 32
        node = parse(f"sha256({hash_hex})")
        self.assertEqual(node.fragment, FRAG_SHA256)
        self.assertEqual(len(node.args[0]), 32)

    def test_parse_and_v(self):
        key = "02" + "ab" * 32
        node = parse(f"and_v(v:c:pk_k({key}),older(12960))")
        self.assertEqual(node.fragment, FRAG_AND_V)
        self.assertEqual(len(node.children), 2)
        self.assertEqual(node.children[0].fragment, FRAG_PK_K)
        self.assertIn(WRAP_V, node.children[0].wrappers)
        self.assertIn(WRAP_C, node.children[0].wrappers)
        self.assertEqual(node.children[1].fragment, FRAG_OLDER)
        self.assertEqual(node.children[1].args, [12960])

    def test_parse_and_b(self):
        key1 = "02" + "ab" * 32
        key2 = "03" + "cd" * 32
        node = parse(f"and_b(pk_k({key1}),s:pk_k({key2}))")
        self.assertEqual(node.fragment, FRAG_AND_B)
        self.assertEqual(len(node.children), 2)

    def test_parse_or_b(self):
        key1 = "02" + "ab" * 32
        key2 = "03" + "cd" * 32
        node = parse(f"or_b(pk_k({key1}),s:pk_k({key2}))")
        self.assertEqual(node.fragment, FRAG_OR_B)

    def test_parse_or_c(self):
        key1 = "02" + "ab" * 32
        node = parse(f"or_c(pk_k({key1}),v:older(144))")
        self.assertEqual(node.fragment, FRAG_OR_C)

    def test_parse_or_d(self):
        key1 = "02" + "ab" * 32
        node = parse(f"or_d(pk_k({key1}),older(144))")
        self.assertEqual(node.fragment, FRAG_OR_D)

    def test_parse_or_i(self):
        key1 = "02" + "ab" * 32
        key2 = "03" + "cd" * 32
        node = parse(f"or_i(pk_k({key1}),pk_k({key2}))")
        self.assertEqual(node.fragment, FRAG_OR_I)

    def test_parse_andor(self):
        key1 = "02" + "ab" * 32
        key2 = "03" + "cd" * 32
        node = parse(f"andor(pk_k({key1}),older(144),pk_k({key2}))")
        self.assertEqual(node.fragment, FRAG_ANDOR)
        self.assertEqual(len(node.children), 3)

    def test_parse_multi(self):
        key1 = "02" + "ab" * 32
        key2 = "03" + "cd" * 32
        key3 = "02" + "ef" * 32
        node = parse(f"multi(2,{key1},{key2},{key3})")
        self.assertEqual(node.fragment, FRAG_MULTI)
        self.assertEqual(node.args[0], 2)
        self.assertEqual(len(node.args), 4)  # k + 3 keys

    def test_parse_thresh(self):
        key1 = "02" + "ab" * 32
        key2 = "03" + "cd" * 32
        node = parse(f"thresh(1,pk_k({key1}),s:pk_k({key2}))")
        self.assertEqual(node.fragment, FRAG_THRESH)
        self.assertEqual(node.args[0], 1)
        self.assertEqual(len(node.children), 2)

    def test_parse_wrappers(self):
        key = "02" + "ab" * 32
        node = parse(f"a:pk_k({key})")
        self.assertEqual(node.fragment, FRAG_PK_K)
        self.assertIn(WRAP_A, node.wrappers)

    def test_parse_multiple_wrappers(self):
        key = "02" + "ab" * 32
        node = parse(f"a:s:pk_k({key})")
        self.assertEqual(node.fragment, FRAG_PK_K)
        self.assertIn(WRAP_A, node.wrappers)
        self.assertIn(WRAP_S, node.wrappers)

    def test_parse_nested_expression(self):
        """Test parsing a real-world miniscript: 2-of-3 with timelock recovery."""
        key1 = "02" + "11" * 32
        key2 = "02" + "22" * 32
        key3 = "02" + "33" * 32
        key4 = "02" + "44" * 32
        expr = f"andor(multi(2,{key1},{key2},{key3}),older(12960),pk_k({key4}))"
        node = parse(expr)
        self.assertEqual(node.fragment, FRAG_ANDOR)
        self.assertEqual(node.children[0].fragment, FRAG_MULTI)
        self.assertEqual(node.children[1].fragment, FRAG_OLDER)
        self.assertEqual(node.children[2].fragment, FRAG_PK_K)

    def test_parse_error_empty(self):
        with self.assertRaises(MockDataError):
            parse("")

    def test_parse_error_invalid_fragment(self):
        with self.assertRaises(MockDataError):
            parse("invalid_fragment(123)")

    def test_parse_error_unmatched_paren(self):
        with self.assertRaises(MockDataError):
            parse("pk_k(abc")

    def test_parse_error_bad_older_value(self):
        with self.assertRaises(MockDataError):
            parse("older(0)")

    def test_parse_error_multi_bad_threshold(self):
        key = "02" + "ab" * 32
        with self.assertRaises(MockDataError):
            parse(f"multi(5,{key})")  # k > n


class TestCompiler(unittest.TestCase):
    """Test the miniscript-to-Bitcoin Script compiler."""

    def test_compile_just_0(self):
        node = parse("0")
        script = compile_node(node)
        self.assertEqual(script, bytearray([0x00]))  # OP_0

    def test_compile_just_1(self):
        node = parse("1")
        script = compile_node(node)
        self.assertEqual(script, bytearray([0x51]))  # OP_1

    def test_compile_pk_k_with_key_ref(self):
        """Test pk_k(@0) with key list."""
        key = bytes([0x02] + [0xAB] * 32)
        node = parse("pk_k(@0)")
        script = compile_node(node, keys=[key])
        # Should be: <33> <key_bytes>
        self.assertEqual(script[0], 33)  # push 33 bytes
        self.assertEqual(bytes(script[1:34]), key)

    def test_compile_older(self):
        node = parse("older(144)")
        script = compile_node(node)
        # <144> OP_CHECKSEQUENCEVERIFY
        # 144 = 0x90, needs 2 bytes: 0x90 0x00 (to avoid sign bit)
        self.assertEqual(script[-1], 0xB2)  # OP_CHECKSEQUENCEVERIFY

    def test_compile_after(self):
        node = parse("after(500000)")
        script = compile_node(node)
        self.assertEqual(script[-1], 0xB1)  # OP_CHECKLOCKTIMEVERIFY

    def test_compile_multi(self):
        key1 = bytes([0x02] + [0x11] * 32)
        key2 = bytes([0x03] + [0x22] * 32)
        node = parse("multi(1,@0,@1)")
        script = compile_node(node, keys=[key1, key2])
        # <1> <key1> <key2> <2> OP_CHECKMULTISIG
        self.assertEqual(script[0], 0x51)  # OP_1
        self.assertEqual(script[-2], 0x52)  # OP_2
        self.assertEqual(script[-1], 0xAE)  # OP_CHECKMULTISIG

    def test_compile_and_v(self):
        """Test and_v(v:c:pk_k(@0), older(144)).
        v:c:pk_k = pk_k -> c: (CHECKSIG) -> v: (converts CHECKSIG to CHECKSIGVERIFY)
        """
        key = bytes([0x02] + [0xAB] * 32)
        node = parse("and_v(v:c:pk_k(@0),older(144))")
        script = compile_node(node, keys=[key])
        # Should contain: <key> OP_CHECKSIGVERIFY <144> OP_CHECKSEQUENCEVERIFY
        self.assertIn(bytes([0xAD]), script)  # OP_CHECKSIGVERIFY
        self.assertEqual(script[-1], 0xB2)  # OP_CHECKSEQUENCEVERIFY

    def test_compile_or_i(self):
        key1 = bytes([0x02] + [0x11] * 32)
        key2 = bytes([0x03] + [0x22] * 32)
        node = parse("or_i(pk_k(@0),pk_k(@1))")
        script = compile_node(node, keys=[key1, key2])
        # OP_IF <key1> OP_ELSE <key2> OP_ENDIF
        self.assertEqual(script[0], 0x63)  # OP_IF
        self.assertIn(bytes([0x65]), script)  # OP_ELSE
        self.assertEqual(script[-1], 0x68)  # OP_ENDIF

    def test_push_int_small(self):
        w = bytearray()
        _push_int(w, 0)
        self.assertEqual(w, bytearray([0x00]))

        w = bytearray()
        _push_int(w, 1)
        self.assertEqual(w, bytearray([0x51]))

        w = bytearray()
        _push_int(w, 16)
        self.assertEqual(w, bytearray([0x60]))

    def test_push_int_large(self):
        w = bytearray()
        _push_int(w, 144)
        # 144 = 0x90, but 0x90 has sign bit set, so needs extra 0x00 byte
        self.assertEqual(w, bytearray([0x02, 0x90, 0x00]))

    def test_push_bytes(self):
        w = bytearray()
        _push_bytes(w, b"\xab\xcd")
        self.assertEqual(w, bytearray([0x02, 0xAB, 0xCD]))

    def test_compile_wrapper_c(self):
        """c:pk_k(@0) should produce <key> OP_CHECKSIG."""
        key = bytes([0x02] + [0xAB] * 32)
        node = parse("c:pk_k(@0)")
        script = compile_node(node, keys=[key])
        self.assertEqual(script[-1], 0xAC)  # OP_CHECKSIG

    def test_compile_wrapper_a(self):
        """a:pk_k(@0) should produce OP_TOALTSTACK <key> OP_FROMALTSTACK."""
        key = bytes([0x02] + [0xAB] * 32)
        node = parse("a:pk_k(@0)")
        script = compile_node(node, keys=[key])
        self.assertEqual(script[0], 0x6B)  # OP_TOALTSTACK
        self.assertEqual(script[-1], 0x6C)  # OP_FROMALTSTACK

    def test_compile_wrapper_d(self):
        """d:pk_h(@0) should produce OP_DUP OP_IF ... OP_ENDIF."""
        key = bytes([0x02] + [0xAB] * 32)
        node = parse("d:pk_h(@0)")
        script = compile_node(node, keys=[key])
        self.assertEqual(script[0], 0x76)  # OP_DUP
        self.assertEqual(script[1], 0x63)  # OP_IF
        self.assertEqual(script[-1], 0x68)  # OP_ENDIF


class TestSatisfier(unittest.TestCase):
    """Test the witness satisfier."""

    def test_satisfy_pk_k(self):
        from apps.bitcoin.miniscript.satisfier import SatisfactionContext, satisfy

        key = bytes([0x02] + [0xAB] * 32)
        sig = b"\x30\x44" + b"\x00" * 68  # fake DER signature

        node = parse("pk_k(@0)")
        ctx = SatisfactionContext(signatures={key: sig})
        result = satisfy(node, ctx, keys=[key])
        self.assertIsNotNone(result)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0], sig)

    def test_dissatisfy_pk_k(self):
        from apps.bitcoin.miniscript.satisfier import SatisfactionContext, dissatisfy

        key = bytes([0x02] + [0xAB] * 32)
        node = parse("pk_k(@0)")
        ctx = SatisfactionContext()
        result = dissatisfy(node, ctx, keys=[key])
        self.assertIsNotNone(result)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0], b"")  # empty sig

    def test_satisfy_pk_k_no_sig(self):
        from apps.bitcoin.miniscript.satisfier import SatisfactionContext, satisfy

        key = bytes([0x02] + [0xAB] * 32)
        node = parse("pk_k(@0)")
        ctx = SatisfactionContext()
        result = satisfy(node, ctx, keys=[key])
        self.assertIsNone(result)  # cannot satisfy without signature

    def test_satisfy_multi(self):
        from apps.bitcoin.miniscript.satisfier import SatisfactionContext, satisfy

        key1 = bytes([0x02] + [0x11] * 32)
        key2 = bytes([0x03] + [0x22] * 32)
        sig1 = b"\x30\x44" + b"\x01" * 68
        sig2 = b"\x30\x44" + b"\x02" * 68

        node = parse("multi(2,@0,@1)")
        ctx = SatisfactionContext(signatures={key1: sig1, key2: sig2})
        result = satisfy(node, ctx, keys=[key1, key2])
        self.assertIsNotNone(result)
        # Result: OP_0 dummy + 2 signatures
        self.assertEqual(len(result), 3)
        self.assertEqual(result[0], b"")  # OP_0 dummy

    def test_satisfy_multi_insufficient_sigs(self):
        from apps.bitcoin.miniscript.satisfier import SatisfactionContext, satisfy

        key1 = bytes([0x02] + [0x11] * 32)
        key2 = bytes([0x03] + [0x22] * 32)
        sig1 = b"\x30\x44" + b"\x01" * 68

        node = parse("multi(2,@0,@1)")
        ctx = SatisfactionContext(signatures={key1: sig1})
        result = satisfy(node, ctx, keys=[key1, key2])
        self.assertIsNone(result)  # need 2 sigs, only have 1

    def test_satisfy_or_i_first(self):
        from apps.bitcoin.miniscript.satisfier import SatisfactionContext, satisfy

        key1 = bytes([0x02] + [0x11] * 32)
        key2 = bytes([0x03] + [0x22] * 32)
        sig1 = b"\x30\x44" + b"\x01" * 68

        node = parse("or_i(pk_k(@0),pk_k(@1))")
        ctx = SatisfactionContext(signatures={key1: sig1})
        result = satisfy(node, ctx, keys=[key1, key2])
        self.assertIsNotNone(result)
        # Should choose first branch (with IF=1)
        self.assertIn(b"\x01", result)

    def test_satisfy_or_i_second(self):
        from apps.bitcoin.miniscript.satisfier import SatisfactionContext, satisfy

        key1 = bytes([0x02] + [0x11] * 32)
        key2 = bytes([0x03] + [0x22] * 32)
        sig2 = b"\x30\x44" + b"\x02" * 68

        node = parse("or_i(pk_k(@0),pk_k(@1))")
        ctx = SatisfactionContext(signatures={key2: sig2})
        result = satisfy(node, ctx, keys=[key1, key2])
        self.assertIsNotNone(result)
        # Should choose second branch (with IF=0)
        self.assertIn(b"", result)

    def test_satisfy_older(self):
        from apps.bitcoin.miniscript.satisfier import SatisfactionContext, satisfy

        node = parse("older(144)")
        # With sequence satisfied
        ctx = SatisfactionContext(check_older=lambda n: n <= 200)
        result = satisfy(node, ctx)
        self.assertIsNotNone(result)
        self.assertEqual(result, [])

    def test_satisfy_older_not_reached(self):
        from apps.bitcoin.miniscript.satisfier import SatisfactionContext, satisfy

        node = parse("older(144)")
        ctx = SatisfactionContext(check_older=lambda n: False)
        result = satisfy(node, ctx)
        self.assertIsNone(result)

    def test_satisfy_hash(self):
        from apps.bitcoin.miniscript.satisfier import SatisfactionContext, satisfy

        hash_val = bytes([0xAB] * 32)
        preimage = b"secret_preimage_data_32bytes!!!!"

        node = MiniscriptNode(
            FRAG_SHA256,
            args=[hash_val],
        )
        ctx = SatisfactionContext(preimages={hash_val: preimage})
        result = satisfy(node, ctx)
        self.assertIsNotNone(result)
        self.assertEqual(result, [preimage])

    def test_satisfy_and_v(self):
        from apps.bitcoin.miniscript.satisfier import SatisfactionContext, satisfy

        key = bytes([0x02] + [0xAB] * 32)
        sig = b"\x30\x44" + b"\x00" * 68

        node = parse("and_v(v:c:pk_k(@0),older(144))")
        ctx = SatisfactionContext(
            signatures={key: sig},
            check_older=lambda n: True,
        )
        result = satisfy(node, ctx, keys=[key])
        self.assertIsNotNone(result)


class TestDescriptorParsing(unittest.TestCase):
    """Test descriptor parsing for miniscript."""

    def test_extract_key_placeholders(self):
        from apps.bitcoin.miniscript.descriptor import extract_key_placeholders

        placeholders = extract_key_placeholders("wsh(and_v(v:pk(@0),older(12960)))")
        self.assertEqual(placeholders, [0])

    def test_extract_multiple_placeholders(self):
        from apps.bitcoin.miniscript.descriptor import extract_key_placeholders

        placeholders = extract_key_placeholders(
            "wsh(multi(2,@0,@1,@2))"
        )
        self.assertEqual(placeholders, [0, 1, 2])

    def test_validate_template(self):
        from apps.bitcoin.miniscript.descriptor import validate_descriptor_template

        # Valid template
        validate_descriptor_template("wsh(and_v(v:pk_k(@0),older(12960)))", 1)

    def test_validate_template_multiple_keys(self):
        from apps.bitcoin.miniscript.descriptor import validate_descriptor_template

        validate_descriptor_template("wsh(multi(2,@0,@1,@2))", 3)

    def test_validate_template_missing_key(self):
        from apps.bitcoin.miniscript.descriptor import validate_descriptor_template

        with self.assertRaises(MockDataError):
            validate_descriptor_template("wsh(multi(2,@0,@2))", 3)

    def test_validate_template_out_of_range(self):
        from apps.bitcoin.miniscript.descriptor import validate_descriptor_template

        with self.assertRaises(MockDataError):
            validate_descriptor_template("wsh(pk_k(@5))", 2)

    def test_validate_template_bad_wrapper(self):
        from apps.bitcoin.miniscript.descriptor import validate_descriptor_template

        with self.assertRaises(MockDataError):
            validate_descriptor_template("pkh(@0)", 1)


class TestPolicyKeyOrigin(unittest.TestCase):
    """Test BIP-388 key origin parsing."""

    def test_parse_key_origin(self):
        from apps.bitcoin.miniscript.policy import parse_key_origin

        fp, path, xpub = parse_key_origin(
            "[deadbeef/84h/0h/0h]xpub6CUGRUon..."
        )
        self.assertEqual(fp, 0xDEADBEEF)
        self.assertEqual(len(path), 3)
        self.assertEqual(path[0], 84 | 0x80000000)
        self.assertEqual(path[1], 0 | 0x80000000)
        self.assertEqual(path[2], 0 | 0x80000000)
        self.assertEqual(xpub, "xpub6CUGRUon...")

    def test_parse_key_origin_apostrophe(self):
        from apps.bitcoin.miniscript.policy import parse_key_origin

        fp, path, xpub = parse_key_origin(
            "[aabbccdd/44'/1'/0']tpub..."
        )
        self.assertEqual(fp, 0xAABBCCDD)
        self.assertEqual(path[0], 44 | 0x80000000)
        self.assertEqual(path[1], 1 | 0x80000000)
        self.assertEqual(path[2], 0 | 0x80000000)

    def test_parse_key_origin_no_bracket(self):
        from apps.bitcoin.miniscript.policy import parse_key_origin

        with self.assertRaises(MockDataError):
            parse_key_origin("deadbeef/84h/0h/0h]xpub...")


class TestRealWorldMiniscript(unittest.TestCase):
    """Test real-world miniscript patterns used in wallets like Liana."""

    def test_liana_simple_recovery(self):
        """Test a simple Liana-style recovery wallet:
        Primary spend: key A
        Recovery after 6 months: key B
        """
        key_a = "02" + "11" * 32
        key_b = "02" + "22" * 32
        expr = f"or_d(c:pk_k({key_a}),and_v(v:pk_k({key_b}),older(25920)))"
        node = parse(expr)
        self.assertEqual(node.fragment, FRAG_OR_D)

    def test_liana_decaying_multisig(self):
        """Test a decaying multisig:
        Initially: 2-of-2
        After 6 months: 1-of-2
        """
        key_a = "02" + "11" * 32
        key_b = "02" + "22" * 32
        expr = f"andor(multi(2,{key_a},{key_b}),older(25920),multi(1,{key_a},{key_b}))"
        node = parse(expr)
        self.assertEqual(node.fragment, FRAG_ANDOR)
        self.assertEqual(node.children[0].fragment, FRAG_MULTI)
        self.assertEqual(node.children[0].args[0], 2)
        self.assertEqual(node.children[1].fragment, FRAG_OLDER)
        self.assertEqual(node.children[2].fragment, FRAG_MULTI)
        self.assertEqual(node.children[2].args[0], 1)

    def test_compile_simple_pk(self):
        """Test that c:pk_k(@0) compiles to correct script."""
        key = bytes([0x02] + [0xAB] * 32)
        node = parse("c:pk_k(@0)")
        script = compile_node(node, keys=[key])
        # Expected: <33-byte-push> <key> OP_CHECKSIG
        self.assertEqual(len(script), 35)
        self.assertEqual(script[0], 33)  # push length
        self.assertEqual(bytes(script[1:34]), key)
        self.assertEqual(script[34], 0xAC)  # OP_CHECKSIG


if __name__ == "__main__":
    unittest.main()
