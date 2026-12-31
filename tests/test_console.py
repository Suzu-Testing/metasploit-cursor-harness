"""Tests for console security: quote escaping and option key validation."""

from __future__ import annotations

import pytest

from msf_harness.mcp.rpc.console import _quote_val, validate_option_key, validate_option_value
from msf_harness.mcp.rpc.execute import apply_module_options


class TestQuoteVal:
    def test_simple_value_unquoted(self):
        assert _quote_val("RHOSTS") == "RHOSTS"

    def test_value_with_spaces_quoted(self):
        assert _quote_val("hello world") == '"hello world"'

    def test_embedded_quote_escaped(self):
        result = _quote_val('say "hello"')
        assert result == '"say \\"hello\\""'

    def test_embedded_backslash_escaped(self):
        result = _quote_val("path\\to\\file")
        assert result == '"path\\\\to\\\\file"'

    def test_bool_true(self):
        assert _quote_val(True) == "true"

    def test_bool_false(self):
        assert _quote_val(False) == "false"

    def test_integer_passthrough(self):
        assert _quote_val(4444) == "4444"


class TestOptionKeyValidation:
    def test_valid_keys(self):
        for key in ["RHOSTS", "LPORT", "AutoCheck", "PAYLOAD", "TARGET_0"]:
            validate_option_key(key)

    def test_invalid_key_with_spaces(self):
        with pytest.raises(ValueError, match="Invalid option key"):
            validate_option_key("BAD KEY")

    def test_invalid_key_with_semicolon(self):
        with pytest.raises(ValueError, match="Invalid option key"):
            validate_option_key("KEY;DROP")

    def test_invalid_key_starts_with_digit(self):
        with pytest.raises(ValueError, match="Invalid option key"):
            validate_option_key("0INVALID")

    def test_empty_key(self):
        with pytest.raises(ValueError, match="Invalid option key"):
            validate_option_key("")


class TestOptionValueValidation:
    """Control characters in option values are rejected (PYSEC-2026-500 class)."""

    def test_newline_rejected(self):
        with pytest.raises(ValueError, match="control characters"):
            validate_option_value("RHOSTS", "10.10.0.5\nset PAYLOAD x")

    def test_carriage_return_rejected(self):
        with pytest.raises(ValueError, match="control characters"):
            validate_option_value("RHOSTS", "10.10.0.5\rinjected")

    def test_null_byte_rejected(self):
        with pytest.raises(ValueError, match="control characters"):
            validate_option_value("RHOSTS", "10.10.0.5\x00")

    def test_plain_values_accepted(self):
        for value in ["10.10.0.5", "hello world", "a;b", 'say "hi"', "C:\\path", 4444, True, None]:
            validate_option_value("RHOSTS", value)

    def test_apply_module_options_rejects_newline(self):
        class _Mod(dict):
            modulename = "test/module"

        mod = _Mod()
        with pytest.raises(ValueError, match="control characters"):
            apply_module_options(mod, {"RHOSTS": "10.10.0.5\nuse exploit/x"})


class TestInjectionPrevention:
    """Tests for MSF console command injection prevention."""

    def test_newline_in_value_escaped(self) -> None:
        result = _quote_val("value\ninjected")
        assert result == '"value\ninjected"'

    def test_null_byte_in_key_rejected(self) -> None:
        with pytest.raises(ValueError, match="Invalid option key"):
            validate_option_key("KEY\x00DROP")

    def test_semicolon_in_value_safe(self) -> None:
        assert _quote_val("value;cmd") == '"value;cmd"'
