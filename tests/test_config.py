"""Tests for MCP server configuration in msf_harness.mcp.config."""

from __future__ import annotations

from pathlib import Path

import pytest

from msf_harness.mcp.config import _ENV_ALIASES, MsfConfig, _parse_port

REPO_ROOT = Path(__file__).resolve().parents[1]


class TestParsePort:
    """Tests for _parse_port validation."""

    def test_accepts_valid_port(self) -> None:
        assert _parse_port("55553") == 55553

    def test_rejects_non_integer(self) -> None:
        with pytest.raises(ValueError, match="must be an integer"):
            _parse_port("abc")

    def test_rejects_zero(self) -> None:
        with pytest.raises(ValueError, match="1-65535"):
            _parse_port("0")

    def test_rejects_port_above_max(self) -> None:
        with pytest.raises(ValueError, match="1-65535"):
            _parse_port("70000")

    def test_rejects_empty_string(self) -> None:
        with pytest.raises(ValueError, match="must be an integer"):
            _parse_port("")


class TestMsfConfigUri:
    """Tests for MsfConfig.uri property."""

    def test_http_uri_when_ssl_disabled(self) -> None:
        cfg = MsfConfig(host="127.0.0.1", port=55553, user="msf", password="", ssl=False)
        assert cfg.uri == "http://127.0.0.1:55553"

    def test_https_uri_when_ssl_enabled(self) -> None:
        cfg = MsfConfig(host="127.0.0.1", port=55553, user="msf", password="", ssl=True)
        assert cfg.uri == "https://127.0.0.1:55553"


class TestRemoteTlsRequirement:
    """Remote MSF_HOST without TLS fails closed; loopback stays plain (WP-11 stretch)."""

    @pytest.mark.parametrize("host", ["127.0.0.1", "127.0.0.5", "::1", "localhost"])
    def test_loopback_http_allowed(self, host: str) -> None:
        cfg = MsfConfig(host=host, port=55553, user="msf", password="", ssl=False)
        assert cfg.uri.startswith("http://")

    def test_remote_ip_without_ssl_fails_closed(self) -> None:
        with pytest.raises(ValueError, match="MSF_SSL"):
            MsfConfig(host="192.0.2.10", port=55553, user="msf", password="", ssl=False)

    def test_remote_hostname_without_ssl_fails_closed(self) -> None:
        with pytest.raises(ValueError, match="MSF_SSL"):
            MsfConfig(host="kali-vm", port=55553, user="msf", password="", ssl=False)

    def test_remote_ip_with_ssl_allowed(self) -> None:
        cfg = MsfConfig(host="192.0.2.10", port=55553, user="msf", password="", ssl=True)
        assert cfg.uri == "https://192.0.2.10:55553"


class TestNoLiteralDefaultPassword:
    """WP-76a (finding 11): no code-level default MSF password.

    The harness code default is empty, the RPC client refuses an
    empty password with a clear message, and the checked-in example
    env file carries no literal password value. (scripts/doctor.py
    intentionally names the old placeholder to warn on legacy .env
    files; it is a denylist check, not a default, and is out of
    scope for this grep.)
    """

    def test_password_defaults_to_empty_when_env_unset(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.delenv("MSF_PASSWORD", raising=False)
        cfg = MsfConfig(host="127.0.0.1", port=55553, user="msf", ssl=False)
        assert cfg.password == ""

    def test_rpc_client_refuses_empty_password(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from msf_harness.mcp.rpc import client as rpc_client

        empty_cfg = MsfConfig(host="127.0.0.1", port=55553, user="msf", password="", ssl=False)
        monkeypatch.setattr(rpc_client, "_client", None)
        monkeypatch.setattr(rpc_client, "get_config", lambda: empty_cfg)
        with pytest.raises(rpc_client.RpcConnectionError, match="MSF_PASSWORD is not set"):
            rpc_client.get_rpc()

    def test_harness_code_has_no_literal_password_default(self) -> None:
        config_src = (REPO_ROOT / "msf_harness" / "mcp" / "config.py").read_text(encoding="utf-8")
        client_src = (REPO_ROOT / "msf_harness" / "mcp" / "rpc" / "client.py").read_text(encoding="utf-8")
        for src in (config_src, client_src):
            assert "changeme" not in src.lower()
        # The empty default is explicit in the config field.
        assert '_env("MSF_PASSWORD", "")' in config_src

    def test_env_example_carries_no_literal_password(self) -> None:
        lines = (REPO_ROOT / ".env.example").read_text(encoding="utf-8").splitlines()
        assignments = [
            line.split("=", 1)[1].strip()
            for line in lines
            if line.startswith("MSF_PASSWORD=")
        ]
        assert assignments == [""], ".env.example must ship an empty MSF_PASSWORD"
        assert "changeme" not in "\n".join(lines).lower()


class TestEnvAliases:
    """Tests for msfmcpd-compatible environment variable aliases."""

    def test_env_aliases_maps_api_host_to_host(self) -> None:
        assert _ENV_ALIASES["MSF_API_HOST"] == "MSF_HOST"
        assert _ENV_ALIASES["MSF_API_PORT"] == "MSF_PORT"
        assert _ENV_ALIASES["MSF_API_USER"] == "MSF_USER"
        assert _ENV_ALIASES["MSF_API_PASSWORD"] == "MSF_PASSWORD"
        assert _ENV_ALIASES["MSF_API_SSL"] == "MSF_SSL"
