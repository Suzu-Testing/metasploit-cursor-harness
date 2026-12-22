"""Red-first tests for the result-aware check registry (WP-11).

Flaw under test: record_check fired unconditionally before the
vulnerable / not-vulnerable interpretation, so a "not vulnerable"
result (or an error-shaped result) satisfied was_check_run and let a
later msf_run_exploit(run_check_first=False) pass the 1-hour TTL gate
in roe.py. Only a vulnerable outcome may satisfy the gate.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest
from mcp.server.fastmcp import FastMCP

from msf_harness.mcp.policy.roe import (
    _check_registry,
    classify_check_result,
    record_check,
    record_check_result,
    was_check_run,
)
from msf_harness.mcp.tools import module_tools

TARGET = "10.10.10.2"
MODULE = "exploit/test/module"


@pytest.fixture(autouse=True)
def _clear_registry() -> Any:
    _check_registry.clear()
    yield
    _check_registry.clear()


@pytest.fixture
def module_registry(roe_paths: dict[str, Path]) -> dict[str, Any]:
    mcp = FastMCP("test-check-registry")
    module_tools.register(mcp)
    return {
        name: mcp._tool_manager.get_tool(name).fn
        for name in ("msf_module_check", "msf_run_exploit")
    }


def _patch_exploit_success(
    monkeypatch: pytest.MonkeyPatch,
    mock_rpc_client: MagicMock,
    console_calls: list[Any],
) -> None:
    mock_rpc_client.sessions.list = {}
    monkeypatch.setattr("msf_harness.mcp.tools.module_tools.get_rpc", lambda: mock_rpc_client)
    monkeypatch.setattr("msf_harness.mcp.rpc.client.get_rpc", lambda: mock_rpc_client)
    monkeypatch.setattr("msf_harness.mcp.tools.module_tools.cleanup_jobs", lambda c: [])

    def fake_console(*args: Any, **kwargs: Any) -> dict[str, Any]:
        console_calls.append((args, kwargs))
        return {"status": "success", "session_id": 1, "message": "Opened session"}

    monkeypatch.setattr(
        "msf_harness.mcp.tools.module_tools.execute_module_via_console", fake_console
    )


class TestClassifyCheckResult:
    @pytest.mark.parametrize(
        "result",
        [
            True,
            "vulnerable",
            "Appears vulnerable",
            "target is vulnerable to this flaw",
            {"result": "vulnerable"},
            {"result": "Vulnerable"},
            {"status": "vulnerable"},
        ],
    )
    def test_vulnerable_outcomes(self, result: Any) -> None:
        assert classify_check_result(result) == "vulnerable"

    @pytest.mark.parametrize(
        "result",
        [
            False,
            "safe",
            "Safe",
            "not vulnerable",
            "Target is not vulnerable",
            "target is safe",
            {"result": "safe"},
            {"result": "not vulnerable"},
        ],
    )
    def test_not_vulnerable_outcomes(self, result: Any) -> None:
        assert classify_check_result(result) == "not_vulnerable"

    @pytest.mark.parametrize(
        "result",
        [
            {"error": "rpc exploded"},
            {"error": "connection refused", "result": "unknown"},
            "error: check failed to run",
            "Exception raised during check",
        ],
    )
    def test_error_outcomes(self, result: Any) -> None:
        assert classify_check_result(result) == "error"

    @pytest.mark.parametrize("result", [None, "", {}, "unsupported", "unknown", 0])
    def test_unknown_outcomes(self, result: Any) -> None:
        assert classify_check_result(result) == "unknown"


class TestRecordCheckResultRegistry:
    """Registry/TTL semantics in roe.py, per outcome."""

    def test_vulnerable_records_and_satisfies_ttl_gate(self) -> None:
        outcome = record_check_result("eng-1", MODULE, TARGET, {"result": "vulnerable"})
        assert outcome == "vulnerable"
        assert was_check_run("eng-1", MODULE, TARGET)

    @pytest.mark.parametrize(
        "result",
        [False, "safe", "not vulnerable", {"result": "safe"}, "target is safe"],
    )
    def test_not_vulnerable_does_not_satisfy_gate(self, result: Any) -> None:
        outcome = record_check_result("eng-1", MODULE, TARGET, result)
        assert outcome == "not_vulnerable"
        assert not was_check_run("eng-1", MODULE, TARGET)

    @pytest.mark.parametrize(
        "result",
        [{"error": "boom"}, "error: timeout", None, {}, "unsupported"],
    )
    def test_error_and_unknown_do_not_satisfy_gate(self, result: Any) -> None:
        record_check_result("eng-1", MODULE, TARGET, result)
        assert not was_check_run("eng-1", MODULE, TARGET)

    def test_not_vulnerable_evicts_prior_vulnerable_record(self) -> None:
        record_check_result("eng-1", MODULE, TARGET, "vulnerable")
        assert was_check_run("eng-1", MODULE, TARGET)
        record_check_result("eng-1", MODULE, TARGET, "not vulnerable")
        assert not was_check_run("eng-1", MODULE, TARGET)

    def test_record_check_with_result_kwarg_is_result_aware(self) -> None:
        assert record_check("eng-1", MODULE, TARGET, result="safe") is False
        assert not was_check_run("eng-1", MODULE, TARGET)
        assert record_check("eng-1", MODULE, TARGET, result="vulnerable") is True
        assert was_check_run("eng-1", MODULE, TARGET)

    def test_legacy_three_arg_record_check_still_records(self) -> None:
        # Existing callers/tests record an already-qualified vulnerable check.
        record_check("eng-1", MODULE, TARGET)
        assert was_check_run("eng-1", MODULE, TARGET)


class TestModuleCheckRecording:
    """Standalone msf_module_check must only record vulnerable outcomes."""

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "result",
        ["not vulnerable", "safe", False, {"result": "safe"}],
    )
    async def test_not_vulnerable_result_not_recorded(
        self,
        module_registry: dict[str, Any],
        roe_paths: dict[str, Path],
        mock_rpc_client: MagicMock,
        monkeypatch: pytest.MonkeyPatch,
        result: Any,
    ) -> None:
        monkeypatch.setattr("msf_harness.mcp.tools.module_tools.get_rpc", lambda: mock_rpc_client)
        monkeypatch.setattr(
            "msf_harness.mcp.tools.module_tools.check_module", lambda *a, **kw: result
        )
        out = await module_registry["msf_module_check"](
            engagement_id=roe_paths["engagement_id"],
            module_type="exploit",
            module_name="exploit/test/module",
            options={"RHOSTS": TARGET},
        )
        assert out["status"] == "ok"
        assert out["data"]["check_outcome"] == "not_vulnerable"
        assert out["data"]["check_recorded"] is False
        assert not was_check_run(roe_paths["engagement_id"], MODULE, TARGET)

    @pytest.mark.asyncio
    async def test_vulnerable_result_recorded(
        self,
        module_registry: dict[str, Any],
        roe_paths: dict[str, Path],
        mock_rpc_client: MagicMock,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setattr("msf_harness.mcp.tools.module_tools.get_rpc", lambda: mock_rpc_client)
        monkeypatch.setattr(
            "msf_harness.mcp.tools.module_tools.check_module",
            lambda *a, **kw: {"result": "vulnerable"},
        )
        out = await module_registry["msf_module_check"](
            engagement_id=roe_paths["engagement_id"],
            module_type="exploit",
            module_name="exploit/test/module",
            options={"RHOSTS": TARGET},
        )
        assert out["status"] == "ok"
        assert out["data"]["check_outcome"] == "vulnerable"
        assert out["data"]["check_recorded"] is True
        assert was_check_run(roe_paths["engagement_id"], MODULE, TARGET)

    @pytest.mark.asyncio
    async def test_error_result_not_recorded(
        self,
        module_registry: dict[str, Any],
        roe_paths: dict[str, Path],
        mock_rpc_client: MagicMock,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setattr("msf_harness.mcp.tools.module_tools.get_rpc", lambda: mock_rpc_client)
        monkeypatch.setattr(
            "msf_harness.mcp.tools.module_tools.check_module",
            lambda *a, **kw: {"error": "rpc exploded"},
        )
        out = await module_registry["msf_module_check"](
            engagement_id=roe_paths["engagement_id"],
            module_type="exploit",
            module_name="exploit/test/module",
            options={"RHOSTS": TARGET},
        )
        assert out["status"] == "ok"
        assert out["data"]["check_outcome"] == "error"
        assert out["data"]["check_recorded"] is False
        assert not was_check_run(roe_paths["engagement_id"], MODULE, TARGET)

    @pytest.mark.asyncio
    async def test_raising_check_not_recorded(
        self,
        module_registry: dict[str, Any],
        roe_paths: dict[str, Path],
        mock_rpc_client: MagicMock,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        def boom(*args: Any, **kwargs: Any) -> Any:
            raise RuntimeError("rpc down")

        monkeypatch.setattr("msf_harness.mcp.tools.module_tools.get_rpc", lambda: mock_rpc_client)
        monkeypatch.setattr("msf_harness.mcp.tools.module_tools.check_module", boom)
        out = await module_registry["msf_module_check"](
            engagement_id=roe_paths["engagement_id"],
            module_type="exploit",
            module_name="exploit/test/module",
            options={"RHOSTS": TARGET},
        )
        assert out["status"] == "error"
        assert not was_check_run(roe_paths["engagement_id"], MODULE, TARGET)

    @pytest.mark.asyncio
    async def test_not_vulnerable_check_then_exploit_without_check_denied(
        self,
        module_registry: dict[str, Any],
        roe_paths: dict[str, Path],
        mock_rpc_client: MagicMock,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """End-to-end flaw: safe check must not satisfy the exploit TTL gate."""
        monkeypatch.setattr("msf_harness.mcp.tools.module_tools.get_rpc", lambda: mock_rpc_client)
        monkeypatch.setattr("msf_harness.mcp.rpc.client.get_rpc", lambda: mock_rpc_client)
        monkeypatch.setattr(
            "msf_harness.mcp.tools.module_tools.check_module",
            lambda *a, **kw: "not vulnerable",
        )
        await module_registry["msf_module_check"](
            engagement_id=roe_paths["engagement_id"],
            module_type="exploit",
            module_name="exploit/test/module",
            options={"RHOSTS": TARGET},
        )
        console_calls: list[Any] = []
        _patch_exploit_success(monkeypatch, mock_rpc_client, console_calls)
        out = await module_registry["msf_run_exploit"](
            engagement_id=roe_paths["engagement_id"],
            module_name="exploit/test/module",
            options={"RHOSTS": TARGET},
            run_check_first=False,
        )
        assert out["status"] == "denied"
        assert console_calls == []


class TestInlinePreExploitCheck:
    """msf_run_exploit(run_check_first=True) interpretation and recording."""

    @pytest.mark.asyncio
    async def test_inline_safe_blocks_and_does_not_record(
        self,
        module_registry: dict[str, Any],
        roe_paths: dict[str, Path],
        mock_rpc_client: MagicMock,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        console_calls: list[Any] = []
        _patch_exploit_success(monkeypatch, mock_rpc_client, console_calls)
        monkeypatch.setattr(
            "msf_harness.mcp.tools.module_tools.check_module",
            lambda *a, **kw: {"result": "safe"},
        )
        out = await module_registry["msf_run_exploit"](
            engagement_id=roe_paths["engagement_id"],
            module_name="exploit/test/module",
            options={"RHOSTS": TARGET},
            run_check_first=True,
        )
        assert out["status"] == "not_vulnerable"
        assert console_calls == []
        assert not was_check_run(roe_paths["engagement_id"], MODULE, TARGET)

    @pytest.mark.asyncio
    async def test_inline_safe_evicts_prior_record(
        self,
        module_registry: dict[str, Any],
        roe_paths: dict[str, Path],
        mock_rpc_client: MagicMock,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        record_check(roe_paths["engagement_id"], MODULE, TARGET)
        console_calls: list[Any] = []
        _patch_exploit_success(monkeypatch, mock_rpc_client, console_calls)
        monkeypatch.setattr(
            "msf_harness.mcp.tools.module_tools.check_module", lambda *a, **kw: "safe"
        )
        out = await module_registry["msf_run_exploit"](
            engagement_id=roe_paths["engagement_id"],
            module_name="exploit/test/module",
            options={"RHOSTS": TARGET},
            run_check_first=True,
        )
        assert out["status"] == "not_vulnerable"
        assert not was_check_run(roe_paths["engagement_id"], MODULE, TARGET)

    @pytest.mark.asyncio
    async def test_inline_vulnerable_records_and_exploits(
        self,
        module_registry: dict[str, Any],
        roe_paths: dict[str, Path],
        mock_rpc_client: MagicMock,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        console_calls: list[Any] = []
        _patch_exploit_success(monkeypatch, mock_rpc_client, console_calls)
        monkeypatch.setattr(
            "msf_harness.mcp.tools.module_tools.check_module",
            lambda *a, **kw: {"result": "vulnerable"},
        )
        out = await module_registry["msf_run_exploit"](
            engagement_id=roe_paths["engagement_id"],
            module_name="exploit/test/module",
            options={"RHOSTS": TARGET},
            run_check_first=True,
        )
        assert out["status"] == "ok"
        assert len(console_calls) == 1
        assert was_check_run(roe_paths["engagement_id"], MODULE, TARGET)

    @pytest.mark.asyncio
    async def test_inline_error_result_blocks_and_does_not_record(
        self,
        module_registry: dict[str, Any],
        roe_paths: dict[str, Path],
        mock_rpc_client: MagicMock,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        console_calls: list[Any] = []
        _patch_exploit_success(monkeypatch, mock_rpc_client, console_calls)
        monkeypatch.setattr(
            "msf_harness.mcp.tools.module_tools.check_module",
            lambda *a, **kw: {"error": "rpc exploded"},
        )
        out = await module_registry["msf_run_exploit"](
            engagement_id=roe_paths["engagement_id"],
            module_name="exploit/test/module",
            options={"RHOSTS": TARGET},
            run_check_first=True,
        )
        assert out["status"] == "module_check_failed"
        assert console_calls == []
        assert not was_check_run(roe_paths["engagement_id"], MODULE, TARGET)

    @pytest.mark.asyncio
    async def test_inline_raising_check_blocks_fail_closed(
        self,
        module_registry: dict[str, Any],
        roe_paths: dict[str, Path],
        mock_rpc_client: MagicMock,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        def boom(*args: Any, **kwargs: Any) -> Any:
            raise RuntimeError("rpc down")

        console_calls: list[Any] = []
        _patch_exploit_success(monkeypatch, mock_rpc_client, console_calls)
        monkeypatch.setattr("msf_harness.mcp.tools.module_tools.check_module", boom)
        out = await module_registry["msf_run_exploit"](
            engagement_id=roe_paths["engagement_id"],
            module_name="exploit/test/module",
            options={"RHOSTS": TARGET},
            run_check_first=True,
        )
        assert out["status"] == "module_check_failed"
        assert console_calls == []
        assert not was_check_run(roe_paths["engagement_id"], MODULE, TARGET)

    @pytest.mark.asyncio
    async def test_inline_unknown_proceeds_but_does_not_record(
        self,
        module_registry: dict[str, Any],
        roe_paths: dict[str, Path],
        mock_rpc_client: MagicMock,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Opaque check payloads keep prior inline behaviour but never record."""
        console_calls: list[Any] = []
        _patch_exploit_success(monkeypatch, mock_rpc_client, console_calls)
        monkeypatch.setattr(
            "msf_harness.mcp.tools.module_tools.check_module", lambda *a, **kw: None
        )
        out = await module_registry["msf_run_exploit"](
            engagement_id=roe_paths["engagement_id"],
            module_name="exploit/test/module",
            options={"RHOSTS": TARGET},
            run_check_first=True,
        )
        assert out["status"] == "ok"
        assert not was_check_run(roe_paths["engagement_id"], MODULE, TARGET)
