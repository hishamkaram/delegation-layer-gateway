"""Hermetic parity-driver contract tests. No Native/provider process starts."""

import base64
import copy
import hashlib
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

from e2e_contracts import ProofFailure
from e2e_native_parity import (
    PAGE_BYTES,
    NativeParityHarness,
    check_history_page,
    encoded_path,
    read_all_ranges,
)


class RangeOracleTests(unittest.TestCase):
    def test_hidden_binary_fixture_exceeds_old_limit_and_reaches_exact_eof(self):
        expected = bytes(range(256)) * 1027 + b"independent-tail"
        calls = []

        def fetch(offset, version):
            calls.append((offset, version))
            chunk = expected[offset : offset + PAGE_BYTES]
            end = offset + len(chunk)
            return {
                "data_base64": base64.b64encode(chunk).decode(),
                "offset": offset,
                "next_offset": end,
                "eof": end == len(expected),
                "version": "original",
            }

        self.assertEqual(read_all_ranges(fetch, expected), "original")
        self.assertGreater(len(expected), 128 << 10)
        self.assertEqual(
            [offset for offset, _ in calls], list(range(0, len(expected), PAGE_BYTES))
        )
        self.assertEqual(calls[0][1], None)
        self.assertTrue(all(version == "original" for _, version in calls[1:]))

    def test_corruption_skip_false_eof_and_changed_version_are_rejected(self):
        expected = b"x" * (PAGE_BYTES + 1)
        for fault in ("data", "offset", "next_offset", "eof", "version"):
            with self.subTest(fault=fault):

                def fetch(offset, _version):
                    chunk = expected[offset : offset + PAGE_BYTES]
                    end = offset + len(chunk)
                    page = {
                        "data_base64": base64.b64encode(chunk).decode(),
                        "offset": offset,
                        "next_offset": end,
                        "eof": end == len(expected),
                        "version": "first",
                    }
                    if fault == "data":
                        page["data_base64"] = base64.b64encode(b"wrong").decode()
                    elif fault == "offset":
                        page["offset"] += 1
                    elif fault == "next_offset":
                        page["next_offset"] += 1
                    elif fault == "eof":
                        page["eof"] = not page["eof"]
                    elif offset:
                        page["version"] = "changed"
                    return page

                with self.assertRaises(ProofFailure):
                    read_all_ranges(fetch, expected)

    def test_path_codec_preserves_byte_authority_without_surrogate_json(self):
        self.assertEqual(
            encoded_path(Path("/valid/cwd")), {"absolute_path": "/valid/cwd"}
        )
        path = b"/owned/cwd-\xff/.hidden-\xfe"
        selected = encoded_path(path)
        self.assertEqual(set(selected), {"absolute_path_base64"})
        self.assertEqual(
            base64.b64decode(selected["absolute_path_base64"], validate=True), path
        )

    def test_history_eof_is_not_complete_when_indexing_is_incomplete(self):
        self.assertTrue(
            check_history_page(
                {"eof": True, "complete": False, "progress": {"incomplete": True}}
            )
        )
        with self.assertRaises(ProofFailure):
            check_history_page(
                {"eof": True, "complete": True, "progress": {"incomplete": True}}
            )
        with self.assertRaises(ProofFailure):
            check_history_page(
                {
                    "eof": True,
                    "complete": False,
                    "next_cursor": "next",
                    "progress": {"incomplete": False},
                }
            )


class IdentityAndCleanupTests(unittest.TestCase):
    def test_parity_enrollment_preserves_native_unrestricted_default_by_omission(self):
        class StopAfterIntake(Exception):
            pass

        for result in ("success", "command_failure", "missing_file", "invalid_file"):
            with (
                self.subTest(result=result),
                tempfile.TemporaryDirectory() as temporary,
            ):
                harness = object.__new__(NativeParityHarness)
                harness.args = SimpleNamespace(gateway=Path("/fixture/gateway"))
                harness.base = Path(temporary)
                harness.gateway_config_path = harness.base / "gateway.json"
                harness.env = {"FIXTURE_ENV": "owned"}
                harness.sequence = 0
                harness.interruptions = mock.Mock()
                harness.roots = []
                root = SimpleNamespace(base=harness.base, start=mock.Mock())
                token = root.base / "native-enrollment.json"

                def run(_name, argv, _cwd, **_options):
                    # The real CLI's successful enrollment command writes its
                    # JSON file and deliberately has empty stdout. Keep the
                    # inherited Harness.command JSON decoder real in this test.
                    stdout = "{}"
                    if argv[1:3] == ["devices", "enrollment-token"]:
                        if result == "command_failure":
                            raise ProofFailure("file-output command failed")
                        if result != "missing_file":
                            token.write_text(
                                '{"device_id":"file-owned-device"}'
                                if result == "success"
                                else "not-json"
                            )
                        stdout = ""
                    return SimpleNamespace(
                        json=lambda **_kwargs: json.loads(stdout), exit_code=0
                    )

                harness.processes = mock.Mock()
                harness.processes.run.side_effect = run
                harness.start_native_connector = mock.Mock(side_effect=StopAfterIntake)
                expected = {
                    "success": StopAfterIntake,
                    "command_failure": ProofFailure,
                    "missing_file": FileNotFoundError,
                    "invalid_file": json.JSONDecodeError,
                }[result]
                with (
                    mock.patch("e2e_native_parity.ParityRoot", return_value=root),
                    self.assertRaises(expected) as observed,
                ):
                    harness.start_connectors()
                if result == "success":
                    self.assertEqual(root.device, "file-owned-device")
                    harness.start_native_connector.assert_called_once_with(root, token)
                else:
                    harness.start_native_connector.assert_not_called()
                    self.assertFalse(hasattr(root, "device"))
                    if result == "invalid_file":
                        self.assertEqual(observed.exception.doc, "not-json")
                    elif result == "missing_file":
                        self.assertEqual(observed.exception.filename, str(token))
                self.assertEqual(harness.roots, [root])
                root.start.assert_called_once_with()
                self.assertEqual(harness.processes.run.call_count, 2)
                self.assertEqual(harness.sequence, 2)
                self.assertNotEqual(
                    harness.processes.run.call_args_list[0].args[0],
                    harness.processes.run.call_args_list[1].args[0],
                )
                _, argv, cwd = harness.processes.run.call_args.args
                self.assertEqual(
                    argv,
                    [
                        harness.args.gateway,
                        "devices",
                        "enrollment-token",
                        "--config",
                        harness.gateway_config_path,
                        "--subject",
                        "local-e2e-subject",
                        "--name",
                        "native-parity",
                        "--output-file",
                        token,
                    ],
                )
                self.assertEqual(cwd, harness.base)
                options = dict(harness.processes.run.call_args.kwargs)
                self.assertEqual(options.pop("expected", 0), 0)
                self.assertEqual(options, {"timeout": 40, "environment": harness.env})

    def harness(self):
        harness = object.__new__(NativeParityHarness)
        harness.operations = {}
        harness.closed_operations = set()
        harness.summary = {"stages": []}
        harness.brief_canary = "literal"
        harness.until = lambda check, *_args: check()
        return harness

    def test_local_identity_is_registered_before_uncertain_dispatch(self):
        harness = self.harness()
        root = SimpleNamespace(
            tasks=[], base=Path("/owned"), workspace=Path("/owned/cwd")
        )
        root.command = mock.Mock(side_effect=ProofFailure("lost response"))
        with mock.patch.object(Path, "write_text"), self.assertRaises(ProofFailure):
            harness.local_task(root)
        self.assertEqual(len(root.tasks), 1)
        argv = root.command.call_args.args[0]
        self.assertEqual(argv[argv.index("--id") + 1], root.tasks[0])
        self.assertNotIn("--origin", argv)
        self.assertEqual(argv[argv.index("--permission") + 1], "read-only")
        self.assertEqual(argv[argv.index("--budget") + 1], "30s")

    def test_omitted_permission_and_replay_keep_original_preparation(self):
        harness = self.harness()
        prepared = {
            "operation_id": "a" * 32,
            "task_id": "b" * 32,
            "expires_at": "2026-12-04T22:00:00Z",
        }
        harness.prepare_selected = mock.Mock(return_value=prepared)
        harness.mcp = mock.Mock(return_value=prepared)
        root = SimpleNamespace(
            device="device",
            tasks=[],
            selection={
                "version": 2,
                "scope_id": "device",
                "absolute_path": "/owned",
                "access_revision": 3,
            },
        )
        self.assertEqual(harness.prepare_parity(root, permission=None), prepared)
        request = harness.prepare_selected.call_args.args[0]
        self.assertNotIn("permission", request["native_options"])
        self.assertEqual(
            request["native_options"],
            {"provider": "pi:json", "budget": "30s", "model": "openai/gpt-4.1"},
        )
        harness.mcp.assert_called_once_with("prepare_dispatch", request)
        self.assertEqual(root.tasks, [prepared["task_id"]])
        self.assertEqual(
            harness.operations[prepared["operation_id"]]["task_id"], prepared["task_id"]
        )

    def test_unsupported_default_fences_same_identity_and_never_claims_absence(self):
        harness = self.harness()
        prepared = {"operation_id": "a" * 32, "task_id": "b" * 32}
        harness.prepare_parity = mock.Mock(return_value=prepared)
        harness.operations[prepared["operation_id"]] = {"cancellation_id": "c" * 32}
        harness.fixture_attempts = mock.Mock(
            return_value={"attempted": 2, "rejected_concurrent": 0, "rejected_limit": 0}
        )
        harness.mcp = mock.Mock(side_effect=[{"code": "unsupported_permission"}, {}])
        harness.await_operation = mock.Mock()
        root = SimpleNamespace()
        harness.unsupported_default(root)
        self.assertFalse(harness.summary["unsupported_default"]["absence_inferred"])
        self.assertEqual(
            harness.mcp.call_args_list[1],
            mock.call(
                "cancel_task", {"operation_id": "a" * 32, "cancellation_id": "c" * 32}
            ),
        )
        harness.await_operation.assert_called_once_with("a" * 32)

    def test_inherited_run_cleans_up_after_each_new_stage_failure(self):
        for failed in (
            "start_network",
            "start_connectors",
            "task_scenarios",
            "recovery_scenarios",
        ):
            with self.subTest(stage=failed):
                harness = self.harness()
                harness.base = Path("/owned/evidence")
                harness.interruptions = mock.Mock()
                harness.finish = mock.Mock(return_value=False)
                for name in (
                    "start_network",
                    "start_connectors",
                    "task_scenarios",
                    "recovery_scenarios",
                ):
                    setattr(
                        harness,
                        name,
                        mock.Mock(
                            side_effect=ProofFailure("stage fault")
                            if name == failed
                            else None
                        ),
                    )
                with mock.patch("builtins.print"):
                    self.assertEqual(harness.run(), 3)
                harness.finish.assert_called_once_with()
                self.assertEqual(harness.summary["result"], "failed")


class ReadAndAuthorizationTests(unittest.TestCase):
    def test_catalog_absence_requires_owner_reason_not_generic_failure(self):
        harness = object.__new__(NativeParityHarness)
        harness.summary = {"stages": []}
        pages = [
            {"providers": [{"id": "pi:json"}]},
            {"capability": {"provider": "pi:json"}},
            {"context": {"features": ["device-path-context-v1"]}},
            {"workspaces": []},
            {"checkpoints": []},
            {"teams": {"teams": []}},
        ]
        root = SimpleNamespace(device="device", workspace=Path("/owned/project"))
        harness.mcp = mock.Mock(
            side_effect=[
                *pages,
                {
                    "code": "observation_failed",
                    "reason_code": "scheduler_not_initialized",
                },
            ]
        )
        harness.catalog_parity(root)
        self.assertIn("scheduler_not_initialized", harness.summary["scheduler_catalog"])
        harness.mcp = mock.Mock(side_effect=[*pages, {"code": "observation_failed"}])
        with self.assertRaises(ProofFailure):
            harness.catalog_parity(root)

    def test_log_pages_use_public_descriptor_and_verify_whole_stream(self):
        harness = object.__new__(NativeParityHarness)
        harness.summary = {}
        expected = b"independent fixture stdout"
        descriptor = {
            "path": "/owned/tasks/id/raw/stdout",
            "available": True,
            "sealed": True,
            "size": len(expected),
            "sha256": hashlib.sha256(expected).hexdigest(),
        }
        page = {
            "offset": 0,
            "length": len(expected),
            "observed_size": len(expected),
            "data_base64": base64.b64encode(expected).decode(),
            "range_sha256": descriptor["sha256"],
            "cursor": "end",
            "end_of_observed_file": True,
        }
        harness.mcp = mock.Mock(
            side_effect=[
                {"logs": [descriptor]},
                {"log_range": page},
                {"code": "interaction_unavailable"},
            ]
        )
        reference = {"device_id": "device", "task_id": "b" * 32}
        harness.log_and_event_reads(reference)
        self.assertEqual(
            harness.mcp.call_args_list[1].args[1],
            {**reference, "stream": "stdout", "limit": PAGE_BYTES, "offset": 0},
        )
        self.assertIn("not proven", harness.summary["pi_interaction"])

    def disconnect_harness(self, *, unauthorized_snapshot=False):
        harness = object.__new__(NativeParityHarness)
        prepared = {"operation_id": "a" * 32, "task_id": "b" * 32}
        harness.summary = {"stages": [], "attributed_operation": prepared}
        harness.roots = [SimpleNamespace(device="owned-device")]
        harness.connectors = [object()]
        harness.until = lambda check, *_args: check()
        harness.device_online = mock.Mock(return_value=False)
        harness.stop_process = mock.Mock()
        harness.admin = mock.Mock()
        facts = {"source": "native_current", "observed_at": "2026-12-04T20:00:00Z"}
        dated = {**prepared, "observation": {"facts": facts}}
        snapshot = {
            **prepared,
            "observation": {
                "stale": True,
                "facts": copy.deepcopy(facts),
                "facts_observed_at": facts["observed_at"],
            },
        }
        denied = {"code": "not_found"}
        if unauthorized_snapshot:
            denied["last_observation"] = snapshot
        harness.mcp = mock.Mock(
            side_effect=[
                dated,
                {"code": "device_offline", "last_observation": snapshot},
                denied,
            ]
        )
        return harness

    def test_disconnect_keeps_ids_and_dated_facts_revocation_removes_snapshot(self):
        harness = self.disconnect_harness()
        harness.recovery_scenarios()
        harness.stop_process.assert_called_once_with(harness.connectors[0])
        harness.admin.assert_called_once_with(
            "revoke-device", {"device_id": "owned-device", "revoked": True}
        )
        for call in harness.mcp.call_args_list:
            self.assertEqual(call.args[1], {"operation_id": "a" * 32})

    def test_revocation_snapshot_leak_is_a_failure(self):
        harness = self.disconnect_harness(unauthorized_snapshot=True)
        with self.assertRaises(ProofFailure):
            harness.recovery_scenarios()

    def test_unavailable_pi_events_cannot_be_fabricated_as_empty_success(self):
        harness = object.__new__(NativeParityHarness)
        harness.summary = {}
        harness.mcp = mock.Mock(
            side_effect=[{"logs": []}, {"code": "observation_failed"}]
        )
        with self.assertRaises(ProofFailure):
            harness.log_and_event_reads({"device_id": "device", "task_id": "b" * 32})


if __name__ == "__main__":
    unittest.main()
