"""Hermetic parity-driver contract tests. No Native/provider process starts."""

import base64
import copy
import hashlib
import json
import os
from pathlib import Path
import sys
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


class DeviceSelectionControllerTests(unittest.TestCase):
    def harness(self, directory):
        harness = object.__new__(NativeParityHarness)
        harness.args = SimpleNamespace(gateway=Path("/fixture/gateway"))
        harness.base = directory
        harness.gateway_config_path = directory / "gateway.json"
        harness.env = {"FIXTURE_ENV": "owned"}
        harness.material = {"ca_file": "/fixture/ca", "token_file": "/fixture/token"}
        harness.public = "https://fixture.example"
        harness.sequence = 0
        harness.roots = []
        harness.responses = []
        harness.summary = {"stages": []}
        harness.interruptions = mock.Mock()
        harness.until = lambda check, *_args: check()
        harness.pace_mcp = mock.Mock()
        return harness

    def selected(self, arguments, expected, revision):
        # FileSelection.scope_id is required by the registered MCP schema.
        # Version/revision remain server-captured values, not controller defaults.
        selection = arguments["selection"]
        self.assertEqual(selection.get("scope_id"), "device-filesystem")
        keys = set(selection) - {"scope_id"}
        self.assertIn(keys, ({"absolute_path"}, {"absolute_path_base64"}))
        raw = (
            selection["absolute_path"].encode("utf-8", errors="strict")
            if "absolute_path" in selection
            else base64.b64decode(selection["absolute_path_base64"], validate=True)
        )
        self.assertEqual(raw, os.fsencode(expected))
        return {**selection, "version": 2, "access_revision": revision}

    def test_initial_discovery_supplies_closed_device_selection(self):
        with tempfile.TemporaryDirectory() as temporary:
            harness = self.harness(Path(temporary))
            root = SimpleNamespace(
                base=harness.base,
                workspace=harness.base / "workspace",
                start=mock.Mock(),
            )
            harness.command = mock.Mock()

            def enroll(_name, argv, _cwd, **_options):
                Path(argv[-1]).write_text('{"device_id":"owned-device"}')

            harness.processes = mock.Mock()
            harness.processes.run.side_effect = enroll
            harness.start_native_connector = mock.Mock()
            harness.device_online = mock.Mock(return_value=True)
            harness.device_capabilities = mock.Mock(
                return_value={"access": {"mode": "unrestricted", "revision": 7}}
            )
            harness.filesystem_parity = mock.Mock()
            harness.catalog_parity = mock.Mock()

            def helper(operation, value):
                self.assertEqual(operation, "mcp")
                if value["tool"] == "list_workspaces":
                    data = {"workspaces": [], "scopes": [{"kind": "device"}]}
                else:
                    self.assertEqual(value["tool"], "get_capabilities")
                    data = {
                        "selection": self.selected(
                            value["arguments"], root.workspace, 7
                        )
                    }
                return {"structuredContent": {"data": data}}

            harness.helper = mock.Mock(side_effect=helper)
            with mock.patch("e2e_native_parity.ParityRoot", return_value=root):
                harness.start_connectors()
            self.assertEqual(
                root.selection,
                {
                    "scope_id": "device-filesystem",
                    "absolute_path": str(root.workspace),
                    "version": 2,
                    "access_revision": 7,
                },
            )
            self.assertEqual(harness.roots, [root])
            harness.filesystem_parity.assert_called_once_with(root)
            harness.catalog_parity.assert_called_once_with(root)

    def test_byte_cwd_and_policy_refresh_supply_scope_without_freezing_revision(self):
        with tempfile.TemporaryDirectory() as temporary:
            harness = self.harness(Path(temporary))
            original = {
                "scope_id": "device-filesystem",
                "absolute_path": str(harness.base / "workspace"),
                "version": 2,
                "access_revision": 7,
            }
            root = SimpleNamespace(
                base=harness.base,
                workspace=harness.base / "workspace",
                device="owned-device",
                selection=dict(original),
            )
            policy = {"mode": "unrestricted", "revision": 7}
            selections = []
            byte_cwd = (
                os.fsencode(harness.base)
                + b"/"
                + ("cwd-λ".encode() if sys.platform == "darwin" else b"cwd-\xff")
            )

            def change_policy(argv):
                self.assertEqual(argv[:3], ["gateway", "access", "set"])
                policy.update(mode=argv[3], revision=policy["revision"] + 1)
                return {"access": dict(policy)}

            root.command = mock.Mock(side_effect=change_policy)
            harness.device_capabilities = lambda _root: {"access": dict(policy)}

            def helper(operation, value):
                self.assertEqual(operation, "mcp")
                tool, arguments = value["tool"], value["arguments"]
                if tool == "get_capabilities":
                    if "access_revision" in arguments["selection"]:
                        self.assertEqual(arguments["selection"], original)
                        code = (
                            "authorization_denied"
                            if policy["mode"] == "workspaces"
                            else "context_mismatch"
                        )
                        return {
                            "isError": True,
                            "structuredContent": {"error": {"code": code}},
                        }
                    expected = byte_cwd if not selections else root.workspace
                    selection = self.selected(arguments, expected, policy["revision"])
                    selections.append(selection)
                    data = {"selection": selection}
                else:
                    raw = (
                        os.fsencode(arguments["absolute_path"])
                        if "absolute_path" in arguments
                        else base64.b64decode(
                            arguments["absolute_path_base64"], validate=True
                        )
                    )
                    if tool == "list_directory":
                        data = {
                            "list": {
                                "entries": [
                                    {"name_base64": base64.b64encode(name).decode()}
                                    for name in os.listdir(raw)
                                ],
                                "eof": True,
                            }
                        }
                    else:
                        self.assertEqual(tool, "read_file")
                        version = str(os.stat(raw).st_size)
                        if arguments.get("expected_version", version) != version:
                            return {
                                "isError": True,
                                "structuredContent": {"error": {"code": "changed"}},
                            }
                        with open(raw, "rb") as stream:
                            stream.seek(arguments["offset"])
                            chunk = stream.read(arguments["limit"])
                        following = arguments["offset"] + len(chunk)
                        data = {
                            "read": {
                                "data_base64": base64.b64encode(chunk).decode(),
                                "offset": arguments["offset"],
                                "next_offset": following,
                                "eof": following == os.stat(raw).st_size,
                                "version": version,
                            }
                        }
                return {"structuredContent": {"data": data}}

            harness.helper = mock.Mock(side_effect=helper)
            harness.filesystem_parity(root)
            self.assertEqual(len(selections), 2)
            self.assertEqual(selections[0]["access_revision"], 7)
            self.assertEqual(root.selection, selections[1])
            self.assertEqual(root.selection["access_revision"], 9)
            self.assertEqual(original["access_revision"], 7)
            self.assertGreater(
                harness.summary["filesystem"]["bytes_verified"], 128 << 10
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
                "scope_id": "device-filesystem",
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


class NativeResultControllerTests(unittest.TestCase):
    descriptor = {
        "sha256": "981282aa7875565f33c7d9ca84eae82548361beb9d765fdfd5a40b3e5c25e202",
        "length": 36,
    }
    reference = {"device_id": "d" * 64, "task_id": "b" * 32}

    def harness(self):
        harness = object.__new__(NativeParityHarness)
        harness.summary = {"stages": []}
        harness.responses = []
        harness.material = {"ca_file": "/fixture/ca", "token_file": "/fixture/token"}
        harness.public = "https://fixture.example"
        harness.pace_mcp = mock.Mock()
        return harness

    def native_response(self, *, end=False, empty=None):
        # Literal NativeResultreadRange shape, separate from read_result_chunk.
        # JSON []byte is base64 text or null; the descriptor also has a basename.
        return {
            **self.reference,
            "operation": "result",
            "observed_at": "2026-12-05T02:49:25Z",
            "result_range": {
                "descriptor": {"basename": "result.txt", **self.descriptor},
                "offset": 36 if end else 0,
                "data_base64": empty
                if end
                else "cHJpdmF0ZSBzdXBlcnZpc29yIGFjY2VwdGFuY2UgcGFzc2Vk",
                "next_offset": 36,
                "eof": True,
            },
        }

    def test_native_result_string_and_null_or_empty_exact_eof(self):
        for empty in (None, ""):
            with self.subTest(empty=empty):
                harness = self.harness()
                harness.helper = mock.Mock(
                    side_effect=[
                        {"structuredContent": {"data": self.native_response()}},
                        {
                            "structuredContent": {
                                "data": self.native_response(end=True, empty=empty)
                            }
                        },
                    ]
                )
                harness.native_result_read(self.reference, self.descriptor)
                self.assertEqual(len(harness.helper.call_args_list), 2)
                for call, offset in zip(harness.helper.call_args_list, (0, 36)):
                    self.assertEqual(call.args[0], "mcp")
                    self.assertEqual(call.args[1]["tool"], "read_native_task_result")
                    self.assertEqual(
                        call.args[1]["arguments"],
                        {
                            **self.reference,
                            "descriptor": self.descriptor,
                            "offset": offset,
                            "limit": PAGE_BYTES,
                        },
                    )
                self.assertEqual(
                    harness.summary["native_result_range"],
                    {
                        "task_id": self.reference["task_id"],
                        "bytes_verified": 36,
                        "empty_eof_verified": True,
                    },
                )

    def test_native_result_faults_stop_at_the_first_read(self):
        for fault in (
            "omitted_range",
            "omitted_data",
            "unknown_field",
            "identity",
            "descriptor",
            "data",
            "null_nonempty",
            "offset",
            "next_offset",
            "eof",
            "refusal",
        ):
            with self.subTest(fault=fault):
                harness = self.harness()
                value = self.native_response()
                page = value["result_range"]
                if fault == "omitted_range":
                    del value["result_range"]
                elif fault == "omitted_data":
                    del page["data_base64"]
                elif fault == "unknown_field":
                    page["unrecognized"] = "unexpected"
                elif fault == "identity":
                    value["task_id"] = "c" * 32
                elif fault == "descriptor":
                    page["descriptor"]["basename"] = "publish.reject"
                elif fault == "data":
                    page["data_base64"] = "eA=="
                elif fault == "null_nonempty":
                    page["data_base64"] = None
                elif fault == "offset":
                    page["offset"] = 1
                elif fault == "next_offset":
                    page["next_offset"] = 37
                elif fault == "eof":
                    page["eof"] = False
                response = {"structuredContent": {"data": value}}
                if fault == "refusal":
                    response = {
                        "isError": True,
                        "structuredContent": {"error": {"code": "evidence_invalid"}},
                    }
                harness.helper = mock.Mock(return_value=response)
                with self.assertRaises(ProofFailure):
                    harness.native_result_read(self.reference, self.descriptor)
                harness.helper.assert_called_once()
                self.assertNotIn("native_result_range", harness.summary)

    def test_attributed_journey_reads_both_results_without_new_dispatch_identity(self):
        harness = self.harness()
        prepared = {"operation_id": "a" * 32, "task_id": self.reference["task_id"]}
        confirmation = {"confirmed": True, "observed_at": "2026-12-05T02:49:19Z"}
        facts = {
            "version": 1,
            "source": "native_current",
            "observed_at": "2026-12-05T02:49:25Z",
            "admission": "admitted",
            "liveness": "ended",
            "publication": "committed",
            "provider": {"liveness": "ended"},
            "stops": {},
            "closure": {"state": "closed"},
            "execution": {
                "permission": "read-only",
                "permission_intent": {"policy": "gateway-v2", "requested": "read-only"},
                "effective_config": {"adapter": "pi:json"},
            },
            "outcome": {
                "task_id": self.reference["task_id"],
                "payload": {"basename": "result.txt", **self.descriptor},
            },
        }
        harness.prepare_parity = mock.Mock(return_value=prepared)
        harness.await_operation = mock.Mock(
            return_value={"observation": {"result": self.descriptor}}
        )
        harness.log_and_event_reads = mock.Mock()
        harness.assert_fixture_attempts = mock.Mock()
        sends = []

        def helper(_operation, request):
            tool, arguments = request["tool"], request["arguments"]
            if tool == "dispatch_task":
                sends.append(arguments)
                data = {
                    **prepared,
                    "new_send": len(sends) == 1,
                    "admission_confirmation": confirmation,
                }
            elif tool == "get_task_status":
                data = {"observation": {"facts": facts}}
            elif tool == "read_result_chunk":
                data = {**self.native_response()["result_range"]}
                data["descriptor"] = dict(self.descriptor)
            else:
                self.assertEqual(tool, "read_native_task_result")
                data = self.native_response(end=arguments["offset"] == 36)
            return {"structuredContent": {"data": data}}

        harness.helper = mock.Mock(side_effect=helper)
        root = SimpleNamespace(device=self.reference["device_id"])
        harness.attributed_task(root)
        self.assertEqual(sends, [{"operation_id": "a" * 32}] * 2)
        tools = [call.args[1]["tool"] for call in harness.helper.call_args_list]
        self.assertEqual(tools.count("read_result_chunk"), 1)
        self.assertEqual(tools.count("read_native_task_result"), 2)
        harness.prepare_parity.assert_called_once_with(root, permission="read-only")
        harness.log_and_event_reads.assert_called_once_with(self.reference)
        harness.assert_fixture_attempts.assert_called_once_with(2)


if __name__ == "__main__":
    unittest.main()
