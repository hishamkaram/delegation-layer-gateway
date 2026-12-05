"""Controller contract regressions; no native or provider process is launched."""

import argparse
import base64
import contextlib
import copy
import hashlib
import io
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
import unicodedata
from unittest import mock

import e2e_local
from e2e_native_connect import (
    NativeConnectHarness,
    configure_arguments,
    filesystem_fixture_name,
)


class WorkspaceSelectionTests(unittest.TestCase):
    def test_selection_uses_public_workspace_id_not_native_profile_id(self):
        selected = {"workspace_id": "a" * 32, "alias": "work", "policy_revision": 1}
        other = {"workspace_id": "b" * 32, "alias": "other", "policy_revision": 1}
        harness = object.__new__(NativeConnectHarness)
        harness.mcp = mock.Mock(return_value={"workspaces": [other, selected]})
        self.assertEqual(harness.advertised_workspace("device", "a" * 32), selected)
        self.assertIsNone(harness.advertised_workspace("device", "c" * 32))
        harness.mcp.assert_called_with("list_workspaces", {"device_id": "device"})

    def test_empty_advertisement_does_not_invent_an_approval(self):
        harness = object.__new__(NativeConnectHarness)
        harness.mcp = mock.Mock(return_value={"workspaces": []})
        self.assertIsNone(harness.advertised_workspace("device", "a" * 32))


class CompactPreparationControllerTests(unittest.TestCase):
    def controller(self, compact, *, unlimited_cases=False):
        harness = object.__new__(NativeConnectHarness)
        harness.args = SimpleNamespace(
            compact_routes=compact, unlimited_budget_cases=unlimited_cases
        )
        harness.operations = {}
        harness.responses = []
        harness.summary = {"stages": []}
        harness.assert_no_project_pins = mock.Mock()
        harness.mcp = mock.Mock(
            return_value={
                "operation_id": "owned-operation",
                "task_id": "a" * 32,
                "expires_at": "2026-11-21T20:07:30.394671128Z",
            }
        )
        harness.until = lambda check, _seconds, _description: check()
        harness.prepare_selected = lambda request: harness.mcp(
            "prepare_dispatch", request
        )
        root = SimpleNamespace(
            device="owned-device",
            alias="legacy-project",
            tasks=[],
            selection={"scope_id": "public-workspace", "relative_path": "nested"},
            approval={"id": "local-profile-workspace"},
        )
        return harness, root

    def test_compact_preparation_uses_public_scope_and_native_options(self):
        harness, root = self.controller(True)
        harness.prepare(root, "literal fixture brief")
        tool, request = harness.mcp.call_args_list[0].args
        self.assertEqual(tool, "prepare_dispatch")
        self.assertEqual(
            request.get("selection"),
            {"scope_id": "public-workspace", "relative_path": "nested"},
        )
        self.assertEqual(
            request.get("native_options"),
            {
                "provider": "pi:json",
                "permission": "read-only",
                "budget": "30s",
                "model": "openai/gpt-4.1",
            },
        )
        self.assertNotIn("project_alias", request)
        self.assertNotIn("budget_seconds", request)
        self.assertEqual(len(request["request_id"]), 32)
        self.assertEqual(harness.mcp.call_args_list[1], harness.mcp.call_args_list[0])
        self.assertEqual(root.tasks, ["a" * 32])
        self.assertEqual(len(harness.operations), 1)

    def test_legacy_default_keeps_original_preparation_contract(self):
        harness, root = self.controller(False)
        harness.prepare(root, "literal fixture brief")
        harness.mcp.assert_called_once_with(
            "prepare_dispatch",
            {
                "device_id": "owned-device",
                "project_alias": "legacy-project",
                "brief": "literal fixture brief",
                "provider": "pi:json",
                "permission": "read-only",
                "budget_seconds": 30,
                "model": "openai/gpt-4.1",
            },
        )

    def test_explicit_unlimited_cases_keep_finite_control_and_record_waiting_choices(
        self,
    ):
        for enabled, brief, expected in (
            (False, "DELEGATE_PRIVATE_SILENCE_WAIT", "30s"),
            (True, "Return the fixture sentence.", "30s"),
            (True, "DELEGATE_PRIVATE_SILENCE_WAIT canary", "unlimited"),
        ):
            with self.subTest(enabled=enabled, brief=brief):
                harness, root = self.controller(True, unlimited_cases=enabled)
                prepared = harness.prepare(root, brief)
                request = harness.operations[prepared["operation_id"]][
                    "prepare_request"
                ]
                self.assertEqual(request["native_options"]["budget"], expected)
                self.assertEqual(
                    harness.mcp.call_args_list[0], harness.mcp.call_args_list[1]
                )

    def test_unlimited_matrix_does_not_claim_a_finite_maximum_task_budget(self):
        def initialize(harness, args, _interruptions):
            harness.args = args
            harness.summary = {"max_task_budget_seconds": 30}

        for enabled, maximum in ((False, 30), (True, None)):
            with (
                self.subTest(enabled=enabled),
                mock.patch.object(e2e_local.Harness, "__init__", initialize),
            ):
                harness = NativeConnectHarness(
                    SimpleNamespace(
                        compact_routes=True, unlimited_budget_cases=enabled
                    ),
                    mock.Mock(),
                )
                self.assertEqual(harness.summary["max_task_budget_seconds"], maximum)
                self.assertEqual(
                    harness.summary["preparation_contract"], "compact_v5_scope_relative"
                )

    def receipt_case(self, unlimited):
        harness, root = self.controller(True, unlimited_cases=True)
        harness.gateway_id = "gateway"
        root.context = {"root_token": "owned-root-token"}
        brief = "DELEGATE_PRIVATE_SILENCE_WAIT" if unlimited else "fixture brief"
        prepared = harness.prepare(root, brief)
        request = harness.operations[prepared["operation_id"]]["prepare_request"]
        project_token, workspace_token = "owned-project-token", "owned-workspace-token"

        def guard(token):
            return "ctx1_" + hashlib.sha256(token.encode()).hexdigest()

        brief_sha = hashlib.sha256(brief.encode()).hexdigest()
        binding = json.dumps(
            {
                "v": 5,
                "kind": "dispatch",
                "gateway": harness.gateway_id,
                "generation": "fixture-generation",
                "principal": "fixture-principal",
                "device": root.device,
                "operation": prepared["operation_id"],
                "task": prepared["task_id"],
                "project_alias": prepared["operation_id"],
                "context": {
                    "root": guard(root.context["root_token"]),
                    "project": guard(project_token),
                },
                "route": {
                    "version": 2,
                    "request_id": request["request_id"],
                    "input_format": "dispatch-v2",
                    # Frozen independently from domain.DispatchInputDigestV2's
                    # literal ASCII fixture preimage, not the driver checker.
                    "input_sha256": (
                        "71e4a0e8cf23068f021c752eeaa2a750984af28f5919372adabb08c6803c7e39"
                        if unlimited
                        else "e9e504ac58cadf48971dd2e1c5d82cf348aa2278131659d92ce5efc7f7ce183a"
                    ),
                    "selection": dict(request["selection"]),
                    "workspace_guard": guard(workspace_token),
                },
                "brief": {"present": True, "sha256": brief_sha},
            }
        )
        receipt = {
            "task_id": prepared["task_id"],
            "root_token": root.context["root_token"],
            "project_token": project_token,
            "workspace_constraint": {
                "token": workspace_token,
                "relative_project": "nested",
            },
            "origin": {
                "binding": binding,
                "gateway_request_sha256": hashlib.sha256(binding.encode()).hexdigest(),
            },
            "brief_sha256": brief_sha,
            "spec_sha256": "a" * 64,
            "execution_options": {
                "provider": "pi:json",
                "permission": "read-only",
                "permission_intent": {"policy": "gateway-v2", "requested": "read-only"},
                "budget_nanoseconds": 0 if unlimited else 30_000_000_000,
                "budget_unlimited": unlimited,
            },
        }
        return harness, root, prepared, receipt

    def changed_binding(self, receipt, path, value):
        changed = copy.deepcopy(receipt)
        binding = json.loads(changed["origin"]["binding"])
        target = binding
        for key in path[:-1]:
            target = target[key]
        target[path[-1]] = value
        encoded = json.dumps(binding)
        changed["origin"]["binding"] = encoded
        changed["origin"]["gateway_request_sha256"] = hashlib.sha256(
            encoded.encode()
        ).hexdigest()
        return changed

    def test_fresh_v5_receipt_validates_every_identity_and_commitment(self):
        harness, root, prepared, receipt = self.receipt_case(False)
        harness.check_compact_receipt(root, prepared, receipt)
        for path, value in (
            (("kind",), "continuation"),
            (("gateway",), "other-gateway"),
            (("device",), "other-device"),
            (("operation",), "other-operation"),
            (("task",), "b" * 32),
            (("project_alias",), "other-project"),
            (("route", "version"), 1),
            (("route", "request_id"), "c" * 32),
            (("route", "input_format"), "dispatch-v1"),
            (("route", "input_sha256"), "0" * 64),
            (("route", "selection", "scope_id"), "other-scope"),
            (("route", "selection", "relative_path"), "other-cwd"),
            (("route", "workspace_guard"), "ctx1_" + "0" * 64),
            (("context", "root"), "ctx1_" + "0" * 64),
            (("context", "project"), "ctx1_" + "0" * 64),
            (("brief", "present"), False),
            (("brief", "sha256"), "0" * 64),
        ):
            with self.subTest(path=path), self.assertRaises(e2e_local.ProofFailure):
                harness.check_compact_receipt(
                    root, prepared, self.changed_binding(receipt, path, value)
                )
        for path, value in (
            (("task_id",), "b" * 32),
            (("root_token",), "other-root"),
            (("project_token",), "other-project"),
            (("workspace_constraint", "token"), "other-workspace"),
            (("workspace_constraint", "relative_project"), "other-cwd"),
            (("origin", "gateway_request_sha256"), "0" * 64),
            (("brief_sha256",), "0" * 64),
            (("execution_options", "provider"), "other-provider"),
            (("execution_options", "permission"), "workspace-write"),
            (("execution_options", "permission_intent", "policy"), "other-policy"),
            (("execution_options", "permission_intent", "requested"), ""),
        ):
            changed = copy.deepcopy(receipt)
            target = changed
            for key in path[:-1]:
                target = target[key]
            target[path[-1]] = value
            with self.subTest(path=path), self.assertRaises(e2e_local.ProofFailure):
                harness.check_compact_receipt(root, prepared, changed)

    def test_historical_v4_flat_route_is_not_a_fresh_v5_receipt(self):
        harness, root, prepared, receipt = self.receipt_case(False)
        historical = self.changed_binding(receipt, ("v",), 4)
        binding = json.loads(historical["origin"]["binding"])
        route = binding["route"]
        selection = route.pop("selection")
        del route["version"]
        route.update(selection, input_format="dispatch-v1")
        encoded = json.dumps(binding)
        historical["origin"]["binding"] = encoded
        historical["origin"]["gateway_request_sha256"] = hashlib.sha256(
            encoded.encode()
        ).hexdigest()
        with self.assertRaisesRegex(e2e_local.ProofFailure, "operation identity"):
            harness.check_compact_receipt(root, prepared, historical)

    def test_compact_receipt_rejects_budget_value_and_kind_mismatches(self):
        for unlimited in (False, True):
            with self.subTest(unlimited=unlimited):
                harness, root, prepared, receipt = self.receipt_case(unlimited)
                harness.check_compact_receipt(root, prepared, receipt)
                for field, value in (
                    ("budget_nanoseconds", 30_000_000_000 if unlimited else 0),
                    ("budget_unlimited", not unlimited),
                ):
                    changed = copy.deepcopy(receipt)
                    changed["execution_options"][field] = value
                    with (
                        self.subTest(field=field),
                        self.assertRaisesRegex(
                            e2e_local.ProofFailure,
                            "explicitly selected execution budget",
                        ),
                    ):
                        harness.check_compact_receipt(root, prepared, changed)

    def test_cancellation_proof_uses_the_recorded_budget_kind(self):
        for compact, budget, unlimited in (
            (True, "unlimited", True),
            (True, "30s", False),
            (False, None, False),
        ):
            with self.subTest(compact=compact, budget=budget):
                harness, _ = self.controller(compact)
                root = mock.Mock()
                root.approval = {"id": "approval", "revision": 1}
                root.tasks = ["a" * 32]
                root.command.return_value = {"workspace": {"enabled": False}}
                harness.roots = [root]
                prepared = {
                    "operation_id": "operation",
                    "task_id": "a" * 32,
                    "expires_at": "2026-01-01T00:00:30Z",
                }
                root.resolved = prepared
                harness.prepare = mock.Mock(return_value=prepared)
                harness.operations = {
                    "operation": {
                        "cancellation_id": "cancel",
                        "prepare_request": {"native_options": {"budget": budget}},
                    }
                }
                harness.mcp = mock.Mock(return_value=prepared)
                harness.restart_gateway = mock.Mock()
                harness.until = mock.Mock()
                harness.await_operation = mock.Mock()
                harness.assert_compact_receipt = mock.Mock()
                harness.assert_fixture_attempts = mock.Mock()
                harness.check_canaries = mock.Mock()
                closure = {"tasks": {}}
                harness.acceptance = SimpleNamespace(
                    supervisor=SimpleNamespace(
                        read_managed_closure=mock.Mock(return_value=closure)
                    )
                )
                with mock.patch(
                    "e2e_native_connect.require_requested_closure"
                ) as proof:
                    harness.recovery_scenarios()
                proof.assert_called_once_with(closure, "a" * 32, unlimited=unlimited)

    def test_compact_replay_rejects_replacement_identity(self):
        harness, root = self.controller(True)
        harness.mcp.side_effect = [
            {
                "operation_id": "owned-operation",
                "task_id": "a" * 32,
                "expires_at": "2026-11-21T20:07:30.394671128Z",
            },
            {
                "operation_id": "replacement-operation",
                "task_id": "b" * 32,
                "expires_at": "2026-11-21T20:07:30.394671128Z",
            },
        ]
        with self.assertRaisesRegex(e2e_local.ProofFailure, "preparation replay"):
            harness.prepare(root, "literal fixture brief")
        self.assertEqual(root.tasks, ["a" * 32])
        self.assertEqual(set(harness.operations), {"owned-operation"})

    def test_preparation_replay_compares_exact_expiry_instant(self):
        for expiry, accepted in (
            ("2026-11-21T20:07:30.394671128Z", True),
            ("2026-11-21T20:07:30.394671129Z", False),
        ):
            with self.subTest(expiry=expiry):
                harness, root = self.controller(True)
                first = {
                    "operation_id": "owned-operation",
                    "task_id": "a" * 32,
                    "expires_at": "2026-11-21T21:07:30.394671128+01:00",
                }
                harness.mcp.side_effect = [first, {**first, "expires_at": expiry}]
                if accepted:
                    self.assertEqual(
                        harness.prepare(root, "literal fixture brief"), first
                    )
                else:
                    with self.assertRaisesRegex(
                        e2e_local.ProofFailure, "preparation replay"
                    ):
                        harness.prepare(root, "literal fixture brief")

    def test_flag_is_explicit_and_help_preserves_legacy_default(self):
        parser = argparse.ArgumentParser()
        configure_arguments(parser)
        self.assertFalse(parser.parse_args([]).compact_routes)
        self.assertFalse(parser.parse_args([]).unlimited_budget_cases)
        self.assertTrue(parser.parse_args(["--compact-routes"]).compact_routes)
        self.assertTrue(
            parser.parse_args(["--unlimited-budget-cases"]).unlimited_budget_cases
        )
        self.assertIn("--compact-routes", parser.format_help())

    def test_unlimited_cases_refuse_legacy_routes_before_creating_a_harness(self):
        from e2e_native_connect import main

        args = SimpleNamespace(
            capture_native=False, compact_routes=False, unlimited_budget_cases=True
        )
        with (
            mock.patch("e2e_native_connect.os.umask"),
            mock.patch("e2e_native_connect.arguments", return_value=args),
            mock.patch("e2e_native_connect.NativeConnectHarness") as constructor,
            contextlib.redirect_stdout(io.StringIO()),
        ):
            self.assertEqual(main([]), 1)
        constructor.assert_not_called()

    def test_pending_preparation_keeps_request_identity(self):
        harness, _root = self.controller(True)
        harness.pace_mcp = mock.Mock()
        harness.mcp_input = lambda tool, request: {"tool": tool, "arguments": request}
        prepared = {
            "operation_id": "owned-operation",
            "task_id": "a" * 32,
            "expires_at": "2026-11-21T20:07:30.394671128Z",
        }
        request = {
            "request_id": "b" * 32,
            "selection": {"scope_id": "public-scope", "relative_path": "nested"},
        }
        harness.helper = mock.Mock(
            side_effect=[
                {
                    "isError": True,
                    "structuredContent": {
                        "error": {"code": "pending", "request_id": "b" * 32}
                    },
                },
                {"structuredContent": {"data": prepared}},
            ]
        )
        self.assertIsNone(NativeConnectHarness.prepare_selected(harness, request))
        self.assertEqual(
            NativeConnectHarness.prepare_selected(harness, request), prepared
        )
        self.assertEqual(
            harness.helper.call_args_list[0], harness.helper.call_args_list[1]
        )
        harness.helper.return_value = {
            "isError": True,
            "structuredContent": {"error": {"code": "pending", "request_id": "c" * 32}},
        }
        harness.helper.side_effect = None
        with self.assertRaisesRegex(e2e_local.ProofFailure, "request identity"):
            NativeConnectHarness.prepare_selected(harness, request)

    def test_compact_no_pin_check_allows_existing_operations(self):
        harness, root = self.controller(True)
        root.command = mock.Mock(
            return_value={
                "upgrade": {
                    "phase": "preview",
                    "profile": {
                        "from_version": 4,
                        "to_version": 4,
                        "pins": 0,
                        "execution_policies": 0,
                    },
                }
            }
        )
        harness.mcp.side_effect = [{"project_budget": {"used": 0}}, {"projects": []}]
        NativeConnectHarness.assert_no_project_pins(harness, root)
        self.assertEqual(
            [call.args[0] for call in harness.mcp.call_args_list],
            ["list_workspaces", "list_projects"],
        )
        root.command.return_value["upgrade"]["profile"]["pins"] = 1
        harness.mcp.reset_mock()
        with self.assertRaisesRegex(e2e_local.ProofFailure, "local pin"):
            NativeConnectHarness.assert_no_project_pins(harness, root)
        harness.mcp.assert_not_called()

    def test_current_profile_preview_is_version_independent_and_never_migrates(self):
        for read_only in (False, True):
            for version in (4, 9):
                with self.subTest(read_only=read_only, version=version):
                    harness, root = self.controller(True)
                    root.state = Path("/fixture/state")
                    root.command = mock.Mock(
                        return_value={
                            "upgrade": {
                                "phase": "preview",
                                "profile": {
                                    "from_version": version,
                                    "to_version": version,
                                    "pins": 0,
                                    "execution_policies": 0,
                                },
                            }
                        }
                    )
                    harness.mcp.side_effect = [
                        {"project_budget": {"used": 0}},
                        {"projects": []},
                        {"operations": []},
                    ]
                    harness.acceptance = mock.Mock()
                    harness.acceptance.supervisor.read_managed_closure.return_value = {
                        "tasks": {}
                    }
                    harness.assert_fixture_attempts = mock.Mock()
                    checker = (
                        NativeConnectHarness.require_read_only_state
                        if read_only
                        else NativeConnectHarness.assert_no_project_pins
                    )
                    checker(harness, root)
                    root.command.assert_called_once_with(
                        ["gateway", "upgrade", "--preview"]
                    )

    def test_profile_preview_rejects_migration_invalid_versions_and_pin_or_policy_changes(
        self,
    ):
        for read_only in (False, True):
            for patch in (
                {"from_version": 3},
                {"from_version": 0, "to_version": 0},
                {"from_version": -1, "to_version": -1},
                {"from_version": True, "to_version": True},
                {"from_version": "4", "to_version": "4"},
                {"pins": 1},
                {"pins": False},
                {"execution_policies": 1},
                {"execution_policies": False},
                {"execution_policies": None},
            ):
                with self.subTest(read_only=read_only, patch=patch):
                    harness, root = self.controller(True)
                    profile = {
                        "from_version": 4,
                        "to_version": 4,
                        "pins": 0,
                        "execution_policies": 0,
                    }
                    root.command = mock.Mock(
                        return_value={
                            "upgrade": {
                                "phase": "preview",
                                "profile": {**profile, **patch},
                            }
                        }
                    )
                    checker = (
                        NativeConnectHarness.require_read_only_state
                        if read_only
                        else NativeConnectHarness.assert_no_project_pins
                    )
                    with self.assertRaises(e2e_local.ProofFailure):
                        checker(harness, root)
                    harness.mcp.assert_not_called()

    def test_failed_or_applied_preview_stops_before_cached_inventory(self):
        for read_only in (False, True):
            for failed in (False, True):
                with self.subTest(read_only=read_only, failed=failed):
                    harness, root = self.controller(True)
                    preview = {
                        "upgrade": {
                            "phase": "preview",
                            "profile": {
                                "from_version": 4,
                                "to_version": 4,
                                "pins": 0,
                                "execution_policies": 0,
                            },
                        }
                    }
                    if failed:
                        preview["failure"] = "profile_read_failed"
                    else:
                        preview["upgrade"]["phase"] = "complete"
                    root.command = mock.Mock(return_value=preview)
                    checker = (
                        NativeConnectHarness.require_read_only_state
                        if read_only
                        else NativeConnectHarness.assert_no_project_pins
                    )
                    with self.assertRaises(e2e_local.ProofFailure):
                        checker(harness, root)
                    harness.mcp.assert_not_called()


class FilesystemControllerFailureTests(unittest.TestCase):
    def test_darwin_fixture_keeps_a_hidden_non_ascii_name_valid_for_utf8_filesystems(
        self,
    ):
        name = filesystem_fixture_name("darwin")
        decoded = name.decode("utf-8", errors="strict")
        self.assertTrue(decoded.startswith("."))
        self.assertFalse(decoded.isascii())
        self.assertEqual(unicodedata.normalize("NFC", decoded), decoded)
        self.assertEqual(unicodedata.normalize("NFD", decoded), decoded)
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / decoded
            path.write_bytes(b"binary\x00\xff")
            self.assertEqual(path.read_bytes(), b"binary\x00\xff")

    def test_linux_fixture_retains_non_utf8_filename_coverage(self):
        name = filesystem_fixture_name("linux")
        with self.assertRaises(UnicodeDecodeError):
            name.decode("utf-8", errors="strict")

    def test_darwin_listing_rejects_changed_or_missing_filename_text(self):
        for text in ({}, {"name": "changed"}):
            with self.subTest(text=text), tempfile.TemporaryDirectory() as temporary:
                base = Path(temporary)
                workspace = base / "workspace"
                workspace.mkdir()
                root = SimpleNamespace(base=base, workspace=workspace, device="device")
                harness = object.__new__(NativeConnectHarness)
                harness.filesystem_canary = b"owned-file-canary"
                harness.require_read_only_state = mock.Mock(return_value={"scopes": []})
                harness.directory_pages = mock.Mock(
                    return_value={".requested-λ.bin".encode(): dict(text)}
                )
                harness.read_exact_file = mock.Mock()
                with (
                    mock.patch("e2e_native_connect.sys.platform", "darwin"),
                    self.assertRaisesRegex(
                        e2e_local.ProofFailure, "UTF-8 name changed"
                    ),
                ):
                    harness.filesystem_scenarios(root, "workspace-scope")
                harness.read_exact_file.assert_not_called()

    @contextlib.contextmanager
    def diagnostic_controller(self, *, encoded):
        with tempfile.TemporaryDirectory() as temporary:
            harness = object.__new__(NativeConnectHarness)
            harness.base = Path(temporary)
            harness.args = SimpleNamespace(gateway=Path("/fixture/gateway"))
            harness.summary = {
                "result": "started",
                "cleanup_confirmed": True,
                "cleanup_errors": [],
            }
            harness.filesystem_canary = (
                b"E2E_REQUESTED_FILE_0123456789abcdef0123456789abcdef"
            )
            # The fixture contract requests 17-byte ranges. This expected leak
            # is independent of the checker's range construction.
            fragment = harness.filesystem_canary[17:34]
            leak = base64.b64encode(fragment) if encoded else fragment
            self.assertNotIn(harness.filesystem_canary, leak)
            self.assertNotIn(base64.b64encode(harness.filesystem_canary), leak)
            output = harness.base / "gateway.stdout"
            output.write_bytes(b'{"data":"' + leak + b'"}\n')
            errors = harness.base / "gateway.stderr"
            errors.write_bytes(b"")
            harness.processes = SimpleNamespace(
                entries=[
                    SimpleNamespace(
                        argv=["/fixture/gateway", "serve"],
                        stdout_path=output,
                        stderr_path=errors,
                    )
                ]
            )
            harness.embedded_connector_invocations = []
            yield harness

    def test_middle_range_leak_fails_when_the_whole_canary_is_absent(self):
        for encoded in (False, True):
            with (
                self.subTest(encoded=encoded),
                self.diagnostic_controller(encoded=encoded) as harness,
            ):
                with self.assertRaisesRegex(e2e_local.ProofFailure, "canary escaped"):
                    harness.check_filesystem_diagnostics()

    def test_range_leak_after_join_fails_the_overall_run_and_still_cleans_temp(self):
        with self.diagnostic_controller(encoded=True) as harness:
            harness.interruptions = e2e_local.Interruptions()
            harness.start_network = mock.Mock()
            harness.start_connectors = mock.Mock()
            harness.task_scenarios = mock.Mock()
            harness.recovery_scenarios = mock.Mock()
            harness.filesystem_temp_roots = [object()]
            harness.acceptance = mock.Mock()
            with (
                mock.patch.object(
                    e2e_local.Harness, "_finish_owned", return_value=True
                ),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                self.assertEqual(harness.run(), 1)
            self.assertEqual(harness.summary["result"], "failed")
            self.assertEqual(
                harness.summary["filesystem_diagnostic_failure"], "ProofFailure"
            )
            self.assertTrue(harness.summary["cleanup_confirmed"])
            harness.acceptance.directories.remove_owned_directory.assert_called_once()

    def test_fresh_profile_pin_check_rejects_a_pin_before_cached_inventory(self):
        harness = object.__new__(NativeConnectHarness)
        harness.mcp = mock.Mock()
        root = mock.Mock()
        root.command.return_value = {
            "upgrade": {
                "phase": "preview",
                "profile": {
                    "from_version": 3,
                    "to_version": 3,
                    "pins": 1,
                },
            }
        }
        with self.assertRaises(e2e_local.ProofFailure):
            harness.require_read_only_state(root)
        root.command.assert_called_once_with(["gateway", "upgrade", "--preview"])
        harness.mcp.assert_not_called()

    def test_repeated_directory_cursor_fails_with_finite_observations(self):
        harness = object.__new__(NativeConnectHarness)
        harness.mcp = mock.Mock(
            return_value={
                "list": {"entries": [{}], "eof": False, "next_cursor": "stuck"}
            }
        )
        with self.assertRaises(e2e_local.ProofFailure):
            harness.directory_pages({}, {b"one", b"two", b"three"})
        self.assertEqual(harness.mcp.call_count, 2)

    def test_empty_nonterminal_file_range_fails_without_retrying(self):
        harness = object.__new__(NativeConnectHarness)
        harness.mcp = mock.Mock(
            return_value={"read": {"offset": 0, "data_base64": "", "eof": False}}
        )
        with self.assertRaises(e2e_local.ProofFailure):
            harness.read_exact_file({}, b"expected bytes")
        self.assertEqual(harness.mcp.call_count, 1)

    def test_temp_cleanup_requires_inherited_join_and_reports_cleanup_failure(self):
        for joined, cleanup_fails, expected in (
            (False, False, False),
            (True, False, True),
            (True, True, False),
        ):
            with (
                self.subTest(joined=joined, cleanup_fails=cleanup_fails),
                tempfile.TemporaryDirectory() as temporary,
            ):
                harness = object.__new__(NativeConnectHarness)
                harness.base = Path(temporary)
                harness.summary = {"cleanup_errors": [], "cleanup_confirmed": joined}
                harness.filesystem_temp_roots = [object()]
                harness.acceptance = mock.Mock()
                harness.check_filesystem_diagnostics = mock.Mock()
                removal = harness.acceptance.directories.remove_owned_directory
                if cleanup_fails:
                    removal.side_effect = OSError("fixture removal failed")
                with mock.patch.object(
                    e2e_local.Harness, "_finish_owned", return_value=joined
                ) as inherited:
                    removal.side_effect = (
                        OSError("fixture removal failed")
                        if cleanup_fails
                        else lambda *_args: self.assertTrue(inherited.called)
                    )
                    self.assertEqual(harness._finish_owned(), expected)
                self.assertEqual(removal.call_count, int(joined))
                self.assertEqual(harness.summary["cleanup_confirmed"], expected)
                self.assertEqual(
                    harness.summary["filesystem_temp_cleanup_confirmed"], expected
                )
                if cleanup_fails:
                    self.assertEqual(
                        harness.summary["cleanup_errors"],
                        [{"stage": "filesystem_temp_cleanup", "kind": "OSError"}],
                    )


class NativeControllerOwnershipTests(unittest.TestCase):
    @contextlib.contextmanager
    def controller(self):
        with tempfile.TemporaryDirectory() as temporary:
            harness = object.__new__(NativeConnectHarness)
            harness.interruptions = e2e_local.Interruptions()
            harness.base = Path(temporary).resolve()
            harness.args = mock.Mock(
                compact_routes=False,
                gateway=Path("/fixture/gateway"),
                delegate=Path("/fixture/delegate"),
            )
            harness.summary = {"result": "started"}
            harness.operations = {}
            harness.closed_operations = set()
            harness.connectors = []
            harness.embedded_connector_invocations = []
            harness.gateway = None
            harness.jwks = None
            harness.processes = mock.Mock(entries=[])
            harness.processes.pending.return_value = []
            harness.processes.finished_naturally.return_value = True
            harness.fixture_attempts = mock.Mock(
                return_value={
                    "attempted": 3,
                    "rejected_concurrent": 0,
                    "rejected_limit": 0,
                }
            )
            root = mock.Mock(
                state=harness.base / "state",
                workspace=harness.base / "workspace",
                env={},
                native_captures=None,
            )
            root.finish.return_value = {}
            harness.roots = [root]
            harness.public = "https://fixture.invalid/mcp"
            harness.material = {"ca_file": harness.base / "ca.pem"}
            harness.start_network = mock.Mock()
            harness.start_connectors = mock.Mock()
            harness.task_scenarios = mock.Mock()
            harness.recovery_scenarios = mock.Mock()
            yield harness, root

    def run_controller(self, harness):
        with contextlib.redirect_stdout(io.StringIO()):
            return harness.run()

    def test_late_fourth_attempt_fails_after_all_owned_joins(self):
        for final_count, exit_code in ((3, 0), (4, 1)):
            with (
                self.subTest(final_count=final_count),
                self.controller() as (
                    harness,
                    root,
                ),
            ):

                def closed():
                    harness.fixture_attempts.return_value["attempted"] = final_count
                    return {}

                root.finish.side_effect = closed
                self.assertEqual(self.run_controller(harness), exit_code)
                self.assertTrue(harness.summary["cleanup_confirmed"])
                self.assertEqual(
                    harness.summary["fixture_attempts"]["attempted"], final_count
                )

    def test_original_handle_is_joined_when_start_receipt_fails(self):
        with self.controller() as (harness, root):
            process = mock.Mock(pid=123)
            process.poll.return_value = {"exit_code": 0, "natural_wait": True}
            process.wait.return_value = 0

            def start(_name, argv, _cwd, **options):
                process.argv = list(argv)
                harness.processes.entries.append(process)
                if callback := options.get("on_spawned"):
                    callback(process)
                raise OSError("started.json write failed")

            harness.processes.start.side_effect = start
            harness.start_connectors.side_effect = lambda: (
                harness.start_native_connector(root, harness.base / "token.json")
            )
            self.assertEqual(self.run_controller(harness), 1)
            self.assertEqual(harness.connectors, [process])
            process.wait.assert_called_once_with(45, expected=None)
            root.finish.assert_called_once_with()
            self.assertTrue(harness.summary["cleanup_confirmed"])
            self.assertEqual(harness.summary["failure_kind"], "OSError")

    def test_successful_start_publishes_original_handle_once(self):
        for access_mode in (None, "workspaces"):
            with (
                self.subTest(access_mode=access_mode),
                self.controller() as (harness, root),
            ):
                self.check_successful_start(harness, root, access_mode)

    def check_successful_start(self, harness, root, access_mode):
        process = mock.Mock()

        def start(_name, argv, _cwd, **options):
            self.assertIsInstance(argv, tuple)
            self.assertEqual(harness.embedded_connector_invocations, [argv])
            self.assertEqual(
                argv,
                (
                    "/fixture/delegate",
                    "--root",
                    str(root.state),
                    "gateway",
                    "connect",
                    harness.public,
                    "--token-file",
                    str(harness.base / "token.json"),
                    "--foreground",
                    "--ca",
                    str(harness.material["ca_file"]),
                    "--json",
                )
                + (("--access-mode", access_mode) if access_mode is not None else ()),
            )
            harness.processes.entries.append(process)
            options["on_spawned"](process)
            return process

        harness.processes.start.side_effect = start
        if access_mode is None:
            harness.start_native_connector(root, harness.base / "token.json")
        else:
            harness.start_native_connector(
                root, harness.base / "token.json", access_mode=access_mode
            )
        self.assertEqual(harness.connectors, [process])
        self.assertIs(harness.connectors[0], harness.processes.entries[0])

    def test_workspace_journey_explicitly_selects_workspace_access_before_intake(self):
        class StopAfterIntake(Exception):
            pass

        with self.controller() as (harness, root):
            harness.sequence = 0
            harness.env = {}
            harness.gateway_config_path = harness.base / "gateway.json"
            harness.command = mock.Mock()
            root.base = harness.base
            harness.start_native_connector = mock.Mock(side_effect=StopAfterIntake)
            with (
                mock.patch("e2e_native_connect.DelegateRoot", return_value=root),
                mock.patch.object(
                    Path, "read_text", return_value='{"device_id":"device"}'
                ),
                self.assertRaises(StopAfterIntake),
            ):
                NativeConnectHarness.start_connectors(harness)
            harness.start_native_connector.assert_called_once_with(
                root, root.base / "native-enrollment.json", access_mode="workspaces"
            )
            harness.processes.start.assert_not_called()

    def test_owner_authority_uses_access_only_before_any_native_start(self):
        class StopBeforeNative(Exception):
            pass

        with self.controller() as (harness, _root):
            harness.gateway_config_path = harness.base / "gateway.json"
            harness.command = mock.Mock()
            with mock.patch(
                "e2e_native_connect.DelegateRoot", side_effect=StopBeforeNative
            ):
                with self.assertRaises(StopBeforeNative):
                    NativeConnectHarness.start_connectors(harness)
            harness.command.assert_called_once_with(
                harness.args.gateway,
                [
                    "users",
                    "allow",
                    "--config",
                    harness.gateway_config_path,
                    "--subject",
                    "local-e2e-subject",
                    "--max-devices",
                    "2",
                ],
            )
            harness.processes.start.assert_not_called()

    def test_callback_failure_retains_registry_owner_and_blocks_descendant_cleanup(
        self,
    ):
        class UnavailableHandoff(list):
            def append(self, _process):
                raise OSError("connector handoff unavailable")

        with self.controller() as (harness, root):
            harness.connectors = UnavailableHandoff()
            process = mock.Mock(pid=123)
            process.poll.return_value = None

            def start(_name, argv, _cwd, **options):
                process.argv = list(argv)
                harness.processes.entries.append(process)
                options["on_spawned"](process)

            harness.processes.start.side_effect = start
            harness.processes.finished_naturally.return_value = False
            harness.start_connectors.side_effect = lambda: (
                harness.start_native_connector(root, harness.base / "token.json")
            )
            self.assertEqual(self.run_controller(harness), 3)
            root.finish.assert_not_called()
            self.assertIs(harness.processes.entries[0], process)
            process.wait.assert_not_called()
            self.assertTrue(harness.base.exists())
            self.assertFalse(harness.summary["cleanup_confirmed"])

    def test_uncertain_embedded_start_blocks_descendant_cleanup(self):
        with self.controller() as (harness, root):

            def start(_name, argv, _cwd, **_options):
                harness.processes.pending.return_value = [
                    {"pid": None, "argv": list(argv)}
                ]
                raise OSError("Popen returned no original handle")

            harness.processes.start.side_effect = start
            harness.processes.finished_naturally.return_value = False
            harness.start_connectors.side_effect = lambda: (
                harness.start_native_connector(root, harness.base / "token.json")
            )
            self.assertEqual(self.run_controller(harness), 3)
            root.finish.assert_not_called()
            self.assertTrue(harness.base.exists())
            self.assertIn(
                {"stage": "native_connector_start_unconfirmed"},
                harness.summary["cleanup_errors"],
            )

    def test_missing_original_registry_owner_blocks_descendant_cleanup(self):
        with self.controller() as (harness, root):
            harness.processes.start.side_effect = OSError(
                "started child registration unavailable"
            )
            harness.start_connectors.side_effect = lambda: (
                harness.start_native_connector(root, harness.base / "token.json")
            )
            self.assertEqual(self.run_controller(harness), 3)
            self.assertEqual(harness.processes.entries, [])
            self.assertEqual(harness.processes.pending.return_value, [])
            root.finish.assert_not_called()
            self.assertTrue(harness.base.exists())
            self.assertFalse(harness.summary["cleanup_confirmed"])
            self.assertEqual(harness.summary["failure_kind"], "OSError")
            self.assertIn(
                {"stage": "native_connector_owner_unconfirmed"},
                harness.summary["cleanup_errors"],
            )

    def test_unhanded_registry_entry_requires_natural_success_before_root_cleanup(self):
        for result, exit_code, cleanup in (
            ({"exit_code": 0, "natural_wait": True}, 1, True),
            ({"exit_code": 2, "natural_wait": True}, 3, False),
            ({"exit_code": 0, "natural_wait": False}, 3, False),
            (None, 3, False),
        ):
            with self.subTest(result=result), self.controller() as (harness, root):
                process = mock.Mock(pid=123)
                process.poll.return_value = result

                def start(_name, argv, _cwd, **_options):
                    process.argv = list(argv)
                    harness.processes.entries.append(process)
                    raise OSError("higher-level handoff failed")

                harness.processes.start.side_effect = start
                harness.start_connectors.side_effect = lambda: (
                    harness.start_native_connector(root, harness.base / "token.json")
                )
                self.assertEqual(self.run_controller(harness), exit_code)
                self.assertEqual(root.finish.call_count, int(cleanup))
                self.assertEqual(harness.summary["cleanup_confirmed"], cleanup)
                process.process.send_signal.assert_not_called()
                if result is not None and result["exit_code"] != 0:
                    self.assertEqual(
                        harness.summary["process_exit_failures"],
                        [{"pid": 123, "exit_code": 2, "direct_wait_confirmed": True}],
                    )

    def test_retained_resolution_rechecks_the_entire_original_binding(self):
        original = {
            "device_id": "device",
            "request_id": "request",
            "project_alias": "request",
            "workspace": {"workspace_id": "workspace", "guard": "workspace-guard"},
            "context": {"root": "root-guard", "project": "project-guard"},
        }
        fields = (
            ("device_id",),
            ("request_id",),
            ("project_alias",),
            ("workspace", "workspace_id"),
            ("workspace", "guard"),
            ("context", "root"),
            ("context", "project"),
        )
        for field in (None, *fields):
            with self.subTest(field=field), self.controller() as (harness, root):
                harness.summary["stages"] = []
                root.resolved = copy.deepcopy(original)
                root.resolution = {"request_id": "request"}
                root.alias = "request"
                root.device = "device"
                root.approval = {"id": "workspace", "revision": 1}
                root.tasks = ["task"]
                root.command.return_value = {"workspace": {"enabled": False}}
                replay = copy.deepcopy(original)
                if field:
                    parent = replay
                    for key in field[:-1]:
                        parent = parent[key]
                    parent[field[-1]] = "changed"
                harness.mcp = mock.Mock(
                    side_effect=lambda tool, _request: (
                        replay if tool == "resolve_project" else {}
                    )
                )
                harness.prepare = mock.Mock(
                    return_value={"operation_id": "operation", "task_id": "task"}
                )
                harness.operations = {"operation": {"cancellation_id": "cancel"}}
                harness.restart_gateway = mock.Mock()
                harness.until = mock.Mock()
                harness.await_operation = mock.Mock()
                harness.check_canaries = mock.Mock()
                harness.acceptance = mock.Mock()
                harness.acceptance.supervisor.read_managed_closure.return_value = {
                    "tasks": {
                        "task": {
                            "termination": {"cause": "requested", "scope_empty": True},
                            "worker_wait": {"observed_at": "2026-11-13T00:00:00Z"},
                            "intent": {"deadline": "2026-11-13T00:00:30Z"},
                        }
                    }
                }
                if field:
                    with self.assertRaisesRegex(
                        e2e_local.ProofFailure, "retained immutable resolution"
                    ):
                        NativeConnectHarness.recovery_scenarios(harness)
                    harness.await_operation.assert_not_called()
                else:
                    NativeConnectHarness.recovery_scenarios(harness)
                    root.release_fixture_gate.assert_called_once_with()
                    harness.check_canaries.assert_called_once_with()


if __name__ == "__main__":
    unittest.main()
