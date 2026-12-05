#!/usr/bin/env python3
"""Opt-in local Native parity acceptance using the existing lifetime owners.

Exactly two zero-paid, read-only Pi fixture executions are planned. This is not
Codex unrestricted execution, continuation, interactive-provider, cloud-client,
installation-default or cross-platform proof. Root supplies the pinned binaries.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
import signal
import sys
import uuid

from e2e_local import DelegateRoot, Interruptions, arguments, require
from e2e_native_connect import NativeConnectHarness, preparation_identity

PAGE_BYTES = 65536
EXPECTED_RESULT = b"private supervisor acceptance passed"
MAX_PAGES = 128


def encoded_path(path):
    """Use exactly one public text/byte authority, preserving Unix path bytes."""
    raw = os.fsencode(path)
    try:
        return {"absolute_path": raw.decode("utf-8", errors="strict")}
    except UnicodeDecodeError:
        return {"absolute_path_base64": base64.b64encode(raw).decode("ascii")}


def device_selection(path):
    """Supply the public selection scope; the server captures version/revision."""
    return {"scope_id": "device-filesystem", **encoded_path(path)}


def check_range(page, expected, offset):
    data = base64.b64decode(page["data_base64"], validate=True)
    require(page["offset"] == offset, "range offset changed")
    require(0 <= len(data) <= PAGE_BYTES, "range exceeded requested bound")
    require(data == expected[offset : offset + PAGE_BYTES], "range bytes changed")
    following = offset + len(data)
    require(page["next_offset"] == following, "range next offset skipped bytes")
    require(page["eof"] is (following == len(expected)), "range EOF is untruthful")
    require(page["eof"] or following > offset, "range did not advance")
    return following


def read_all_ranges(fetch, expected):
    offset, version = 0, None
    for _ in range(MAX_PAGES):
        page = fetch(offset, version)
        if "version" in page:
            if version is None:
                version = page["version"]
                require(bool(version), "file version missing")
            require(page["version"] == version, "file version changed between pages")
        offset = check_range(page, expected, offset)
        if page["eof"]:
            require(offset == len(expected), "EOF lost requested bytes")
            return version
    require(False, "finite range page budget exhausted")


def native_result_range(response, reference, descriptor):
    require(
        response.get("device_id") == reference["device_id"]
        and response.get("task_id") == reference["task_id"]
        and response.get("operation") == "result",
        "Native result response changed task identity",
    )
    page = response.get("result_range")
    require(
        isinstance(page, dict)
        and set(page) == {"descriptor", "offset", "data_base64", "next_offset", "eof"},
        "Native result range shape changed",
    )
    require(
        page["descriptor"] == {"basename": "result.txt", **descriptor},
        "Native result descriptor changed",
    )
    data = page["data_base64"]
    require(data is None or isinstance(data, str), "Native result bytes changed type")
    # Native's []byte JSON field is a base64 string, or null for a nil byte slice.
    # Keep omission distinct; check_range still rejects empty nonterminal bytes.
    return {**page, "data_base64": "" if data is None else data}


def check_history_page(page):
    eof = not bool(page.get("next_cursor"))
    require(page["eof"] is eof, "history EOF disagrees with cursor")
    require(
        page["complete"] is (eof and not page["progress"]["incomplete"]),
        "history completeness hid incomplete indexing",
    )
    return eof


def check_current(facts, task_id, *, closed):
    require(
        facts["version"] == 1 and facts["source"] == "native_current",
        "current source changed",
    )
    require(bool(facts["observed_at"]), "current observation is undated")
    for key in (
        "admission",
        "liveness",
        "publication",
        "provider",
        "stops",
        "closure",
        "execution",
    ):
        require(key in facts, "Native current fact family missing")
    require(
        facts["execution"]["permission"] == "read-only", "Native permission changed"
    )
    require(
        bool(facts["execution"]["effective_config"]),
        "effective execution facts missing",
    )
    require(
        facts["provider"]["liveness"] in {"undetermined", "ended"},
        "queue inferred provider liveness",
    )
    if closed:
        require(facts["closure"]["state"] == "closed", "canonical closure missing")
        require(facts["publication"] == "committed", "accepted publication missing")
        require(facts["outcome"]["task_id"] == task_id, "outcome identity changed")
        require(
            facts["outcome"]["payload"]["sha256"]
            == hashlib.sha256(EXPECTED_RESULT).hexdigest(),
            "accepted result digest changed",
        )


class ParityRoot(DelegateRoot):
    def start(self):
        super().start()
        # Feature activation is an explicit test-owned offline cutover before
        # intake/tasks. Merely changing profile access never performs this step.
        self.command(
            [
                "context",
                "enable-connector",
                "--offline-cutover-confirmed",
                "--device-path-enabled",
            ]
        )
        self.context = self.command(
            [
                "context",
                "inspect",
                "--cwd",
                self.workspace,
                "--device-path",
                "--include-native-features",
            ]
        )["connector"]
        require(
            "device-path-context-v1" in self.context["features"],
            "explicit device context activation failed",
        )


class NativeParityHarness(NativeConnectHarness):
    success_result = "native_parity_passed"
    expected_fixture_attempts = 2

    def __init__(self, args, interruptions):
        super().__init__(args, interruptions)
        self.summary.update(
            category="actual local Native + embedded connector + Gateway WSS/MCP parity",
            fixture_tasks_planned=2,
            connector_processes=1,
            preparation_contract="native_options_v2_device_path",
            scope_limits=[
                "literal read-only Pi fixture only; no paid workload",
                "unrestricted Codex execution and continuation unverified",
                "interactive provider/reply/steer unverified; separate frame/Native fixtures required",
                "local process pair only; cloud clients, deployment and default installation unverified",
            ],
        )

    def start_connectors(self):
        self.command(
            self.args.gateway,
            [
                "users",
                "allow",
                "--config",
                self.gateway_config_path,
                "--subject",
                "local-e2e-subject",
                "--max-devices",
                "1",
            ],
        )
        root = ParityRoot(self, "parity")
        self.roots.append(root)  # Cleanup owns even partially initialized roots.
        root.start()
        token = root.base / "native-enrollment.json"
        self.sequence += 1
        self.processes.run(
            f"native-enrollment-{self.sequence:04d}",
            [
                self.args.gateway,
                "devices",
                "enrollment-token",
                "--config",
                self.gateway_config_path,
                "--subject",
                "local-e2e-subject",
                "--name",
                "native-parity",
                "--output-file",
                token,
            ],
            self.base,
            timeout=40,
            environment=self.env,
        )
        root.device = json.loads(token.read_text())["device_id"]
        self.start_native_connector(root, token)
        self.until(
            lambda: self.device_online(root.device), 20, "embedded connector handshake"
        )
        capabilities = self.until(
            lambda: self.device_capabilities(root), 15, "unrestricted device discovery"
        )
        self.check_access(capabilities["access"], "unrestricted")
        inventory = self.mcp("list_workspaces", {"device_id": root.device})
        require(
            inventory["workspaces"] == [], "new profile invented workspace approvals"
        )
        require(
            any(scope["kind"] == "device" for scope in inventory["scopes"]),
            "device filesystem scope missing",
        )
        root.selection = self.mcp(
            "get_capabilities",
            {"device_id": root.device, "selection": device_selection(root.workspace)},
        )["selection"]
        require(
            root.selection["version"] == 2
            and root.selection["access_revision"] == capabilities["access"]["revision"],
            "selection did not capture current profile revision",
        )
        self.filesystem_parity(root)
        self.catalog_parity(root)
        self.summary["stages"].append(
            "unrestricted_discovery_no_workspace_current_revision_absolute_and_byte_cwd"
        )

    @staticmethod
    def check_access(policy, mode):
        require(
            policy["mode"] == mode
            and type(policy["revision"]) is int
            and policy["revision"] > 0,
            "profile access policy invalid",
        )

    def device_capabilities(self, root):
        value = self.mcp("get_capabilities", {"device_id": root.device})
        return value if value.get("online") and value.get("access") else None

    def filesystem_parity(self, root):
        # The inherited directory owner retains the whole fixture root until
        # process joins and canonical Native lifetime closure are confirmed.
        name = b"cwd-\xff" if sys.platform != "darwin" else "cwd-λ".encode()
        directory = os.fsencode(root.base) + b"/" + name
        os.mkdir(directory, 0o700)
        alias = root.base / "files-link"
        os.symlink(directory, alias)
        filename = (
            b".hidden-\xff.bin"
            if sys.platform != "darwin"
            else ".hidden-λ.bin".encode()
        )
        expected = bytes(range(256)) * 1027 + b"native-parity-file-oracle"
        actual = directory + b"/" + filename
        with open(actual, "xb") as stream:
            stream.write(expected)
        selected = self.mcp(
            "get_capabilities",
            {"device_id": root.device, "selection": device_selection(directory)},
        )["selection"]
        require(
            all(selected.get(k) == v for k, v in encoded_path(directory).items()),
            "byte cwd selection changed bytes",
        )
        request = {"device_id": root.device, **encoded_path(alias), "limit": 1}
        names, cursor, seen = [], "", set()
        for _ in range(MAX_PAGES):
            page = self.mcp(
                "list_directory", {**request, **({"cursor": cursor} if cursor else {})}
            )["list"]
            names.extend(
                base64.b64decode(item["name_base64"], validate=True)
                for item in page["entries"]
            )
            following = page.get("next_cursor", "")
            require(
                page["eof"] is (not bool(following)),
                "directory EOF disagrees with cursor",
            )
            if page["eof"]:
                break
            require(following not in seen, "directory cursor repeated")
            seen.add(following)
            cursor = following
        else:
            require(False, "directory page budget exhausted")
        require(names == [filename], "hidden byte filename missing or duplicated")
        read = {
            "device_id": root.device,
            **encoded_path(os.fsencode(alias) + b"/" + filename),
            "limit": PAGE_BYTES,
        }
        version = read_all_ranges(
            lambda offset, previous: self.mcp(
                "read_file",
                {
                    **read,
                    "offset": offset,
                    **({"expected_version": previous} if previous else {}),
                },
            )["read"],
            expected,
        )
        with open(actual, "ab") as stream:
            stream.write(b"changed")
        changed = self.mcp(
            "read_file", {**read, "expected_version": version}, failure=True
        )
        require(
            changed["code"] == "changed", "old file version did not explicitly fail"
        )
        old = dict(root.selection)
        policy = root.command(["gateway", "access", "set", "workspaces"])["access"]
        self.check_access(policy, "workspaces")
        denied = self.mcp(
            "get_capabilities",
            {"device_id": root.device, "selection": old},
            failure=True,
        )
        require(
            denied["code"] == "authorization_denied",
            "workspace restriction retained device-path access",
        )
        restored = root.command(["gateway", "access", "set", "unrestricted"])["access"]
        require(
            restored["revision"] > policy["revision"] > old["access_revision"],
            "policy revision did not advance",
        )

        def revision_published():
            capabilities = self.device_capabilities(root)
            return (
                capabilities is not None
                and capabilities["access"]["revision"] == restored["revision"]
            )

        self.until(revision_published, 15, "new profile revision publication")
        stale = self.mcp(
            "get_capabilities",
            {"device_id": root.device, "selection": old},
            failure=True,
        )
        require(
            stale["code"] == "context_mismatch",
            "stale profile revision did not explicitly fail",
        )
        root.selection = self.mcp(
            "get_capabilities",
            {"device_id": root.device, "selection": device_selection(root.workspace)},
        )["selection"]
        self.summary["filesystem"] = {
            "bytes_verified": len(expected),
            "page_bytes": PAGE_BYTES,
            "symlink": True,
            "hidden": True,
            "byte_filename_and_cwd": sys.platform != "darwin",
            "old_version_error": changed["code"],
            "stale_revision_error": stale["code"],
        }

    def catalog_parity(self, root):
        base = {"device_id": root.device}
        providers = self.mcp("read_native_catalog", {**base, "operation": "providers"})
        require(
            any(item["id"] == "pi:json" for item in providers["providers"]),
            "Native provider catalog lost Pi",
        )
        capability = self.mcp(
            "read_native_catalog",
            {**base, "operation": "capabilities", "id": "pi:json"},
        )
        require(bool(capability["capability"]), "Native provider capabilities missing")
        context = self.mcp(
            "read_native_catalog",
            {**base, "operation": "context", "cwd": str(root.workspace)},
        )
        require(
            "device-path-context-v1" in context["context"]["features"],
            "Native context inventory lost activation",
        )
        for operation, field, cursor_field in [
            ("workspaces", "workspaces", "workspace_cursor"),
            ("checkpoints", "checkpoints", "checkpoint_cursor"),
        ]:
            page = self.mcp(
                "read_native_catalog", {**base, "operation": operation, "limit": 1}
            )
            require(
                page[field] == [] and not page.get(cursor_field),
                "empty Native metadata page fabricated entries/cursor",
            )
        teams = self.mcp(
            "read_native_catalog",
            {**base, "operation": "teams", "cwd": str(root.workspace), "limit": 1},
        )
        require(
            teams["teams"]["teams"] == [] and not teams.get("team_cursor"),
            "empty Team page fabricated entries/cursor",
        )
        schedules = self.mcp(
            "read_native_catalog",
            {**base, "operation": "schedules", "limit": 1},
            failure=True,
        )
        require(
            schedules["code"] == "observation_failed"
            and schedules.get("reason_code") == "scheduler_not_initialized",
            "uninitialized schedule catalog masqueraded as an empty page",
        )
        self.summary["scheduler_catalog"] = (
            "scheduler_not_initialized: fresh root has no initialized scheduler metadata"
        )
        self.summary["stages"].append(
            "closed_native_catalog_provider_context_empty_paged_metadata"
        )

    def native_read(self, root, operation, task_id):
        return root.command(
            [
                "task-read",
                operation,
                task_id,
                "--expected-root",
                root.context["root_token"],
            ]
        )

    def local_task(self, root):
        task_id = uuid.uuid4().hex
        root.tasks.append(task_id)  # Register before possibly-sent Native dispatch.
        brief = root.base / "ordinary-brief.txt"
        brief.write_text("Return the fixture sentence. " + self.brief_canary)
        dispatched = root.command(
            [
                "dispatch",
                "--id",
                task_id,
                "--provider",
                "pi:json",
                "--model",
                "openai/gpt-4.1",
                "--permission",
                "read-only",
                "--budget",
                "30s",
                "--cwd",
                root.workspace,
                "--brief",
                brief,
            ]
        )
        require(
            dispatched["task_id"] == task_id and dispatched["admission"] == "admitted",
            "Native local admission not confirmed",
        )
        root.command(["collect", task_id, "--watch", "30s"])
        self.until(
            lambda: (
                self.native_read(root, "status", task_id)["task_observation"][
                    "closure"
                ]["state"]
                == "closed"
            ),
            15,
            "local canonical closure",
        )
        shown = self.mcp(
            "get_native_task", {"device_id": root.device, "task_id": task_id}
        )
        request = shown["task"]["request"]
        # Confirm at Native's own public boundary too: Gateway strips transport
        # origin tokens from its public task DTO, so omission there is no proof.
        canonical = self.native_read(root, "show", task_id)["task_read"]["task"][
            "request"
        ]
        require(
            not canonical.get("origin") and not canonical.get("connector_context"),
            "local task acquired a forged Gateway origin",
        )
        require(request["task_id"] == task_id, "local task show changed identity")
        check_current(
            self.mcp(
                "get_native_task_status", {"device_id": root.device, "task_id": task_id}
            )["current"],
            task_id,
            closed=True,
        )
        self.summary["local_task_id"] = task_id
        self.summary["stages"].append(
            "public_native_local_dispatch_show_current_without_gateway_origin"
        )

    def prepare_parity(self, root, *, permission):
        options = {"provider": "pi:json", "budget": "30s", "model": "openai/gpt-4.1"}
        if permission is not None:
            options["permission"] = permission
        request = {
            "device_id": root.device,
            "request_id": uuid.uuid4().hex,
            "selection": dict(root.selection),
            "brief": "Return the fixture sentence. " + self.brief_canary,
            "native_options": options,
        }
        prepared = self.until(
            lambda: self.prepare_selected(request),
            25,
            "same-identity Native parity preparation",
        )
        root.tasks.append(prepared["task_id"])
        self.operations[prepared["operation_id"]] = {
            "cancellation_id": uuid.uuid4().hex,
            "task_id": prepared["task_id"],
            "prepare_request": request,
        }
        require(
            preparation_identity(self.mcp("prepare_dispatch", request))
            == preparation_identity(prepared),
            "preparation replay changed identity",
        )
        return prepared

    def attributed_task(self, root):
        prepared = self.prepare_parity(root, permission="read-only")
        handle = {"operation_id": prepared["operation_id"]}
        admitted = self.mcp("dispatch_task", handle)
        require(
            admitted["operation_id"] == prepared["operation_id"]
            and admitted["task_id"] == prepared["task_id"],
            "attributed identity changed",
        )
        require(
            admitted["new_send"] and admitted["admission_confirmation"]["confirmed"],
            "new Native admission not confirmed",
        )
        repeated = self.mcp("dispatch_task", handle)
        require(
            not repeated["new_send"]
            and repeated["admission_confirmation"]["confirmed"],
            "repeated confirmation re-sent admission",
        )
        final = self.await_operation(prepared["operation_id"], result=True)
        current = self.mcp("get_task_status", handle)
        check_current(current["observation"]["facts"], prepared["task_id"], closed=True)
        require(
            current["observation"]["facts"]["execution"]["permission_intent"]
            == {"policy": "gateway-v2", "requested": "read-only"},
            "Native requested permission intent changed",
        )
        require(
            repeated["admission_confirmation"] == admitted["admission_confirmation"],
            "repeat changed dated admission confirmation",
        )
        descriptor = final["observation"]["result"]
        read_all_ranges(
            lambda offset, _version: self.mcp(
                "read_result_chunk",
                {
                    **handle,
                    "descriptor": descriptor,
                    "offset": offset,
                    "limit": PAGE_BYTES,
                },
            ),
            EXPECTED_RESULT,
        )
        reference = {"device_id": root.device, "task_id": prepared["task_id"]}
        self.native_result_read(reference, descriptor)
        self.log_and_event_reads(reference)
        self.assert_fixture_attempts(2)
        self.summary["attributed_operation"] = prepared
        self.summary["stages"].append(
            "attributed_readonly_admission_repeat_no_resend_current_result_logs_events"
        )

    def native_result_read(self, reference, descriptor):
        require(
            descriptor
            == {
                "sha256": hashlib.sha256(EXPECTED_RESULT).hexdigest(),
                "length": len(EXPECTED_RESULT),
            },
            "accepted result descriptor changed",
        )

        def fetch(offset, _version):
            response = self.mcp(
                "read_native_task_result",
                {
                    **reference,
                    "descriptor": dict(descriptor),
                    "offset": offset,
                    "limit": PAGE_BYTES,
                },
            )
            return native_result_range(response, reference, descriptor)

        read_all_ranges(fetch, EXPECTED_RESULT)
        check_range(
            fetch(len(EXPECTED_RESULT), None), EXPECTED_RESULT, len(EXPECTED_RESULT)
        )
        self.summary["native_result_range"] = {
            "task_id": reference["task_id"],
            "bytes_verified": len(EXPECTED_RESULT),
            "empty_eof_verified": True,
        }

    def log_and_event_reads(self, reference):
        descriptors = self.mcp("read_native_task_logs", reference)["logs"]
        for description in descriptors:
            require(
                description["available"] and description["sealed"],
                "closed log descriptor is not sealed/available",
            )
            stream, offset, cursor = Path(description["path"]).name, 0, ""
            require(stream in {"stdout", "stderr"}, "unexpected raw log descriptor")
            digest = hashlib.sha256()
            for _ in range(MAX_PAGES):
                page = self.mcp(
                    "read_native_task_logs",
                    {
                        **reference,
                        "stream": stream,
                        "limit": PAGE_BYTES,
                        **({"cursor": cursor} if cursor else {"offset": offset}),
                    },
                )["log_range"]
                data = base64.b64decode(page["data_base64"], validate=True)
                require(
                    page["offset"] == offset and len(data) == page["length"],
                    "log range skipped bytes",
                )
                if page.get("range_sha256"):
                    require(
                        page["range_sha256"] == hashlib.sha256(data).hexdigest(),
                        "log range digest changed",
                    )
                digest.update(data)
                offset += len(data)
                if page["end_of_observed_file"]:
                    require(
                        offset == page["observed_size"] == description["size"],
                        "log observed end lost bytes",
                    )
                    require(
                        digest.hexdigest() == description["sha256"],
                        "complete log digest changed",
                    )
                    break
                require(page["cursor"] != cursor and data, "log cursor did not advance")
                cursor = page["cursor"]
            else:
                require(False, "log page budget exhausted")
        # Pi JSON has no interactive request owner. Explicit refusal is the
        # honest observation; it must not become an invented empty event stream.
        unavailable = self.mcp("get_native_task_events", reference, failure=True)
        require(
            unavailable["code"] == "interaction_unavailable",
            "noninteractive Pi event surface was fabricated",
        )
        self.summary["pi_interaction"] = (
            "interaction_unavailable; provider interaction not proven"
        )

    def unsupported_default(self, root):
        before = self.fixture_attempts()
        prepared = self.prepare_parity(root, permission=None)
        handle = {"operation_id": prepared["operation_id"]}
        failure = self.mcp("dispatch_task", handle, failure=True)
        require(
            failure["code"] == "unsupported_permission",
            "omitted permission did not reach Native's typed refusal",
        )
        require(
            self.fixture_attempts() == before,
            "unsupported permission launched a provider",
        )
        # A refusal does not establish directory absence. Fence/resolve using the
        # original operation through the existing control owner before shutdown.
        self.mcp(
            "cancel_task",
            {
                **handle,
                "cancellation_id": self.operations[prepared["operation_id"]][
                    "cancellation_id"
                ],
            },
        )
        self.await_operation(prepared["operation_id"])
        self.summary["unsupported_default"] = {
            "operation_id": prepared["operation_id"],
            "task_id": prepared["task_id"],
            "code": failure["code"],
            "fixture_attempt_delta": 0,
            "absence_inferred": False,
        }
        self.summary["stages"].append(
            "omitted_gateway_permission_native_refusal_no_launch_same_identity_cleanup"
        )

    def history_parity(self, root):
        expected = {
            self.summary["local_task_id"],
            self.summary["attributed_operation"]["task_id"],
        }
        cursor, seen, found = "", set(), set()
        complete = False
        for _ in range(MAX_PAGES):
            response = self.mcp(
                "list_native_tasks",
                {
                    "device_id": root.device,
                    "limit": 1,
                    **({"cursor": cursor} if cursor else {}),
                },
            )
            page = response["history"]
            found.update(item["task_id"] for item in page["entries"])
            if check_history_page(page):
                complete = page["complete"]
                break
            following = page["next_cursor"]
            require(following not in seen, "history cursor repeated")
            seen.add(following)
            cursor = following
        else:
            require(False, "history page budget exhausted")
        require(expected <= found, "public task history omitted canonical tasks")
        self.summary["history"] = {
            "eof": True,
            "complete": complete,
            "entries": len(found),
        }
        self.summary["stages"].append(
            "local_history_all_cursor_pages_truthful_index_completeness"
        )

    def task_scenarios(self):
        root = self.roots[0]
        self.brief_canary = "E2E_PRIVATE_BRIEF_" + uuid.uuid4().hex
        self.local_task(root)
        self.assert_fixture_attempts(1)
        self.attributed_task(root)
        self.unsupported_default(root)
        self.history_parity(root)

    def recovery_scenarios(self):
        root = self.roots[0]
        prepared = self.summary["attributed_operation"]
        handle = {"operation_id": prepared["operation_id"]}
        dated = self.mcp("get_task_status", handle)
        self.stop_process(self.connectors[0])  # Existing exact owned handle + Wait.
        self.until(
            lambda: not self.device_online(root.device),
            15,
            "controlled connector disconnect",
        )
        failure = self.mcp("get_task_status", handle, failure=True)
        require(
            failure["code"] == "device_offline",
            "disconnect returned no concrete refresh failure",
        )
        snapshot = failure["last_observation"]
        require(
            snapshot["operation_id"] == prepared["operation_id"]
            and snapshot["task_id"] == prepared["task_id"],
            "refresh failure lost operation identity",
        )
        require(
            snapshot["observation"]["stale"]
            and snapshot["observation"]["facts"] == dated["observation"]["facts"],
            "disconnect replaced dated Native facts",
        )
        require(
            bool(snapshot["observation"]["facts_observed_at"]),
            "error snapshot lost its observation time",
        )
        self.admin("revoke-device", {"device_id": root.device, "revoked": True})
        denied = self.mcp("get_task_status", handle, failure=True)
        require(
            denied["code"] == "not_found" and "last_observation" not in denied,
            "revocation leaked a historical task snapshot",
        )
        self.summary["stages"].append(
            "joined_disconnect_concrete_refresh_error_authorized_snapshot_revocation_hides_snapshot"
        )


def main(argv=None):
    os.umask(0o077)
    interruptions = Interruptions()
    previous = {
        number: signal.getsignal(number) for number in (signal.SIGINT, signal.SIGTERM)
    }
    for number in previous:
        signal.signal(number, interruptions.handle)
    try:
        args = arguments(argv)
        require(
            not args.capture_native, "parity requires direct candidate Native execution"
        )
        return NativeParityHarness(args, interruptions).run()
    except Exception as error:
        print(
            json.dumps(
                {
                    "result": "fixture_setup_failed",
                    "failure_kind": type(error).__name__,
                    "cleanup_confirmed": False,
                }
            ),
            flush=True,
        )
        return 1
    finally:
        for number, handler in previous.items():
            signal.signal(number, handler)


if __name__ == "__main__":
    raise SystemExit(main())
