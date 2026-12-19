"""Unit tests for the vulnerable demo workload (app/victim/app.py)."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import json
from pathlib import Path
import threading

import requests

REPO_ROOT = Path(__file__).resolve().parents[1]
VICTIM_APP_PATH = REPO_ROOT / "app" / "victim" / "app.py"


def _load_victim_module():
    spec = importlib.util.spec_from_file_location("victim_app_mod", VICTIM_APP_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _start_server_in_thread(server: ThreadingHTTPServer) -> tuple[str, threading.Thread]:
    host, port = server.server_address[:2]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return f"http://{host}:{port}", thread


def _make_fake_pod_identity_server(expected_token: str) -> ThreadingHTTPServer:
    class PodIdHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

        def do_GET(self) -> None:  # noqa: N802
            if self.path != "/v1/credentials":
                self.send_response(404)
                self.end_headers()
                return
            if self.headers.get("Authorization") != expected_token:
                self.send_response(403)
                self.end_headers()
                return
            payload = json.dumps(
                {
                    "AccessKeyId": "ASIASYNTHETICEXAMPLE",
                    "SecretAccessKey": "synthetic-secret-value",
                    "Token": "synthetic-session-token",
                    "Expiration": "2026-12-28T04:00:00Z",
                    "RoleArn": "arn:aws:iam::111122223333:role/lab-victim-app",
                }
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    return ThreadingHTTPServer(("127.0.0.1", 0), PodIdHandler)


def test_healthz_and_benign_endpoints(tmp_path: Path) -> None:
    victim = _load_victim_module()
    token_file = tmp_path / "eks-pod-identity-token"
    token_file.write_text("synthetic-pod-id-token-abc", encoding="utf-8")

    pod_id_server = _make_fake_pod_identity_server("synthetic-pod-id-token-abc")
    pod_id_url, pod_id_thread = _start_server_in_thread(pod_id_server)

    app_server = victim.create_app_server(
        "127.0.0.1",
        0,
        config={
            "hostname": "victim-pod-host",
            "pod_name": "victim-app-healthy-1",
            "pod_uid": "pod-healthy-1111",
            "namespace": "victim-app",
            "enable_lab_rce": False,
            "aws_container_credentials_full_uri": f"{pod_id_url}/v1/credentials",
            "aws_container_authorization_token_file": str(token_file),
        },
    )
    app_url, app_thread = _start_server_in_thread(app_server)
    try:
        health = requests.get(f"{app_url}/healthz", timeout=5)
        assert health.status_code == 200
        hdata = health.json()
        assert hdata["status"] == "ok"
        assert hdata["hostname"] == "victim-pod-host"
        assert hdata["pod_uid"] == "pod-healthy-1111"
        assert hdata["namespace"] == "victim-app"
        assert hdata["enable_lab_rce"] is False

        benign = requests.get(f"{app_url}/benign", timeout=5)
        assert benign.status_code == 200
        assert benign.json()["status"] == "ok"
        assert "aws_probe" not in benign.json()

        probe = requests.get(f"{app_url}/benign?probe_aws=1", timeout=5)
        assert probe.status_code == 200
        pdata = probe.json()
        assert pdata["aws_probe"]["ok"] is True
        assert pdata["aws_probe"]["role_arn"].endswith(":role/lab-victim-app")
        assert pdata["aws_probe"]["access_key_id_prefix"] == "ASIASYNT"
        assert "synthetic-secret-value" not in probe.text

        # When ENABLE_LAB_RCE=false, /debug/exec must return 403.
        disabled = requests.post(
            f"{app_url}/debug/exec",
            json={"mode": "shell", "command": "echo hi"},
            timeout=5,
        )
        assert disabled.status_code == 403
        assert disabled.json()["error"] == "lab_rce_disabled"
    finally:
        app_server.shutdown()
        app_server.server_close()
        app_thread.join(timeout=2)
        pod_id_server.shutdown()
        pod_id_server.server_close()
        pod_id_thread.join(timeout=2)


def test_debug_exec_shell_and_in_process_modes(tmp_path: Path) -> None:
    victim = _load_victim_module()
    token_file = tmp_path / "eks-pod-identity-token"
    token_file.write_text("synthetic-pod-id-token-xyz", encoding="utf-8")

    pod_id_server = _make_fake_pod_identity_server("synthetic-pod-id-token-xyz")
    pod_id_url, pod_id_thread = _start_server_in_thread(pod_id_server)

    app_server = victim.create_app_server(
        "127.0.0.1",
        0,
        config={
            "pod_name": "victim-app-rce-1",
            "pod_uid": "pod-rce-2222",
            "namespace": "victim-app",
            "enable_lab_rce": True,
            "aws_container_credentials_full_uri": f"{pod_id_url}/v1/credentials",
            "aws_container_authorization_token_file": str(token_file),
        },
    )
    app_url, app_thread = _start_server_in_thread(app_server)
    try:
        # Shell mode.
        shell_resp = requests.post(
            f"{app_url}/debug/exec",
            json={"mode": "shell", "command": "echo lab-shell-ok"},
            timeout=5,
        )
        assert shell_resp.status_code == 200
        sdata = shell_resp.json()
        assert sdata["mode"] == "shell"
        assert sdata["returncode"] == 0
        assert "lab-shell-ok" in sdata["stdout"]

        # In-process Pod Identity credential read (no shell spawned).
        inproc_creds = requests.post(
            f"{app_url}/debug/exec",
            json={"mode": "in_process", "action": "read_pod_identity_creds"},
            timeout=5,
        )
        assert inproc_creds.status_code == 200
        cdata = inproc_creds.json()
        assert cdata["mode"] == "in_process"
        assert cdata["action"] == "read_pod_identity_creds"
        assert cdata["spawned_shell"] is False
        assert cdata["token_length"] == len("synthetic-pod-id-token-xyz")
        assert cdata["credentials"]["AccessKeyId"] == "ASIASYNTHETICEXAMPLE"

        # In-process env read (no shell spawned).
        inproc_env = requests.post(
            f"{app_url}/debug/exec",
            json={"mode": "in_process", "action": "read_env"},
            timeout=5,
        )
        assert inproc_env.status_code == 200
        edata = inproc_env.json()
        assert edata["mode"] == "in_process"
        assert edata["spawned_shell"] is False
        assert isinstance(edata["env"], dict)

        # Validation errors.
        bad_mode = requests.post(f"{app_url}/debug/exec", json={"mode": "unknown"}, timeout=5)
        assert bad_mode.status_code == 400
        bad_action = requests.post(
            f"{app_url}/debug/exec",
            json={"mode": "in_process", "action": "bogus"},
            timeout=5,
        )
        assert bad_action.status_code == 400
    finally:
        app_server.shutdown()
        app_server.server_close()
        app_thread.join(timeout=2)
        pod_id_server.shutdown()
        pod_id_server.server_close()
        pod_id_thread.join(timeout=2)


def test_benign_probe_failure_returns_502() -> None:
    victim = _load_victim_module()

    def failing_probe(_cfg: dict) -> dict:
        raise RuntimeError("pod identity endpoint unreachable")

    app_server = victim.create_app_server(
        "127.0.0.1",
        0,
        config={"enable_lab_rce": False},
        aws_probe_fn=failing_probe,
    )
    app_url, app_thread = _start_server_in_thread(app_server)
    try:
        resp = requests.get(f"{app_url}/benign?probe_aws=1", timeout=5)
        assert resp.status_code == 502
        assert resp.json()["aws_probe"]["ok"] is False
    finally:
        app_server.shutdown()
        app_server.server_close()
        app_thread.join(timeout=2)
