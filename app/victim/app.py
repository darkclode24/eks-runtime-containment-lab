"""Vulnerable demo workload for the EKS Runtime Containment Lab.

Runs a minimal HTTP server using Python's standard library only:
- GET /healthz: health check and pod metadata.
- GET /benign: benign endpoint with optional ?probe_aws=1 Pod Identity check.
- POST /debug/exec: VPC-internal lab RCE endpoint (active only when ENABLE_LAB_RCE=true)
  supporting "shell" and "in_process" modes.
"""

from __future__ import annotations

from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import socket
import subprocess
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, urlparse
from urllib.request import Request, urlopen

ALLOWED_IN_PROCESS_ACTIONS = frozenset({"read_pod_identity_creds", "read_env"})


def load_config(overrides: dict[str, Any] | None = None) -> dict[str, Any]:
    """Load runtime configuration from environment variables with optional overrides."""
    cfg: dict[str, Any] = {
        "host": os.environ.get("HOST", "0.0.0.0"),
        "port": int(os.environ.get("PORT", "8080")),
        "hostname": os.environ.get("HOSTNAME", socket.gethostname()),
        "pod_name": os.environ.get("POD_NAME", os.environ.get("HOSTNAME", socket.gethostname())),
        "pod_uid": os.environ.get("POD_UID", "local-dev-uid"),
        "namespace": os.environ.get("POD_NAMESPACE", os.environ.get("NAMESPACE", "victim-app")),
        "aws_region": os.environ.get("AWS_REGION", "ap-southeast-3"),
        "bait_bucket_name": os.environ.get("BAIT_BUCKET_NAME", ""),
        "enable_lab_rce": os.environ.get("ENABLE_LAB_RCE", "false").strip().lower() == "true",
        "aws_container_credentials_full_uri": os.environ.get("AWS_CONTAINER_CREDENTIALS_FULL_URI", ""),
        "aws_container_authorization_token_file": os.environ.get("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE", ""),
        "shell_timeout_seconds": int(os.environ.get("SHELL_TIMEOUT_SECONDS", "10")),
    }
    if overrides:
        cfg.update(overrides)
    return cfg


def fetch_pod_identity_credentials(cfg: dict[str, Any], timeout: float = 5.0) -> dict[str, Any]:
    """Read the EKS Pod Identity token and fetch temporary credentials in-process.

    Performs direct file I/O and HTTP requests inside the Python runtime without
    spawning /bin/sh or external CLI binaries (Scenario 4 bypass mechanism).
    """
    creds_uri = str(cfg.get("aws_container_credentials_full_uri") or "").strip()
    token_file = str(cfg.get("aws_container_authorization_token_file") or "").strip()
    if not creds_uri or not token_file:
        raise RuntimeError(
            "AWS_CONTAINER_CREDENTIALS_FULL_URI and AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE must be set."
        )

    token = Path(token_file).read_text(encoding="utf-8").strip()
    req = Request(creds_uri, headers={"Authorization": token}, method="GET")
    with urlopen(req, timeout=timeout) as resp:
        raw_body = resp.read().decode("utf-8")
        status_code = resp.status
    creds = json.loads(raw_body)
    return {
        "status_code": status_code,
        "credentials_uri": creds_uri,
        "token_length": len(token),
        "credentials": creds,
    }


def default_aws_probe(cfg: dict[str, Any]) -> dict[str, Any]:
    """Probe Pod Identity availability and return non-secret credential metadata."""
    result = fetch_pod_identity_credentials(cfg)
    creds = result["credentials"] if isinstance(result.get("credentials"), dict) else {}
    access_key = str(creds.get("AccessKeyId") or "")
    return {
        "ok": True,
        "credential_source": "eks-pod-identity",
        "status_code": result["status_code"],
        "role_arn": creds.get("RoleArn"),
        "expiration": creds.get("Expiration"),
        "access_key_id_prefix": access_key[:8] if access_key else "",
    }


def _make_handler_class(
    cfg: dict[str, Any],
    aws_probe_fn: Callable[[dict[str, Any]], dict[str, Any]],
    credential_fetcher: Callable[[dict[str, Any]], dict[str, Any]],
) -> type[BaseHTTPRequestHandler]:
    class VictimRequestHandler(BaseHTTPRequestHandler):
        server_version = "VictimApp/1.0"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_json(self, status_code: int, payload: dict[str, Any]) -> None:
            body = json.dumps(payload, sort_keys=True).encode("utf-8")
            self.send_response(status_code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            if parsed.path == "/healthz":
                self._send_json(
                    200,
                    {
                        "status": "ok",
                        "hostname": cfg["hostname"],
                        "pod_name": cfg["pod_name"],
                        "pod_uid": cfg["pod_uid"],
                        "namespace": cfg["namespace"],
                        "enable_lab_rce": cfg["enable_lab_rce"],
                    },
                )
                return

            if parsed.path == "/benign":
                query = parse_qs(parsed.query)
                payload: dict[str, Any] = {
                    "status": "ok",
                    "message": "benign workload response",
                    "pod_name": cfg["pod_name"],
                    "pod_uid": cfg["pod_uid"],
                    "namespace": cfg["namespace"],
                }
                if query.get("probe_aws", ["0"])[0] == "1":
                    try:
                        payload["aws_probe"] = aws_probe_fn(cfg)
                    except Exception as exc:  # noqa: BLE001
                        self._send_json(
                            502,
                            {
                                **payload,
                                "status": "aws_probe_failed",
                                "aws_probe": {"ok": False, "error": str(exc)},
                            },
                        )
                        return
                self._send_json(200, payload)
                return

            self._send_json(404, {"error": "not_found", "path": parsed.path})

        def do_POST(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            if parsed.path != "/debug/exec":
                self._send_json(404, {"error": "not_found", "path": parsed.path})
                return

            if not cfg["enable_lab_rce"]:
                self._send_json(403, {"error": "lab_rce_disabled"})
                return

            try:
                content_length = int(self.headers.get("Content-Length", "0"))
                raw_body = self.rfile.read(content_length).decode("utf-8") if content_length > 0 else ""
                body = json.loads(raw_body)
            except (ValueError, UnicodeDecodeError) as exc:
                self._send_json(400, {"error": "invalid_json", "detail": str(exc)})
                return

            if not isinstance(body, dict):
                self._send_json(400, {"error": "invalid_payload", "detail": "JSON object required."})
                return

            mode = body.get("mode")
            if mode == "shell":
                command = body.get("command")
                if not isinstance(command, str) or not command.strip():
                    self._send_json(400, {"error": "missing_command"})
                    return
                try:
                    proc = subprocess.run(
                        command,
                        shell=True,
                        capture_output=True,
                        text=True,
                        timeout=int(cfg["shell_timeout_seconds"]),
                        check=False,
                    )
                except subprocess.TimeoutExpired:
                    self._send_json(504, {"error": "command_timeout", "mode": "shell"})
                    return
                self._send_json(
                    200,
                    {
                        "mode": "shell",
                        "command": command,
                        "returncode": proc.returncode,
                        "stdout": proc.stdout,
                        "stderr": proc.stderr,
                    },
                )
                return

            if mode == "in_process":
                action = body.get("action")
                if action not in ALLOWED_IN_PROCESS_ACTIONS:
                    self._send_json(
                        400,
                        {
                            "error": "invalid_action",
                            "allowed_actions": sorted(ALLOWED_IN_PROCESS_ACTIONS),
                        },
                    )
                    return

                if action == "read_env":
                    self._send_json(
                        200,
                        {
                            "mode": "in_process",
                            "action": "read_env",
                            "spawned_shell": False,
                            "pod_uid": cfg["pod_uid"],
                            "namespace": cfg["namespace"],
                            "env": dict(os.environ),
                        },
                    )
                    return

                try:
                    creds_result = credential_fetcher(cfg)
                except (RuntimeError, OSError, HTTPError, URLError, ValueError) as exc:
                    self._send_json(
                        502,
                        {
                            "mode": "in_process",
                            "action": "read_pod_identity_creds",
                            "spawned_shell": False,
                            "error": "pod_identity_fetch_failed",
                            "detail": str(exc),
                        },
                    )
                    return

                self._send_json(
                    200,
                    {
                        "mode": "in_process",
                        "action": "read_pod_identity_creds",
                        "spawned_shell": False,
                        **creds_result,
                    },
                )
                return

            self._send_json(400, {"error": "invalid_mode", "allowed_modes": ["in_process", "shell"]})

    return VictimRequestHandler


def create_app_server(
    host: str | None = None,
    port: int | None = None,
    *,
    config: dict[str, Any] | None = None,
    aws_probe_fn: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
    credential_fetcher: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
) -> ThreadingHTTPServer:
    """Create a configured ThreadingHTTPServer for the victim demo workload."""
    cfg = load_config(config)
    bind_host = host if host is not None else str(cfg["host"])
    bind_port = port if port is not None else int(cfg["port"])
    handler = _make_handler_class(
        cfg,
        aws_probe_fn if aws_probe_fn is not None else default_aws_probe,
        credential_fetcher if credential_fetcher is not None else fetch_pod_identity_credentials,
    )
    return ThreadingHTTPServer((bind_host, bind_port), handler)


def main() -> None:
    server = create_app_server()
    host, port = server.server_address[:2]
    print(f"victim-app listening on {host}:{port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
