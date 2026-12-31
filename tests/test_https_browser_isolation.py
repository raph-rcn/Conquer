"""A disposable TLS target and real Chromium behind an exact lease-bound relay."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import shutil
import socketserver
import ssl
import subprocess
from threading import Thread
from uuid import uuid4

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
import pytest

from swarm_harness.egress_proxy import _PinnedHTTPSConnection
from swarm_harness.runtime_isolation import run_worker


ROOT = Path(__file__).resolve().parents[1]
COMPOSE = ROOT / "compose.https-browser-isolation.yaml"


def _key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _name(value: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, value)])


def _certificate(key: rsa.RSAPrivateKey, *, issuer_key: rsa.RSAPrivateKey,
                 issuer_name: x509.Name, ca: bool) -> x509.Certificate:
    now = datetime.now(timezone.utc)
    subject = _name("disposable-local-ca" if ca else "target")
    builder = (x509.CertificateBuilder()
               .subject_name(subject).issuer_name(issuer_name)
               .public_key(key.public_key()).serial_number(x509.random_serial_number())
               .not_valid_before(now - timedelta(minutes=5))
               .not_valid_after(now + timedelta(hours=2))
               .add_extension(x509.BasicConstraints(ca=ca, path_length=0 if ca else None),
                              critical=True)
               .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
                              critical=False)
               .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(
                   issuer_key.public_key()), critical=False)
               .add_extension(x509.KeyUsage(
                   digital_signature=not ca, content_commitment=False,
                   key_encipherment=not ca, data_encipherment=False,
                   key_agreement=False, key_cert_sign=ca, crl_sign=ca,
                   encipher_only=False, decipher_only=False,
               ), critical=True))
    if not ca:
        builder = (builder
                   .add_extension(x509.SubjectAlternativeName([x509.DNSName("target")]),
                                  critical=False)
                   .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
                                  critical=False))
    return builder.sign(issuer_key, hashes.SHA256())


def _write_private(path: Path, data: bytes) -> None:
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)


def _pem_key(key: rsa.RSAPrivateKey) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )


def _tls_directories(tmp_path: Path) -> tuple[Path, Path, Path]:
    target_dir, ca_dir, browser_dir = (
        tmp_path / "target-tls", tmp_path / "relay-ca", tmp_path / "browser-tls",
    )
    for folder in (target_dir, ca_dir, browser_dir):
        folder.mkdir(mode=0o700)
    ca_key = _key()
    ca = _certificate(ca_key, issuer_key=ca_key,
                      issuer_name=_name("disposable-local-ca"), ca=True)
    target_key = _key()
    target = _certificate(target_key, issuer_key=ca_key,
                          issuer_name=ca.subject, ca=False)
    browser_ca_key = _key()
    browser_ca = _certificate(
        browser_ca_key, issuer_key=browser_ca_key,
        issuer_name=_name("disposable-local-ca"), ca=True,
    )
    browser_key = _key()
    browser = _certificate(browser_key, issuer_key=browser_ca_key,
                           issuer_name=browser_ca.subject, ca=False)
    _write_private(target_dir / "server.key", _pem_key(target_key))
    _write_private(target_dir / "server.crt", target.public_bytes(serialization.Encoding.PEM))
    _write_private(ca_dir / "ca.crt", ca.public_bytes(serialization.Encoding.PEM))
    _write_private(browser_dir / "proxy.key", _pem_key(browser_key))
    _write_private(browser_dir / "proxy.crt", browser.public_bytes(serialization.Encoding.PEM))
    _write_private(browser_dir / "proxy-ca.crt",
                   browser_ca.public_bytes(serialization.Encoding.PEM))
    return target_dir, ca_dir, browser_dir


class _HostProbe(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        self.request.sendall(b"host-gateway-positive-control")


class _ProbeServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class _TlsResponse(BaseHTTPRequestHandler):
    def log_message(self, _format: str, *args: object) -> None:
        pass

    def do_GET(self) -> None:  # noqa: N802
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")


def test_target_ca_and_hostname_are_validated(tmp_path: Path) -> None:
    target_dir, ca_dir, _ = _tls_directories(tmp_path)
    server_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_tls.load_cert_chain(target_dir / "server.crt", target_dir / "server.key")
    server = ThreadingHTTPServer(("127.0.0.1", 0), _TlsResponse)
    server.socket = server_tls.wrap_socket(server.socket, server_side=True)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        client_tls = ssl.create_default_context(cafile=str(ca_dir / "ca.crt"))
        assert client_tls.verify_mode is ssl.CERT_REQUIRED and client_tls.check_hostname
        good = _PinnedHTTPSConnection("target", server.server_port, "127.0.0.1", 3, client_tls)
        good.request("GET", "/")
        response = good.getresponse()
        assert (response.status, response.read()) == (200, b"ok")
        good.close()
        wrong_host = _PinnedHTTPSConnection(
            "wrong.local", server.server_port, "127.0.0.1", 3, client_tls,
        )
        with pytest.raises(ssl.SSLCertVerificationError):
            wrong_host.request("GET", "/")
        wrong_host.close()
        untrusted = _PinnedHTTPSConnection(
            "target", server.server_port, "127.0.0.1", 3, ssl.create_default_context(),
        )
        with pytest.raises(ssl.SSLCertVerificationError):
            untrusted.request("GET", "/")
        untrusted.close()
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


@pytest.mark.parametrize("euid,home", [
    (0, "/tmp/runtime-browser-home"),
    (501, "/root"),
])
def test_https_worker_rejects_root_or_nonprivate_home(
    monkeypatch: pytest.MonkeyPatch, euid: int, home: str,
) -> None:
    monkeypatch.setenv("RUNTIME_HTTPS_FIXTURE", "1")
    monkeypatch.setenv("HOME", home)
    monkeypatch.setattr(os, "geteuid", lambda: euid)
    with pytest.raises(RuntimeError, match="non-root private home"):
        run_worker()


def test_real_chromium_https_uses_certificate_checked_relay_only(tmp_path: Path) -> None:
    if shutil.which("docker") is None:
        pytest.skip("Docker CLI is not installed")
    if subprocess.run(["docker", "info"], capture_output=True, timeout=15).returncode:
        pytest.skip("Docker daemon is not available")

    secrets_dir = tmp_path / "secrets"
    exchange_dir = tmp_path / "exchange"
    secrets_dir.mkdir(mode=0o700)
    exchange_dir.mkdir(mode=0o700)
    fixture = {"alice_password": secrets.token_urlsafe(24),
               "bob_password": secrets.token_urlsafe(24)}
    _write_private(secrets_dir / "fixture.json", json.dumps(fixture).encode())
    _write_private(secrets_dir / "artifact.key", secrets.token_bytes(32))
    target_dir, ca_dir, browser_dir = _tls_directories(tmp_path)
    host_probe = _ProbeServer(("0.0.0.0", 0), _HostProbe)
    thread = Thread(target=host_probe.serve_forever, daemon=True)
    thread.start()
    project = "swarmhttps" + uuid4().hex[:8]
    command = ["docker", "compose", "-f", str(COMPOSE), "-p", project]
    env = {
        **os.environ,
        "RUNTIME_SECRET_DIR": str(secrets_dir),
        "RUNTIME_EXCHANGE_DIR": str(exchange_dir),
        "RUNTIME_TARGET_TLS_DIR": str(target_dir),
        "RUNTIME_RELAY_CA_DIR": str(ca_dir),
        "RUNTIME_BROWSER_TLS_DIR": str(browser_dir),
        "RUNTIME_HOST_PROBE_PORT": str(host_probe.server_address[1]),
        "RUNTIME_WORKER_UID": str(os.getuid()),
        "RUNTIME_WORKER_GID": str(os.getgid()),
    }

    def redacted(output: str) -> str:
        for value in fixture.values():
            output = output.replace(value, "[REDACTED FIXTURE PASSWORD]")
        return output

    try:
        rendered = subprocess.run([*command, "config", "--format", "json"],
                                  capture_output=True, text=True, env=env,
                                  check=True, timeout=20)
        services = json.loads(rendered.stdout)["services"]
        assert set(services["worker"]["networks"]) == {"worker_net"}
        assert services["worker"]["user"] == f"{os.getuid()}:{os.getgid()}"
        assert services["worker"]["environment"]["HOME"] == "/tmp/runtime-browser-home"
        assert set(services["target"]["networks"]) == {"target_net"}
        assert set(services["relay"]["networks"]) == {"target_net", "worker_net"}
        assert all("ports" not in item for item in services.values())
        assert services["worker"]["environment"].get("RUNTIME_DATABASE_URL") is None
        assert all("target-tls" not in mount["target"]
                   for mount in services["worker"]["volumes"])
        assert all("browser-tls" not in mount["target"]
                   for mount in services["target"]["volumes"])

        subprocess.run([*command, "up", "-d", "--build", "postgres", "target", "relay"],
                       capture_output=True, text=True, env=env, check=True, timeout=120)
        worker = subprocess.run([*command, "run", "--no-deps", "--rm", "worker"],
                                capture_output=True, text=True, env=env, timeout=120)
        if worker.returncode:
            logs = subprocess.run([*command, "logs", "relay", "target"],
                                  capture_output=True, text=True, env=env, timeout=15)
            pytest.fail(f"HTTPS worker failed:\n{redacted(worker.stdout[-3000:])}\n"
                        f"{redacted(worker.stderr[-3000:])}\nrelay:\n"
                        f"{redacted(logs.stdout[-3000:])}\n"
                        f"{redacted(logs.stderr[-3000:])}")
        markers = [line.split("RUNTIME_ISOLATION_RESULT ", 1)[1]
                   for line in worker.stdout.splitlines()
                   if "RUNTIME_ISOLATION_RESULT " in line]
        assert len(markers) == 1
        result = json.loads(markers[0])
        assert result["fixture_only"] and result["real_browser"] and result["https_browser"]
        assert result["worker_non_root"]
        assert result["https_browser_status"] == "OBSERVED"
        assert result["https_untrusted_ca_denied"]
        assert result["https_direct_browser_denied"]
        assert result["https_proxy_controls"]["forwarded"] == 2
        assert result["https_proxy_controls"]["connect_accepted"] >= 1
        assert result["https_proxy_controls"]["connect_denied"] >= 1
        assert result["https_proxy_controls"]["tunnel_request_denied"] >= 1
        assert all(result["network_checks"].values())
        assert result["artifact_count"] == 7
        assert all(secret not in worker.stdout for secret in fixture.values())
    finally:
        subprocess.run([*command, "down", "--volumes", "--remove-orphans"],
                       capture_output=True, text=True, env=env, timeout=60)
        host_probe.shutdown()
        host_probe.server_close()
        thread.join(timeout=3)
