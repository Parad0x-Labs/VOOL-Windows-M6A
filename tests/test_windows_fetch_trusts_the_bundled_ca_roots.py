"""On Windows every fetch through the one outbound door also trusts the CA bundle shipped with VOOL.

R21 (0.7.5 acceptance, Steve): "read https://example.com" failed with CERTIFICATE_VERIFY_FAILED.
Python's default context on Windows trusts only the roots Windows has already cached; Windows adds
a root it ships to that cache on demand, when a Windows program first needs it, and OpenSSL never
asks. example.com chains to "SSL.com TLS ECC Root CA 2022", which Steve had not cached, so every
read failed while Edge opened the page. The updater already loads certifi for this reason
(core/updater/download.py `_release_tls_context`); the door did not.

Each row runs a real TLS server on loopback with a certificate from a throwaway CA, and stands that
CA in for the shipped bundle (`certifi.where`). The machine's own roots do not hold it, exactly like
an uncached root. Nothing leaves the machine.
"""
from __future__ import annotations

import datetime
import http.server
import ipaddress
import ssl
import threading
import urllib.error
import urllib.request
from collections.abc import Iterator
from pathlib import Path

import certifi
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from core import remote_fetch_policy as rfp
from core import windows_write_gate


def _name(common_name: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def _ca(tmp: Path, label: str) -> tuple[ec.EllipticCurvePrivateKey, x509.Certificate, Path]:
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(_name(f"R21 test root {label}"))
        .issuer_name(_name(f"R21 test root {label}"))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=2))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    pem = tmp / f"bundle-{label}.pem"
    pem.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return key, cert, pem


def _server_files(tmp: Path, ca_key, ca_cert, dns_name: str) -> tuple[Path, Path]:
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(_name(dns_name))
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(dns_name), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
            critical=False,
        )
        .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    cert_path, key_path = tmp / f"server-{dns_name}.pem", tmp / f"server-{dns_name}.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    return cert_path, key_path


class _Ok(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        body = b"r21 ok"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args) -> None:
        return


def _serve(cert_path: Path, key_path: Path) -> tuple[http.server.HTTPServer, int]:
    server = http.server.HTTPServer(("127.0.0.1", 0), _Ok)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(cert_path), str(key_path))
    server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, server.server_address[1]


@pytest.fixture()
def uncached_root(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[dict]:
    """A site on loopback whose root is in the shipped bundle and not in the machine's roots."""
    for name in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("NO_PROXY", "*")
    ca_key, ca_cert, bundle = _ca(tmp_path, "shipped")
    server, port = _serve(*_server_files(tmp_path, ca_key, ca_cert, "localhost"))
    monkeypatch.setattr(certifi, "where", lambda: str(bundle))
    _reset_context()
    yield {"url": f"https://localhost:{port}/", "tmp": tmp_path}
    server.shutdown()
    _reset_context()


def _reset_context() -> None:
    reset = getattr(rfp, "reset_windows_fetch_tls_context_for_test", None)
    if reset is not None:
        reset()


def _windows(monkeypatch: pytest.MonkeyPatch, on: bool) -> None:
    monkeypatch.setattr(windows_write_gate, "_IS_WINDOWS", on)


def _read(url: str, **kwargs) -> bytes:
    with rfp.remote_fetch_policy_scope({}):
        with rfp.open_remote(urllib.request.Request(url), timeout=10, **kwargs) as response:
            return response.read()


def _verify_failed(exc: BaseException) -> bool:
    reason = getattr(exc, "reason", exc)
    return isinstance(reason, ssl.SSLCertVerificationError) or "CERTIFICATE_VERIFY_FAILED" in str(exc)


def test_control_off_windows_the_root_is_not_trusted(uncached_root: dict, monkeypatch: pytest.MonkeyPatch) -> None:
    # The same failure Steve saw, and proof the machine's own roots do not hold the test root.
    _windows(monkeypatch, False)
    with pytest.raises(urllib.error.URLError) as raised:
        _read(uncached_root["url"])
    assert _verify_failed(raised.value)


def test_on_windows_a_plain_read_trusts_the_shipped_bundle(uncached_root: dict, monkeypatch: pytest.MonkeyPatch) -> None:
    _windows(monkeypatch, True)
    assert _read(uncached_root["url"]) == b"r21 ok"


def test_on_windows_a_pinned_read_trusts_the_shipped_bundle(uncached_root: dict, monkeypatch: pytest.MonkeyPatch) -> None:
    # The research and remote-device lane: pinned addresses, redirects refused, no proxy.
    _windows(monkeypatch, True)
    assert _read(uncached_root["url"], redirect_policy="refuse", pinned_addresses=("127.0.0.1",)) == b"r21 ok"


def test_on_windows_a_redirect_refusing_read_trusts_the_shipped_bundle(uncached_root: dict, monkeypatch: pytest.MonkeyPatch) -> None:
    # The origin-checked lane (wallet confinement shape): redirects refused, nothing pinned.
    _windows(monkeypatch, True)
    assert _read(uncached_root["url"], redirect_policy="refuse") == b"r21 ok"


def test_on_windows_a_keyed_no_proxy_read_trusts_the_shipped_bundle(uncached_root: dict, monkeypatch: pytest.MonkeyPatch) -> None:
    _windows(monkeypatch, True)
    assert _read(uncached_root["url"], no_proxy=True) == b"r21 ok"


def test_on_windows_a_root_neither_source_trusts_still_fails(uncached_root: dict, monkeypatch: pytest.MonkeyPatch) -> None:
    # Verification stays on: a certificate from a CA in neither the bundle nor the machine's roots.
    _windows(monkeypatch, True)
    stranger_key, stranger_cert, _unused = _ca(uncached_root["tmp"], "stranger")
    server, port = _serve(*_server_files(uncached_root["tmp"], stranger_key, stranger_cert, "localhost"))
    try:
        with pytest.raises(urllib.error.URLError) as raised:
            _read(f"https://localhost:{port}/")
        assert _verify_failed(raised.value)
    finally:
        server.shutdown()


def test_on_windows_the_hostname_is_still_checked(uncached_root: dict, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    # A certificate the bundle vouches for, but for another name, is refused.
    _windows(monkeypatch, True)
    ca_key, ca_cert, bundle = _ca(tmp_path, "named")
    monkeypatch.setattr(certifi, "where", lambda: str(bundle))
    _reset_context()
    server, port = _serve(*_server_files(tmp_path, ca_key, ca_cert, "not-this-host.test"))
    try:
        with pytest.raises(urllib.error.URLError) as raised:
            _read(f"https://localhost:{port}/")
        assert _verify_failed(raised.value)
    finally:
        server.shutdown()


def test_the_windows_context_keeps_verification_required(monkeypatch: pytest.MonkeyPatch) -> None:
    _windows(monkeypatch, True)
    rfp.reset_windows_fetch_tls_context_for_test()
    context = rfp._windows_fetch_tls_context()
    assert context is not None
    assert context.verify_mode == ssl.CERT_REQUIRED
    assert context.check_hostname is True
    rfp.reset_windows_fetch_tls_context_for_test()


def test_off_windows_no_context_is_made(monkeypatch: pytest.MonkeyPatch) -> None:
    _windows(monkeypatch, False)
    rfp.reset_windows_fetch_tls_context_for_test()
    assert rfp._windows_fetch_tls_context() is None
