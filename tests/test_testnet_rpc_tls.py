"""PLAN A-1: TLS termination by the node, with a PEM certificate from config.

The contract (docs/RPC.md section 5): the node may terminate TLS itself by accepting a
certificate and key path from `rpc.json`; a malformed or mismatched pair **refuses to start**
rather than falling back to cleartext. The certificate story is the operator's -- the node
invents none. The other supported deployment is a TLS proxy in front of a loopback node,
which is a documentation responsibility, not something a unit test can prove.

Certificates here are generated per test with `cryptography` (a declared dependency): a
self-signed certificate for 127.0.0.1, trusted by the test client directly.
"""

import datetime
import ipaddress
import json
import os
import ssl

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

import rpc_support
from radix_testnet import node as N


# ------------------------------------------------------------------ certificates


def write_self_signed(directory, name="server", common_name="127.0.0.1"):
    """A self-signed certificate/key pair for 127.0.0.1, as PEM files."""
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime(2026, 1, 1))
        .not_valid_after(datetime.datetime(2030, 1, 1))
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    cert_path = directory / f"{name}.crt"
    key_path = directory / f"{name}.key"
    cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    if os.name != "nt":
        os.chmod(key_path, 0o600)
    return cert_path, key_path


def client_context():
    """A test-only context: the deployment's certificate is self-signed."""
    return ssl._create_unverified_context()


def configure_tls(tmp_path, cert, key):
    rpc_support.write_token_file(tmp_path, rpc_support.TOKEN)
    rpc_support.write_rpc_config(
        tmp_path,
        {
            "token_file": "rpc-token",
            "tls": {"cert_file": cert.name, "key_file": key.name},
        },
    )


@pytest.fixture
def tls_node(tmp_path):
    cert, key = write_self_signed(tmp_path)
    configure_tls(tmp_path, cert, key)
    node = rpc_support.node_in(tmp_path)
    with rpc_support.served(node) as (server, node):
        yield server, node


def get(server, path, *, token=None, context=None):
    return rpc_support.call(
        server, path, token=token, scheme="https", context=context or client_context()
    )


# ------------------------------------------------------------------ a working TLS node


def test_the_node_loads_a_pem_certificate_and_terminates_tls(tls_node):
    server, node = tls_node
    assert node.rpc.tls_enabled is True
    assert server.tls_context is not None
    assert server.tls_context.minimum_version == ssl.TLSVersion.TLSv1_2

    status, body, headers = get(server, "/rpc/v1")
    assert status == 200, body
    assert headers["X-Radix-RPC-Version"] == "1"
    assert body["tls"]["enabled"] is True


def test_an_authenticated_request_works_over_https(tls_node):
    server, _node = tls_node
    status, body, _headers = get(server, "/rpc/v1/status", token=rpc_support.TOKEN)
    assert status == 200, body
    assert body["api"]["tls"]["enabled"] is True
    assert "height" in body


def test_a_cleartext_request_to_a_tls_listener_gets_no_api_reply(tls_node):
    server, node = tls_node
    reply = rpc_support.raw_exchange(
        server,
        rpc_support.raw_head(server, "GET", "/rpc/v1/status"),
        timeout=5.0,
    )
    assert b"200" not in reply[:20], reply[:200]
    assert b"height" not in reply, "a cleartext request was served by the TLS listener"

    # The failed handshake must not have hurt the listener.
    status, body, _headers = get(server, "/rpc/v1", context=client_context())
    assert status == 200, body


def test_the_legacy_surface_is_on_the_same_tls_listener(tls_node):
    """One listener serves both surfaces; TLS is a property of the deployment, not a route."""
    server, _node = tls_node
    status, body, _headers = get(server, "/api/status")
    assert status == 200
    assert "height" in body


# ----------------------------------------------------------------- refusals to start


def load_node(tmp_path):
    return rpc_support.node_in(tmp_path)


def test_a_malformed_certificate_refuses_to_start(tmp_path):
    cert = tmp_path / "server.crt"
    key = tmp_path / "server.key"
    cert.write_text("this is not a certificate\n", encoding="utf-8")
    key.write_text("nor is this a key\n", encoding="utf-8")
    configure_tls(tmp_path, cert, key)

    with pytest.raises(N.StateError) as error:
        load_node(tmp_path)
    message = str(error.value).lower()
    assert "tls" in message or "certificate" in message
    assert "refus" in message or "could not" in message or "cannot" in message


def test_a_mismatched_certificate_and_key_refuse_to_start(tmp_path):
    cert_a, _key_a = write_self_signed(tmp_path, name="a")
    _cert_b, key_b = write_self_signed(tmp_path, name="b")
    configure_tls(tmp_path, cert_a, key_b)

    with pytest.raises(N.StateError):
        load_node(tmp_path)


def test_a_missing_certificate_file_refuses_to_start(tmp_path):
    _cert, key = write_self_signed(tmp_path)
    configure_tls(tmp_path, tmp_path / "not-there.crt", key)
    with pytest.raises(N.StateError):
        load_node(tmp_path)


def test_a_certificate_without_a_key_refuses_to_start(tmp_path):
    cert, _key = write_self_signed(tmp_path)
    rpc_support.write_token_file(tmp_path, rpc_support.TOKEN)
    rpc_support.write_rpc_config(
        tmp_path, {"token_file": "rpc-token", "tls": {"cert_file": cert.name}}
    )
    with pytest.raises(N.StateError):
        load_node(tmp_path)


def test_a_relative_tls_path_is_resolved_against_the_data_dir(tmp_path):
    """The paths in rpc.json are relative to the data directory, so a unit file can be static."""
    cert, key = write_self_signed(tmp_path)
    configure_tls(tmp_path, cert, key)
    node = load_node(tmp_path)
    assert node.rpc.tls.cert_file.name == cert.name
    assert node.rpc.tls.key_file.name == key.name
    assert node.rpc.tls.cert_file.is_absolute()
    assert node.rpc.tls.cert_file.is_file()


# --------------------------------------------------------------------- the default


def test_without_tls_config_the_node_is_cleartext(tmp_path):
    rpc_support.configure_token(tmp_path)
    node = load_node(tmp_path)
    with rpc_support.served(node) as (server, _node):
        assert node.rpc.tls_enabled is False
        assert server.tls_context is None
        status, body, _headers = rpc_support.call(
            server, "/rpc/v1", context=None
        )
        assert status == 200
        assert body["tls"]["enabled"] is False
