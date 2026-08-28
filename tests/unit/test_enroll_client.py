"""Unit tests for scripts/enroll_client.py (no RADKit or network required)."""

import base64
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parents[2] / "scripts"))
import enroll_client  # noqa: E402


@pytest.fixture
def certs(tmp_path, monkeypatch):
    """A fake enrolled identity directory under a temporary HOME."""
    monkeypatch.setattr(Path, "home", staticmethod(lambda: tmp_path))
    directory = enroll_client.identity_dir("user@cisco.com")
    directory.mkdir(parents=True)
    for name in enroll_client.CERT_FILES.values():
        (directory / name).write_bytes(f"-----{name}-----".encode())
    return directory


def env_siblings(directory):
    """Names of env files in `directory`, ignoring the fake HOME beside them."""
    return sorted(p.name for p in directory.iterdir() if p.name.startswith("out.env"))


def parse_env(text):
    return dict(
        line.split("=", 1)
        for line in text.splitlines()
        if line and not line.startswith("#")
    )


def test_missing_certs_lists_absent_files(tmp_path):
    assert sorted(enroll_client.missing_certs(tmp_path)) == sorted(enroll_client.CERT_FILES.values())


def test_render_env_embeds_certs(certs):
    env = parse_env(enroll_client.render_env("user@cisco.com", "abcd-1234-efgh", "s3cret", certs, embed_certs=True))
    assert env["RADKIT_IDENTITY"] == "user@cisco.com"
    assert env["RADKIT_DEFAULT_SERVICE_SERIAL"] == "abcd-1234-efgh"
    assert base64.b64decode(env["RADKIT_KEY_PASSWORD_B64"]) == b"s3cret"
    assert base64.b64decode(env["RADKIT_CERT_B64"]) == b"-----certificate.pem-----"
    assert base64.b64decode(env["RADKIT_CA_B64"]) == b"-----chain.pem-----"


def test_render_env_without_embedded_certs(certs):
    env = parse_env(enroll_client.render_env("user@cisco.com", "abcd-1234-efgh", "s3cret", certs, embed_certs=False))
    assert "RADKIT_CERT_B64" not in env
    assert env["RADKIT_KEY_PASSWORD_B64"]


def test_write_env_sets_owner_only_permissions(tmp_path):
    target = tmp_path / ".env"
    enroll_client.write_env(target, "new")
    assert target.read_text() == "new"
    assert target.stat().st_mode & 0o777 == 0o600


def test_resolve_env_path_timestamps_around_existing_file(tmp_path):
    target = tmp_path / ".env"
    assert enroll_client.resolve_env_path(target, overwrite=False) == target

    target.write_text("existing")
    fallback = enroll_client.resolve_env_path(target, overwrite=False)
    assert fallback != target
    assert re.fullmatch(r"\.env_\d{4}-\d{2}-\d{2}T\d{6}", fallback.name)
    assert fallback.parent == target.parent
    assert enroll_client.resolve_env_path(target, overwrite=True) == target


def test_existing_certs_skip_enrollment_and_build_env(certs, tmp_path, monkeypatch):
    """The common re-run case: certificate already on disk, only build the .env."""
    monkeypatch.setattr(enroll_client, "enroll", lambda *a, **k: pytest.fail("must not re-enroll"))
    monkeypatch.setattr(enroll_client, "verify_certs", lambda *a, **k: None)
    env_file = tmp_path / "out.env"

    rc = enroll_client.main([
        "--identity", "user@cisco.com", "--serial", "abcd-1234-efgh",
        "--password", "s3cret", "--env-file", str(env_file), "--no-interactive",
    ])

    assert rc == 0
    assert parse_env(env_file.read_text())["RADKIT_DEFAULT_SERVICE_SERIAL"] == "abcd-1234-efgh"


def test_generate_password_rejected_for_existing_certs(certs, tmp_path):
    rc = enroll_client.main([
        "--identity", "user@cisco.com", "--serial", "abcd-1234-efgh",
        "--generate-password", "--env-file", str(tmp_path / "out.env"), "--no-interactive",
    ])
    assert rc == 1


def test_no_interactive_without_password_fails(certs, tmp_path, monkeypatch):
    monkeypatch.delenv("RADKIT_KEY_PASSWORD", raising=False)
    rc = enroll_client.main([
        "--identity", "user@cisco.com", "--serial", "abcd-1234-efgh",
        "--env-file", str(tmp_path / "out.env"), "--no-interactive",
    ])
    assert rc == 1


def test_enrollment_invoked_when_certs_absent(tmp_path, monkeypatch):
    monkeypatch.setattr(Path, "home", staticmethod(lambda: tmp_path))
    calls = []

    def fake_enroll(identity, password, overwrite):
        calls.append((identity, password, overwrite))
        directory = enroll_client.identity_dir(identity)
        directory.mkdir(parents=True, exist_ok=True)
        for name in enroll_client.CERT_FILES.values():
            (directory / name).write_bytes(b"x")

    monkeypatch.setattr(enroll_client, "enroll", fake_enroll)
    env_file = tmp_path / "out.env"

    rc = enroll_client.main([
        "--identity", "new@cisco.com", "--serial", "abcd-1234-efgh",
        "--password", "pw", "--env-file", str(env_file), "--no-interactive",
    ])

    assert rc == 0
    assert calls == [("new@cisco.com", "pw", False)]


def test_generated_password_printed_when_no_env_file(certs, capsys, monkeypatch):
    monkeypatch.setattr(enroll_client, "enroll", lambda *a, **k: None)

    rc = enroll_client.main([
        "--identity", "user@cisco.com", "--generate-password",
        "--overwrite-certs", "--no-gen-env-file", "--no-interactive",
    ])

    assert rc == 0
    assert "Generated private key password:" in capsys.readouterr().out


def test_stale_env_is_preserved_and_new_one_timestamped(certs, tmp_path, monkeypatch):
    monkeypatch.setattr(enroll_client, "verify_certs", lambda *a, **k: None)
    env_file = tmp_path / "out.env"
    env_file.write_text("RADKIT_DEFAULT_SERVICE_SERIAL=stale-serial\n")

    rc = enroll_client.main([
        "--identity", "user@cisco.com", "--serial", "abcd-1234-efgh",
        "--password", "s3cret", "--env-file", str(env_file), "--no-interactive",
    ])

    assert rc == 0
    assert env_file.read_text() == "RADKIT_DEFAULT_SERVICE_SERIAL=stale-serial\n"
    written = [p for p in tmp_path.iterdir() if p.name.startswith("out.env_")]
    assert len(written) == 1
    assert parse_env(written[0].read_text())["RADKIT_IDENTITY"] == "user@cisco.com"


# --------------------------------------------------------------------------
# reusing an up-to-date .env
# --------------------------------------------------------------------------

def test_up_to_date_env_is_left_untouched(certs, tmp_path, monkeypatch):
    monkeypatch.setattr(enroll_client, "verify_certs", lambda *a, **k: None)
    monkeypatch.setattr(enroll_client, "enroll", lambda *a, **k: pytest.fail("must not re-enroll"))
    env_file = tmp_path / "out.env"
    argv = [
        "--identity", "user@cisco.com", "--serial", "abcd-1234-efgh",
        "--password", "s3cret", "--env-file", str(env_file), "--no-interactive",
    ]
    assert enroll_client.main(argv) == 0
    before = env_file.read_bytes()

    # Second run with the same inputs must be a no-op.
    assert enroll_client.main(argv) == 0
    assert env_file.read_bytes() == before
    assert env_siblings(tmp_path) == ["out.env"]


def test_password_is_recovered_from_the_env_file(certs, tmp_path):
    """No --password: the one stored in the .env must be reused, not prompted for."""
    write_identity(certs, "s3cret")
    env_file = tmp_path / "out.env"
    env_file.write_text(enroll_client.render_env(
        "user@cisco.com", "abcd-1234-efgh", "s3cret", certs, embed_certs=True
    ))

    rc = enroll_client.main([
        "--identity", "user@cisco.com", "--env-file", str(env_file), "--no-interactive",
    ])

    assert rc == 0
    assert env_siblings(tmp_path) == ["out.env"]


def test_serial_is_recovered_from_the_env_file(certs, tmp_path, monkeypatch):
    monkeypatch.setattr(enroll_client, "verify_certs", lambda *a, **k: None)
    env_file = tmp_path / "out.env"
    env_file.write_text(enroll_client.render_env(
        "user@cisco.com", "abcd-1234-efgh", "s3cret", certs, embed_certs=True
    ))

    args = enroll_client.build_parser().parse_args([
        "--identity", "user@cisco.com", "--env-file", str(env_file), "--no-interactive",
    ])
    assert enroll_client.run(args) == env_file
    assert parse_env(env_file.read_text())["RADKIT_DEFAULT_SERVICE_SERIAL"] == "abcd-1234-efgh"


def test_stored_password_is_not_reused_for_a_fresh_enrollment(certs, tmp_path, monkeypatch):
    """--overwrite-certs must not silently inherit the old password."""
    monkeypatch.setattr(enroll_client, "enroll", lambda *a, **k: None)
    env_file = tmp_path / "out.env"
    env_file.write_text(enroll_client.render_env(
        "user@cisco.com", "abcd-1234-efgh", "s3cret", certs, embed_certs=True
    ))

    rc = enroll_client.main([
        "--identity", "user@cisco.com", "--overwrite-certs",
        "--env-file", str(env_file), "--no-interactive",
    ])
    assert rc == 1


def test_env_is_current_ignores_unmanaged_keys(certs):
    rendered = enroll_client.render_env("user@cisco.com", "abcd-1234-efgh", "s3cret", certs, embed_certs=False)
    existing = enroll_client.parse_env(rendered)
    existing["MCP_TRANSPORT"] = "stdio"
    assert enroll_client.env_is_current(existing, rendered)

    existing["RADKIT_DEFAULT_SERVICE_SERIAL"] = "other"
    assert not enroll_client.env_is_current(existing, rendered)
    assert not enroll_client.env_is_current({}, rendered)


def test_env_password_roundtrip_and_tolerance():
    env = enroll_client.parse_env("RADKIT_KEY_PASSWORD_B64=" + base64.b64encode(b"pw").decode())
    assert enroll_client.env_password(env) == "pw"
    assert enroll_client.env_password({}) is None
    assert enroll_client.env_password({"RADKIT_KEY_PASSWORD_B64": "not base64!"}) is None


# --------------------------------------------------------------------------
# verify_certs
# --------------------------------------------------------------------------

def write_identity(directory, password, *, not_after_days=30):
    """Write a real self-signed cert + encrypted key so verify_certs can parse them."""
    x509 = pytest.importorskip("cryptography.x509")
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, "user@cisco.com")])
    now = datetime.now(timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=not_after_days))
        .sign(key, hashes.SHA256())
    )
    (directory / enroll_client.CERT_FILES["cert"]).write_bytes(
        certificate.public_bytes(serialization.Encoding.PEM)
    )
    (directory / enroll_client.CERT_FILES["key"]).write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(password.encode()),
        )
    )


def test_verify_certs_accepts_a_valid_identity(certs):
    write_identity(certs, "s3cret")
    enroll_client.verify_certs(certs, "s3cret")


def test_verify_certs_rejects_wrong_password(certs):
    write_identity(certs, "s3cret")
    with pytest.raises(enroll_client.Abort, match="--overwrite-certs"):
        enroll_client.verify_certs(certs, "wrong")


def test_verify_certs_rejects_expired_certificate(certs):
    write_identity(certs, "s3cret", not_after_days=-1)
    with pytest.raises(enroll_client.Abort, match="expired"):
        enroll_client.verify_certs(certs, "s3cret")


def test_verify_certs_rejects_unparseable_certificate(certs):
    write_identity(certs, "s3cret")
    (certs / enroll_client.CERT_FILES["cert"]).write_bytes(b"not a certificate")
    with pytest.raises(enroll_client.Abort, match="Cannot parse"):
        enroll_client.verify_certs(certs, "s3cret")


def test_invalid_existing_certs_abort_the_run(certs, tmp_path):
    write_identity(certs, "s3cret", not_after_days=-1)
    rc = enroll_client.main([
        "--identity", "user@cisco.com", "--serial", "abcd-1234-efgh",
        "--password", "s3cret", "--env-file", str(tmp_path / "out.env"), "--no-interactive",
    ])
    assert rc == 1
    assert not (tmp_path / "out.env").exists()
