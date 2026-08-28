#!/usr/bin/env python3

# Copyright 2025 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""
Enroll a RADKit client and build the MCP server's .env file.

This is the single onboarding entrypoint. It does two things, either of which
can be skipped:

1. Enrollment: authenticate via SSO and mint a client certificate into
   ~/.radkit/identities/<domain>/<identity>/. When a certificate is already
   present it is verified (not expired, password decrypts the key) and reused;
   pass --overwrite-certs to enroll afresh.
2. Environment file: write RADKIT_* settings (by default with the certificate
   material embedded as base64, so the file is self-contained and portable to
   a container). An existing file is read back first, so the serial and
   password it holds are reused rather than asked for again; if it is already
   correct it is left untouched, and otherwise the new one is written beside
   it as e.g. `.env_2026-08-28T142530` unless --overwrite-env is given.
   Skipped entirely with --no-gen-env-file.

Fully non-interactive use:

    scripts/enroll_client.py --no-interactive \\
        --identity user@cisco.com --serial tkj9-0881-7p1j --password "$PW"

Note that --no-interactive suppresses terminal prompts only. Enrollment itself
still needs a one-off browser SSO, which RADKit performs out-of-band: the login
URL can be opened on any machine.
"""

from __future__ import annotations

import argparse
import base64
import os
import secrets
import sys
from datetime import datetime, timezone
from getpass import getpass
from pathlib import Path

DOMAIN = "prod.radkit-cloud.cisco.com"
CERT_FILES = {
    "cert": "certificate.pem",
    "key": "private_key_encrypted.pem",
    "ca": "chain.pem",
}
GENERATED_PASSWORD_BYTES = 24


class Abort(Exception):
    """Fatal, already-explained error."""


# --------------------------------------------------------------------------
# certificates
# --------------------------------------------------------------------------

def identity_dir(identity: str, domain: str = DOMAIN) -> Path:
    return Path.home() / ".radkit" / "identities" / domain / identity


def missing_certs(directory: Path) -> list[str]:
    return [name for name in CERT_FILES.values() if not (directory / name).exists()]


def verify_certs(directory: Path, password: str) -> None:
    """Check that a certificate we are about to reuse is actually usable.

    Verifies that the certificate parses and has not expired, and that the
    password decrypts the private key. Getting either wrong is the classic
    failure of the old two-script flow: the .env looks fine and the server
    fails to start much later. Silently skipped if `cryptography` is
    unavailable.
    """
    try:
        from cryptography.hazmat.primitives.serialization import load_pem_private_key
        from cryptography.x509 import load_pem_x509_certificate
    except ImportError:  # pragma: no cover - cryptography ships with radkit
        return

    reenroll = "\nRe-run with --overwrite-certs to enroll again."

    cert_path = directory / CERT_FILES["cert"]
    try:
        certificate = load_pem_x509_certificate(cert_path.read_bytes())
    except Exception as exc:
        raise Abort(f"Cannot parse {cert_path}: {exc}{reenroll}") from exc

    now = datetime.now(timezone.utc)
    if certificate.not_valid_after_utc < now:
        raise Abort(
            f"The certificate in {cert_path} expired on "
            f"{certificate.not_valid_after_utc:%Y-%m-%d %H:%M UTC}.{reenroll}"
        )
    if certificate.not_valid_before_utc > now:
        raise Abort(
            f"The certificate in {cert_path} is not valid until "
            f"{certificate.not_valid_before_utc:%Y-%m-%d %H:%M UTC}.{reenroll}"
        )

    key_path = directory / CERT_FILES["key"]
    try:
        load_pem_private_key(key_path.read_bytes(), password=password.encode())
    except Exception as exc:
        raise Abort(
            f"The supplied password does not decrypt {key_path}: {exc}{reenroll}"
        ) from exc

    print(f"Existing certificate is valid until {certificate.not_valid_after_utc:%Y-%m-%d %H:%M UTC}.")


def enroll(identity: str, password: str, overwrite: bool) -> None:
    try:
        from radkit_client.sync import Client
    except ImportError as exc:
        raise Abort(
            "radkit_client is not installed. Run this script from the project "
            "virtualenv, e.g. `uv run scripts/enroll_client.py`."
        ) from exc

    print(f"Authenticating via SSO as {identity} (a browser login is required)...")
    with Client.create() as client:
        client.sso_login(identity)
        print("SSO authentication successful; enrolling client...")
        client.enroll_client(
            private_key_password=password,
            overwrite_certificate=overwrite,
            description="radkit-mcp-server",
        )
    print(f"Certificate written to {identity_dir(identity)}")


# --------------------------------------------------------------------------
# environment file
# --------------------------------------------------------------------------

def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def render_env(identity: str, serial: str, password: str, directory: Path, embed_certs: bool) -> str:
    lines = [
        "# RADKit MCP Server configuration",
        "# Generated by scripts/enroll_client.py -- contains credentials, do not commit.",
        "",
        f"RADKIT_IDENTITY={identity}",
        f"RADKIT_DEFAULT_SERVICE_SERIAL={serial}",
        f"RADKIT_KEY_PASSWORD_B64={b64(password.encode())}",
    ]
    if embed_certs:
        lines += [
            "",
            "# Certificate material, embedded so this file is self-contained.",
            f"RADKIT_CERT_B64={b64((directory / CERT_FILES['cert']).read_bytes())}",
            f"RADKIT_KEY_B64={b64((directory / CERT_FILES['key']).read_bytes())}",
            f"RADKIT_CA_B64={b64((directory / CERT_FILES['ca']).read_bytes())}",
        ]
    else:
        lines += [
            "",
            f"# Certificates are read from {directory}",
        ]
    return "\n".join(lines) + "\n"


def parse_env(text: str) -> dict[str, str]:
    return dict(
        line.split("=", 1)
        for line in text.splitlines()
        if "=" in line and not line.lstrip().startswith("#")
    )


def read_env_file(path: Path) -> dict[str, str]:
    return parse_env(path.read_text()) if path.exists() else {}


def env_password(env: dict[str, str]) -> str | None:
    """Recover the private key password we previously wrote to an env file."""
    encoded = env.get("RADKIT_KEY_PASSWORD_B64")
    if not encoded:
        return None
    try:
        return base64.b64decode(encoded, validate=True).decode()
    except Exception:
        return None


def env_is_current(existing: dict[str, str], rendered: str) -> bool:
    """True if every setting we manage already has the right value on disk.

    Compared key by key rather than as whole text, so hand-added settings such
    as MCP_TRANSPORT do not count as a difference.
    """
    return bool(existing) and all(
        existing.get(key) == value for key, value in parse_env(rendered).items()
    )


def resolve_env_path(path: Path, overwrite: bool) -> Path:
    """Pick where to write, side-stepping an existing file unless told otherwise.

    Rather than refusing to run, an existing file is left alone and the new one
    is timestamped alongside it, e.g. `.env_2026-08-28T142530`.
    """
    if overwrite or not path.exists():
        return path
    stamp = datetime.now().strftime("%Y-%m-%dT%H%M%S")
    return path.with_name(f"{path.name}_{stamp}")


def write_env(path: Path, content: str) -> None:
    path.write_text(content)
    path.chmod(0o600)
    print(f"Wrote {path} (mode 0600)")


# --------------------------------------------------------------------------
# input resolution
# --------------------------------------------------------------------------

def resolve_value(value: str | None, env_var: str, prompt: str, interactive: bool, what: str) -> str:
    value = value or os.getenv(env_var)
    if not value and interactive:
        value = input(prompt).strip()
    if not value:
        raise Abort(f"{what} is required (pass the flag or set {env_var}).")
    return value


def resolve_password(args: argparse.Namespace, confirm: bool, fallback: str | None = None) -> str:
    if args.password:
        return args.password
    if args.generate_password:
        return secrets.token_urlsafe(GENERATED_PASSWORD_BYTES)
    if os.getenv("RADKIT_KEY_PASSWORD"):
        return os.environ["RADKIT_KEY_PASSWORD"]
    if fallback:
        return fallback
    if not args.interactive:
        raise Abort(
            "A private key password is required: pass --password, "
            "--generate-password, or set RADKIT_KEY_PASSWORD."
        )
    password = getpass("Private key password: ")
    if not password:
        raise Abort("Password cannot be empty.")
    if confirm and password != getpass("Confirm password: "):
        raise Abort("Passwords do not match.")
    return password


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="enroll_client.py",
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--identity", help="RADKit identity, i.e. your Cisco email address.")
    parser.add_argument("--serial", help="Default RADKit service serial, e.g. tkj9-0881-7p1j.")
    parser.add_argument("--password", help="Private key password. Prefer RADKIT_KEY_PASSWORD to keep it out of the shell history.")
    parser.add_argument("--generate-password", action="store_true", help="Generate a random private key password instead of asking for one.")
    parser.add_argument("--overwrite-certs", action="store_true", help="Re-enroll and replace an existing certificate instead of verifying and reusing it.")
    parser.add_argument("--overwrite-env", action="store_true", help="Replace an existing environment file instead of writing a timestamped one alongside it.")
    parser.add_argument("--env-file", default=".env", type=Path, help="Environment file to write (default: %(default)s).")
    parser.add_argument("--gen-env-file", action=argparse.BooleanOptionalAction, default=True, help="Write the environment file (default: enabled).")
    parser.add_argument("--embed-certs", action=argparse.BooleanOptionalAction, default=True, help="Embed base64 certificate material in the environment file (default: enabled).")
    parser.add_argument("--interactive", action=argparse.BooleanOptionalAction, default=sys.stdin.isatty(), help="Prompt for missing values (default: enabled on a TTY).")
    return parser


def run(args: argparse.Namespace) -> Path | None:
    """Enroll and/or write the env file. Returns the env file in effect, if any."""
    if args.password and args.generate_password:
        raise Abort("--password and --generate-password are mutually exclusive.")

    identity = resolve_value(args.identity, "RADKIT_IDENTITY", "RADKit identity (email): ", args.interactive, "Identity")
    directory = identity_dir(identity)
    already_enrolled = not missing_certs(directory)
    do_enroll = args.overwrite_certs or not already_enrolled

    if already_enrolled and not args.overwrite_certs:
        print(f"Certificate already present in {directory}; skipping enrollment "
              "(pass --overwrite-certs to re-enroll).")
        if args.generate_password:
            raise Abort(
                "--generate-password cannot be used with an existing certificate: "
                "the password must match the key already on disk. "
                "Add --overwrite-certs to enroll afresh."
            )

    # An env file we wrote earlier already carries the serial and the private
    # key password, so reuse them rather than asking again. Resolve all input
    # before the slow SSO round-trip, so anything missing is reported without
    # first sitting through a browser login.
    existing_env = read_env_file(args.env_file) if args.gen_env_file else {}
    serial = ""
    if args.gen_env_file:
        serial = resolve_value(
            args.serial or existing_env.get("RADKIT_DEFAULT_SERVICE_SERIAL"),
            "RADKIT_DEFAULT_SERVICE_SERIAL",
            "Default service serial: ",
            args.interactive,
            "Service serial",
        )

    # Only reuse the stored password for a certificate we are keeping; a fresh
    # enrollment should not silently inherit the old one.
    password = resolve_password(
        args,
        confirm=do_enroll,
        fallback=None if do_enroll else env_password(existing_env),
    )

    if do_enroll:
        enroll(identity, password, overwrite=args.overwrite_certs)
        still_missing = missing_certs(directory)
        if still_missing:
            raise Abort(f"Enrollment reported success but {directory} is missing: {', '.join(still_missing)}")
    else:
        verify_certs(directory, password)

    env_path = None
    if args.gen_env_file:
        content = render_env(identity, serial, password, directory, args.embed_certs)
        env_path = args.env_file
        if env_is_current(existing_env, content):
            print(f"{env_path} is already up to date; leaving it unchanged.")
        else:
            env_path = resolve_env_path(args.env_file, args.overwrite_env)
            if env_path != args.env_file:
                print(f"{args.env_file} exists and is out of date; writing {env_path} "
                      "instead (pass --overwrite-env to replace it).")
            write_env(env_path, content)
    elif args.generate_password:
        # Nowhere else for it to go, and it is needed to unlock the key.
        print(f"\nGenerated private key password: {password}\nStore it now; it is not written anywhere.")

    print("\nDone. Start the server with: uv run radkit-mcp-server")
    return env_path


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        run(args)
    except Abort as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nCancelled.", file=sys.stderr)
        return 130
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
