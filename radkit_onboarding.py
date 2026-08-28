#!/usr/bin/env python3

# Copyright 2025 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""Interactive onboarding wizard for the Cisco RADKit MCP server.

This is a thin questionary front-end over scripts/enroll_client.py, which holds
all the actual logic and can be driven non-interactively instead:

    uv run scripts/enroll_client.py --help
"""

import sys
from pathlib import Path

import questionary
from rich.console import Console
from rich.panel import Panel

sys.path.insert(0, str(Path(__file__).parent / "scripts"))
import enroll_client  # noqa: E402

console = Console()


def ask(prompt, **kwargs):
    """Ask a question, treating Ctrl-C / Ctrl-D as a cancellation."""
    answer = prompt(**kwargs).ask()
    if answer is None:
        console.print("[bold green]Goodbye![/bold green]")
        sys.exit(0)
    return answer


def upsert_env(path: Path, values: dict) -> None:
    """Set keys in an env file, replacing them in place if already present."""
    lines = path.read_text().splitlines() if path.exists() else []
    for key, value in values.items():
        entry = f"{key}={value}"
        for index, line in enumerate(lines):
            if line.startswith(f"{key}="):
                lines[index] = entry
                break
        else:
            lines.append(entry)
    path.write_text("\n".join(lines) + "\n")


def onboard() -> None:
    identity = ask(questionary.text, message="Cisco RADKit identity (email):").strip()
    if not identity:
        console.print("[red]Identity cannot be empty.[/red]")
        return

    directory = enroll_client.identity_dir(identity)
    enrolled = not enroll_client.missing_certs(directory)
    overwrite_certs = False
    if enrolled:
        console.print(Panel.fit(f"A certificate already exists in [bold]{directory}[/bold]"))
        overwrite_certs = ask(
            questionary.confirm,
            message="Re-enroll and replace it?",
            default=False,
        )

    # Anything already recorded in the .env is a default, not a question.
    env_file = Path(".env")
    existing = enroll_client.read_env_file(env_file)
    stored_password = None if overwrite_certs else enroll_client.env_password(existing)

    gen_env = ask(
        questionary.confirm,
        message=f"Update the {env_file} file?" if env_file.exists() else f"Generate a {env_file} file?",
        default=True,
    )
    serial = ""
    transport = "stdio"
    extra = {}
    if gen_env:
        serial = ask(
            questionary.text,
            message="Cisco RADKit service code (serial):",
            default=existing.get("RADKIT_DEFAULT_SERVICE_SERIAL", ""),
        ).strip()
        transport = ask(
            questionary.select,
            message="MCP transport mode:",
            choices=["stdio", "http", "sse"],
            default=existing.get("MCP_TRANSPORT", "stdio"),
        )
        if transport in ("http", "sse"):
            extra["MCP_HOST"] = ask(
                questionary.text, message="MCP host:",
                default=existing.get("MCP_HOST", "127.0.0.1"),
            )
            extra["MCP_PORT"] = ask(
                questionary.text, message="MCP port:",
                default=existing.get("MCP_PORT", "8000"),
            )

    generate_password = False
    password = None
    if overwrite_certs or not enrolled:
        generate_password = ask(
            questionary.confirm,
            message="Generate a random private key password?",
            default=False,
        )
        if not generate_password:
            password = ask(questionary.password, message="New private key password:")
    elif stored_password:
        console.print("Reusing the private key password stored in .env.")
    else:
        password = ask(questionary.password, message="Private key password:")

    argv = ["--identity", identity, "--no-interactive"]
    if password:
        argv += ["--password", password]
    if generate_password:
        argv.append("--generate-password")
    if overwrite_certs:
        argv.append("--overwrite-certs")
    if gen_env:
        argv += ["--serial", serial]
    else:
        argv.append("--no-gen-env-file")

    args = enroll_client.build_parser().parse_args(argv)
    try:
        env_path = enroll_client.run(args)
    except enroll_client.Abort as exc:
        console.print(f"[red]{exc}[/red]")
        sys.exit(1)

    if env_path is not None:
        upsert_env(env_path, {"MCP_TRANSPORT": transport, **extra})
        console.print(Panel.fit(f"[green]✅ Onboarding complete — {env_path} is ready.[/green]"))
    else:
        console.print(Panel.fit("[green]✅ Onboarding complete.[/green]"))


def main() -> None:
    console.print(Panel.fit("[bold cyan]🚀 Cisco RADKit MCP Server Utility Tool[/bold cyan]", border_style="cyan"))
    onboard()


if __name__ == "__main__":
    main()
