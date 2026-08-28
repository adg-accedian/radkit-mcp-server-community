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

    gen_env = ask(questionary.confirm, message="Generate a .env file?", default=True)
    serial = ""
    transport = "stdio"
    extra = ""
    if gen_env:
        serial = ask(questionary.text, message="Cisco RADKit service code (serial):").strip()
        transport = ask(
            questionary.select,
            message="MCP transport mode:",
            choices=["stdio", "http", "sse"],
            default="stdio",
        )
        if transport in ("http", "sse"):
            host = ask(questionary.text, message="MCP host:", default="127.0.0.1")
            port = ask(questionary.text, message="MCP port:", default="8000")
            extra = f"MCP_HOST={host}\nMCP_PORT={port}\n"

    generate_password = False
    password = None
    if overwrite_certs or not enrolled:
        generate_password = ask(
            questionary.confirm,
            message="Generate a random private key password?",
            default=False,
        )
    if not generate_password:
        password = ask(questionary.password, message="Private key password:")

    argv = ["--identity", identity, "--no-interactive"]
    if password:
        argv += ["--password", password]
    if generate_password:
        argv.append("--generate-password")
    if overwrite_certs:
        argv.append("--overwrite-certs")
    env_path = Path(".env")
    if gen_env:
        argv += ["--serial", serial]
        overwrite = env_path.exists() and ask(
            questionary.confirm,
            message="Replace the existing .env? (otherwise a timestamped copy is written)",
            default=False,
        )
        # Resolve the destination here so the transport settings below land in
        # the same file that enroll_client writes.
        env_path = enroll_client.resolve_env_path(env_path, overwrite)
        argv += ["--env-file", str(env_path)]
        if overwrite:
            argv.append("--overwrite-env")
    else:
        argv.append("--no-gen-env-file")

    if enroll_client.main(argv) != 0:
        sys.exit(1)

    if gen_env:
        with env_path.open("a") as env_file:
            env_file.write(f"\nMCP_TRANSPORT={transport}\n{extra}")
        console.print(Panel.fit(f"[green]✅ Onboarding complete — {env_path} generated.[/green]"))
    else:
        console.print(Panel.fit("[green]✅ Onboarding complete.[/green]"))


def main() -> None:
    console.print(Panel.fit("[bold cyan]🚀 Cisco RADKit MCP Server Utility Tool[/bold cyan]", border_style="cyan"))
    onboard()


if __name__ == "__main__":
    main()
