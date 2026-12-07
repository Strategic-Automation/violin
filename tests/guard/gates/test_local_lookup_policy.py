"""Regression tests for host-local read-only index lookups (e.g. ``searchsploit``).

The native runtime's foreground heuristic can refuse a short-lived, host-local
lookup whose arguments merely resemble a server/watch command (``searchsploit
fastapi``, ``searchsploit "http server"``). That classifier lives outside this
repository. These tests pin the guard-side contract: the raw-terminal policy must
admit the read-only lookup itself, and must keep blocking every target-touching
form so no target-touching admission rule is weakened.
"""

from __future__ import annotations

import pytest

from plugins.violin_guard.gates.terminal_policy import block_terminal_command

# Inert lookup terms whose text contains the words the native heuristic keys on.
# None of these resolve to a host literal, a URL, or a network path.
ADMITTED_HOST_LOCAL_LOOKUPS = [
    "searchsploit fastapi",
    "searchsploit uvicorn caddy",
    'searchsploit "http server"',
    "searchsploit watch",
    "searchsploit --nmap",
    "searchsploit -w",
    "searchsploit apache 2.4.49",
]

# Target-touching forms must never be admitted by the read-only lookup path.
BLOCKED_TARGET_TOUCHING = [
    "searchsploit 10.0.0.5",
    "searchsploit example.com",
    "searchsploit http://10.0.0.5/",
    "searchsploit --exclude=/dev/tcp/10.0.0.5/80",
]


@pytest.mark.parametrize("command", ADMITTED_HOST_LOCAL_LOOKUPS)
def test_read_only_host_local_index_lookup_is_admitted(command: str) -> None:
    assert block_terminal_command(command) is None


@pytest.mark.parametrize("command", BLOCKED_TARGET_TOUCHING)
def test_target_touching_lookup_remains_blocked(command: str) -> None:
    message = block_terminal_command(command)
    assert message is not None
    assert "BLOCKED by Violin" in message


def test_target_literal_rule_is_not_weakened_for_read_only_lookups() -> None:
    """A read-only tool name must not exempt its arguments from the literal check."""
    assert block_terminal_command("searchsploit 192.168.0.10") is not None
    # The same literal via a shell variable still taints a non-local command.
    assert block_terminal_command('q=192.168.0.10; searchsploit "$q"') is not None
