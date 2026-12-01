"""Command execution abstraction so probes and fixes can be tested without touching the OS."""

from __future__ import annotations

import subprocess
from dataclasses import dataclass
from typing import List, Optional, Protocol


@dataclass
class CommandResult:
    returncode: int
    stdout: str = ""
    stderr: str = ""


class Runner(Protocol):
    def run(self, argv: List[str], timeout: Optional[int] = 120) -> CommandResult:
        ...


class SystemRunner:
    """Runs real commands. Always uses an argv list and never a shell."""

    def run(self, argv: List[str], timeout: Optional[int] = 120) -> CommandResult:
        try:
            proc = subprocess.run(
                argv,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            return CommandResult(proc.returncode, proc.stdout, proc.stderr)
        except FileNotFoundError as exc:
            return CommandResult(127, "", str(exc))
        except subprocess.TimeoutExpired:
            return CommandResult(124, "", "command timed out")
