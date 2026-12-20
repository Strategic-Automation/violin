"""Shared result base classes for the Violin Guard core library."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class GuardResult:
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    infos: list[str] = field(default_factory=list)
    hints: list[str] = field(default_factory=list)
    error_codes: list[str] = field(default_factory=list)

    def add_error(self, msg: str, *, code: str | None = None) -> None:
        self.errors.append(msg)
        if code and code not in self.error_codes:
            self.error_codes.append(code)

    def add_warning(self, msg: str) -> None:
        self.warnings.append(msg)

    def add_info(self, msg: str) -> None:
        self.infos.append(msg)

    def add_hint(self, msg: str) -> None:
        self.hints.append(msg)

    def exit_code(self) -> int:
        if self.errors:
            return 1
        if self.warnings:
            return 2
        return 0

    def print(self) -> None:
        for error in self.errors:
            print(f"BLOCK: {error}")
        for warning in self.warnings:
            print(f"REVIEW: {warning}")
        for info in self.infos:
            print(f"OK: {info}")
