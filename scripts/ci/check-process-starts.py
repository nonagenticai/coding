#!/usr/bin/env python3
"""Refuse direct process starts outside the single environment-scrubbing helper.

Every production `Command::new` / `std::process::Command::new` /
`tokio::process::Command::new` must go through `crate::runner::child_env`, which clears the
environment and applies an explicit allowlist. Tests (including `#[cfg(test)]` blocks) and the
build script are reviewed exceptions; see REVIEWED below. Run with `--self-test` to prove the
guard rejects a synthetic direct spawn.
"""

from __future__ import annotations

import re
import sys
import tempfile
from pathlib import Path

HELPER = "src/runner/child_env.rs"
REVIEWED = {
    "build.rs": "build script cannot depend on the library crate; fixed git stamp commands only",
}
SPAWN = re.compile(r"(?:(?:std|tokio)::process::)?Command::new\s*\(")
CFG_TEST = re.compile(r"#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]")


def blank(out: list[str], start: int, end: int) -> None:
    for index in range(start, min(end, len(out))):
        if out[index] != "\n":
            out[index] = " "


def mask(text: str) -> str:
    """Replace comments and string/char literals with spaces, preserving offsets and newlines."""
    out = list(text)
    index = 0
    length = len(text)
    while index < length:
        char = text[index]
        if char == "/" and index + 1 < length and text[index + 1] == "/":
            end = text.find("\n", index)
            end = length if end == -1 else end
            blank(out, index, end)
            index = end
            continue
        if char == "/" and index + 1 < length and text[index + 1] == "*":
            end = text.find("*/", index + 2)
            end = length if end == -1 else end + 2
            blank(out, index, end)
            index = end
            continue
        if char in "bcr" and index + 1 < length and text[index + 1] in '#"':
            if index > 0 and (text[index - 1].isalnum() or text[index - 1] == "_"):
                index += 1
                continue
            cursor = index
            if text[cursor] in "bc" and cursor + 1 < length:
                cursor += 1
            if cursor < length and text[cursor] == "r":
                cursor += 1
                hashes = 0
                while cursor < length and text[cursor] == "#":
                    hashes += 1
                    cursor += 1
                if cursor < length and text[cursor] == '"':
                    terminator = '"' + "#" * hashes
                    end = text.find(terminator, cursor + 1)
                    end = length if end == -1 else end + len(terminator)
                    blank(out, index, end)
                    index = end
                    continue
            if cursor < length and text[cursor] == '"':
                end = cursor + 1
                while end < length:
                    if text[end] == "\\":
                        end += 2
                        continue
                    if text[end] == '"':
                        end += 1
                        break
                    end += 1
                blank(out, index, end)
                index = end
                continue
        if char == '"':
            end = index + 1
            while end < length:
                if text[end] == "\\":
                    end += 2
                    continue
                if text[end] == '"':
                    end += 1
                    break
                end += 1
            blank(out, index, end)
            index = end
            continue
        if char == "'":
            if index + 2 < length and text[index + 2] == "'" and text[index + 1] != "\\":
                blank(out, index, index + 3)
                index += 3
                continue
            if (
                index + 3 < length
                and text[index + 1] == "\\"
                and text[index + 3] == "'"
            ):
                blank(out, index, index + 4)
                index += 4
                continue
        index += 1
    return "".join(out)


def cfg_test_ranges(masked: str) -> list[tuple[int, int]]:
    ranges: list[tuple[int, int]] = []
    for match in CFG_TEST.finditer(masked):
        brace = masked.find("{", match.end())
        if brace == -1:
            continue
        depth = 0
        cursor = brace
        while cursor < len(masked):
            if masked[cursor] == "{":
                depth += 1
            elif masked[cursor] == "}":
                depth -= 1
                if depth == 0:
                    ranges.append((match.start(), cursor + 1))
                    break
            cursor += 1
    return ranges


def scan(root: Path) -> list[str]:
    files = [root / "build.rs", *sorted((root / "src").rglob("*.rs"))]
    problems: list[str] = []
    for path in files:
        relative = path.relative_to(root).as_posix()
        if relative == HELPER or relative in REVIEWED:
            continue
        text = path.read_text(encoding="utf-8")
        masked = mask(text)
        skipped = cfg_test_ranges(masked)
        for match in SPAWN.finditer(masked):
            if any(start <= match.start() < end for start, end in skipped):
                continue
            line = text.count("\n", 0, match.start()) + 1
            problems.append(
                f"{relative}:{line}: direct process start outside {HELPER}; "
                "use crate::runner::child_env::{std_command,tokio_command}"
            )
    return problems


def self_test() -> None:
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        (root / "src").mkdir()
        (root / "src" / "bad.rs").write_text(
            'fn bad() { std::process::Command::new("true"); }\n', encoding="utf-8"
        )
        problems = scan(root)
        assert problems, "the guard did not flag a synthetic direct process start"
        (root / "src" / "bad.rs").write_text(
            'fn ok() { let _ = crate::runner::child_env::std_command("true", '
            "crate::runner::child_env::Profile::RunnerInternal); }\n",
            encoding="utf-8",
        )
        assert not scan(root), "the guard flagged a helper call"
    print("self-test: direct process start refused; helper call accepted")


def main() -> int:
    root = Path(__file__).resolve().parents[2]
    if "--self-test" in sys.argv[1:]:
        self_test()
        return 0
    problems = scan(root)
    if problems:
        print("Direct process starts outside the single helper:", file=sys.stderr)
        for problem in problems:
            print(f"  {problem}", file=sys.stderr)
        print(
            "\nReviewed exceptions: "
            + ", ".join(f"{path} ({reason})" for path, reason in REVIEWED.items()),
            file=sys.stderr,
        )
        return 1
    print(
        "process-start guard: only src/runner/child_env.rs starts processes "
        f"({len(REVIEWED)} reviewed build-time exception)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
