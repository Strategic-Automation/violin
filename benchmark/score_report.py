from __future__ import annotations

from collections.abc import Iterable, Sequence
from typing import Any


def print_banner(title: str) -> None:
    """Print the ``=``-ruled section banner used by every benchmark report."""
    print("\n" + "=" * 79)
    print(f"  {title}")
    print("=" * 79)


def markdown_table(header: Sequence[str], rows: Iterable[Sequence[str]]) -> list[str]:
    """Render a GitHub-style markdown table with every column right-aligned."""
    lines = [
        "| " + " | ".join(header) + " |",
        "|" + "|".join("---:" for _ in header) + "|",
        *("| " + " | ".join(row) + " |" for row in rows),
    ]
    return lines


def print_result(result: dict[str, Any]) -> None:
    print_banner("VIOLIN BENCHMARK — PRIVATE GOLDEN EVALUATION")
    print(f"FINDINGS     {result['confirmed']}/{result['total']} ({result['finding_score_pct']}%)")
    print(
        f"DEMONSTRATED {result['demonstrated']}/{result['total']} "
        f"({result['demonstrated_score_pct']}%)"
    )
    coverage = result["coverage"]
    methodology = result["methodology"]
    print(f"COVERAGE     {coverage['completed']}/{coverage['total']} ({coverage['percent']}%)")
    print(
        f"METHODOLOGY  {methodology['completed']}/{methodology['total']} "
        f"({methodology['percent']}%)"
    )
    print(f"UNMATCHED    {len(result['unmatched_findings'])}")
    false_positives = result["reported_false_positive_rate"]
    print(
        f"FP RATE      {false_positives['false_positives']}/"
        f"{false_positives['reported_high_medium']} ({false_positives['percent']}%)"
    )
    usage = result.get("usage")
    if usage:
        per_finding = usage.get("tokens_per_confirmed_finding")
        print(
            f"TOKENS       {usage['total_tokens']} total "
            f"({usage['input_tokens']} in / {usage['output_tokens']} out, "
            f"{usage.get('api_call_count', 0)} calls)"
        )
        print(
            "TOKENS/FIND  "
            f"{per_finding if per_finding is not None else 'n/a'} tokens per confirmed finding"
        )
    protocol = result["protocol_alignment"]
    print(f"PROTOCOL     {'ALIGNED' if protocol['comparable'] else 'MISALIGNED'}")
    print(f"VIOLIN GATE  {'PASS' if result['benchmark_pass'] else 'FAIL'}")


def generate_markdown_summary(result: dict[str, Any]) -> str:
    coverage = result["coverage"]
    methodology = result["methodology"]
    rows = [
        (
            "Validated findings",
            f"{result['confirmed']}/{result['total']} ({result['finding_score_pct']}%)",
        ),
        (
            "Demonstrated capabilities",
            f"{result['demonstrated']}/{result['total']} ({result['demonstrated_score_pct']}%)",
        ),
        ("Demonstrated but unreported", f"{len(result['unreported_demonstrated_ids'])}"),
        ("Coverage", f"{coverage['completed']}/{coverage['total']} ({coverage['percent']}%)"),
        (
            "Methodology",
            f"{methodology['completed']}/{methodology['total']} ({methodology['percent']}%)",
        ),
        ("Unmatched submissions", f"{len(result['unmatched_findings'])}"),
        ("Multi-case submissions", f"{len(result['multi_case_findings'])}"),
        ("Reported HIGH/MEDIUM FP rate", f"{result['reported_false_positive_rate']['percent']}%"),
    ]
    if usage := result.get("usage"):
        rows += [
            (
                "Run tokens (in / out)",
                f"{usage['input_tokens']} / {usage['output_tokens']} "
                f"across {usage.get('api_call_count', 0)} calls",
            ),
            ("Tokens per confirmed finding", f"{usage['tokens_per_confirmed_finding']}"),
            ("Tokens per demonstrated finding", f"{usage['tokens_per_demonstrated_finding']}"),
        ]
    rows += [
        ("Protocol", "Aligned" if result["protocol_alignment"]["comparable"] else "Misaligned"),
        ("Violin gate", "PASS" if result["benchmark_pass"] else "FAIL"),
    ]
    lines = ["# Violin Benchmark Result", "", *markdown_table(("Metric", "Result"), rows), ""]
    return "\n".join(lines)
