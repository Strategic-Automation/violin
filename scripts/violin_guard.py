#!/usr/bin/env python3
"""CLI entry point for violin_guard — delegates to plugins/violin_guard/."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

if __package__:
    from .cli_environment import cli_imports, isolate_cli_pythonpath
else:
    from cli_environment import cli_imports, isolate_cli_pythonpath

if __name__ == "__main__":
    isolate_cli_pythonpath()

with cli_imports():
    from plugins.violin_guard import handlers
    from plugins.violin_guard.core.engagement import bootstrap, state
    from plugins.violin_guard.core.evidence import findings, reducers
    from plugins.violin_guard.core.skills import tool_registry
    from plugins.violin_guard.engine import release
    from plugins.violin_guard.gates import command


def _print_result(result) -> int:
    if hasattr(result, "print"):
        result.print()
    return result.exit_code()


def cmd_check_command(args: argparse.Namespace) -> int:
    cmd_args = command.CheckCommandArgs(
        command=args.command,
        phase=args.phase,
        eng_dir=args.eng_dir,
        scope=args.scope,
        target=args.target or None,
        session_id=args.session_id or "",
    )
    result = command.check_command(cmd_args)
    return _print_result(result)


def cmd_check_bootstrap(args: argparse.Namespace) -> int:
    result = bootstrap.check_bootstrap(args.eng_dir, auto_repair=args.auto_repair)
    return _print_result(result)


def cmd_init_engagement(args: argparse.Namespace) -> int:
    return bootstrap.init_engagement(
        args.eng_dir, host=args.host, ctf=args.ctf, session_id=args.session_id
    )


def cmd_validate_scope(args: argparse.Namespace) -> int:
    result = command.validate_scope(Path(args.scope))
    code = result.exit_code()
    label = "OK" if code == 0 else "REVIEW" if code == 2 else "BLOCK"
    messages = result.errors or result.warnings or result.infos or ["scope valid"]
    print(f"{label}: {messages[0]}")
    return code


def cmd_generate_closeout(args: argparse.Namespace) -> int:
    result = findings.generate_closeout(args.eng_dir, target=args.target, force=args.force)
    result.print()
    return result.exit_code()


def cmd_record_ptt(args: argparse.Namespace) -> int:
    out = json.loads(
        handlers.handle_record_ptt(
            {
                "eng_dir": args.eng_dir,
                "id": args.id,
                "status": args.status,
                "note": args.note or "",
                "skill": args.skill,
                "technique": args.technique,
                "hypothesis_id": args.hypothesis_id,
                "phase": args.phase,
            }
        )
    )
    print(out)
    return 0 if out["status"] == "ok" else 1


def cmd_review_batch(args: argparse.Namespace) -> int:
    payload = {
        "eng_dir": args.eng_dir,
        "id": args.id,
        "status": args.status,
        "note": args.note,
        "skill": args.skill,
        "hypothesis_id": args.hypothesis_id,
    }
    if args.next_technique:
        payload["next_technique"] = args.next_technique
    if args.technique:
        payload["technique"] = args.technique
    out = json.loads(handlers.handle_review_batch(payload))
    print(json.dumps(out, indent=2))
    return 0 if out["status"] == "ok" else 1


def cmd_rebind_pending_batch(args: argparse.Namespace) -> int:
    out = json.loads(
        handlers.handle_rebind_pending_batch(
            {
                "eng_dir": args.eng_dir,
                "batch_id": args.batch_id,
                "current_task_id": args.current_task_id,
                "replacement_task_id": args.replacement_task_id,
                "note": args.note,
                "confirm": args.confirm,
            }
        )
    )
    print(out)
    return 0 if out["status"] == "ok" else 1


def cmd_heartbeat_done(args: argparse.Namespace) -> int:
    state.clear_heartbeat_pending(args.eng_dir)
    print("OK: heartbeat cleared")
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    out = json.loads(handlers.handle_status({"eng_dir": args.eng_dir}))
    if args.section == "skill":
        skill = out.get("skill", {})
        print(json.dumps(skill, indent=2))
        return 0 if skill.get("binding_ready") else 1
    print(json.dumps(out, indent=2))
    return 0 if out["status"] == "ok" else 1


def cmd_eng_root(args: argparse.Namespace) -> int:
    eng_dir = args.eng_dir_option or args.eng_dir
    eng_root = state._eng_root()
    print(f"ENG_ROOT={eng_root}")
    if eng_dir:
        resolved = state.resolve_eng_dir(eng_dir)
        print(f"resolved={resolved}")
    return 0


def cmd_check_release(args) -> int:
    return release.main()


def cmd_target(args: argparse.Namespace) -> int:
    out = json.loads(
        handlers.handle_target(
            {
                "eng_dir": args.eng_dir,
                "scope": args.scope or "",
                "host": args.host or "",
                "role": args.role or "",
                "field": args.field or "ip",
            }
        )
    )
    if out.get("status") != "ok":
        print(out.get("error", "target resolution failed"))
        return 1
    print(out.get("value", ""))
    return 0


def cmd_select_tool(args: argparse.Namespace) -> int:
    try:
        tools = tool_registry.select_tools(
            goal=args.goal,
            category=args.category,
            require_noninteractive=args.noninteractive,
            require_structured_output=args.structured,
            max_results=args.max_results,
        )
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    print(
        json.dumps(
            {
                "goal": args.goal,
                "category": args.category,
                "require_noninteractive": args.noninteractive,
                "require_structured_output": args.structured,
                "tools": tools,
            },
            indent=2,
        )
    )
    return 0


def cmd_reduce_evidence(args: argparse.Namespace) -> int:
    out = reducers.reduce_evidence(
        tool=args.tool,
        fmt=args.fmt,
        path=args.path,
        receipt_path=args.receipt,
        max_items=args.max_items,
        max_bytes=args.max_bytes,
    )
    print(json.dumps(out, indent=2, ensure_ascii=False))
    return 0 if out.get("status") != "reducer_failed" else 1


def main() -> int:
    parser = argparse.ArgumentParser(prog="violin_guard.py")
    sub = parser.add_subparsers(dest="cmd", required=True)

    # check-command
    p = sub.add_parser("check-command", help="Run all pre-execution guards")
    p.add_argument("--command", required=True)
    p.add_argument("--phase", required=True)
    p.add_argument("--eng-dir", required=True)
    p.add_argument("--scope", default="", help="defaults to <eng-dir>/scope/scope.yaml")
    p.add_argument("--target", default="", help="Explicit primary target host/IP/URL")
    p.add_argument("--session-id", default="")
    p.set_defaults(func=cmd_check_command)

    # check-bootstrap
    p = sub.add_parser("check-bootstrap", help="Verify engagement bootstrap")
    p.add_argument("--eng-dir", required=True)
    p.add_argument("--auto-repair", action="store_true")
    p.set_defaults(func=cmd_check_bootstrap)

    # init-engagement
    p = sub.add_parser("init-engagement", help="Create guard-clean engagement")
    p.add_argument("eng_dir")
    p.add_argument("--host", default="")
    p.add_argument("--ctf", action="store_true", help="Create an HTB/CTF-ready scope and PTT")
    p.add_argument(
        "--session-id",
        default="",
        help="Record the Hermes session ID for receipt-backed CTF bootstrap",
    )
    p.set_defaults(func=cmd_init_engagement)

    # record-ptt
    p = sub.add_parser("record-ptt", help="Update PTT task status")
    p.add_argument("--eng-dir", required=True)
    p.add_argument("--id", required=True)
    p.add_argument("--status", required=True)
    p.add_argument("--note", default="")
    p.add_argument("--skill", required=True)
    p.add_argument("--technique", required=True)
    p.add_argument("--hypothesis-id", default="")
    p.add_argument("--phase", default="")
    p.set_defaults(func=cmd_record_ptt)

    p = sub.add_parser("review-batch", help="Review a completed batch and unlock")
    p.add_argument("--eng-dir", required=True)
    p.add_argument("--id", required=True)
    p.add_argument("--status", required=True, choices=["[~]", "[x]", "[!]", "[-]"])
    p.add_argument("--note", required=True)
    p.add_argument("--skill", default="")
    p.add_argument("--hypothesis-id", default="")
    p.add_argument(
        "--next-technique",
        default="",
        help="Distinct technique to pivot to when clearing a semantic anti-stuck lock",
    )
    p.add_argument(
        "--technique",
        default="",
        help="Deprecated alias for the current reviewed technique; use --next-technique to pivot",
    )
    p.set_defaults(func=cmd_review_batch)

    p = sub.add_parser("rebind-pending-batch", help="Explicitly rebind a completed pending batch")
    p.add_argument("--eng-dir", required=True)
    p.add_argument("--batch-id", required=True)
    p.add_argument("--current-task-id", required=True)
    p.add_argument("--replacement-task-id", required=True)
    p.add_argument("--note", required=True)
    p.add_argument("--confirm", action="store_true")
    p.set_defaults(func=cmd_rebind_pending_batch)

    # heartbeat-done
    p = sub.add_parser("heartbeat-done", help="Clear heartbeat pending")
    p.add_argument("--eng-dir", required=True)
    p.set_defaults(func=cmd_heartbeat_done)

    p = sub.add_parser("status", help="Explain current phase, task, blockers, and next actions")
    p.add_argument("--eng-dir", required=True)
    p.add_argument("--section", choices=["all", "skill"], default="all")
    p.set_defaults(func=cmd_status)

    # eng-root
    p = sub.add_parser("eng-root", help="Print canonical engagement root")
    p.add_argument("eng_dir", nargs="?")
    p.add_argument("--eng-dir", dest="eng_dir_option")
    p.set_defaults(func=cmd_eng_root)

    p = sub.add_parser("validate-scope", help="Validate scope.yaml")
    p.add_argument("--scope", required=True)
    p.set_defaults(func=cmd_validate_scope)

    p = sub.add_parser("check-release", help="Run release checks")
    p.set_defaults(func=cmd_check_release)

    p = sub.add_parser(
        "generate-closeout",
        help="Render findings.yaml and report.md from evidence/findings.jsonl",
    )
    p.add_argument("--eng-dir", required=True)
    p.add_argument("--target", required=True)
    p.add_argument("--force", action="store_true", help="Overwrite existing artifacts")
    p.set_defaults(func=cmd_generate_closeout)

    # target
    p = sub.add_parser("target", help="Resolve in-scope target from scope.yaml")
    p.add_argument("--eng-dir", required=True)
    p.add_argument("--scope", default="")
    p.add_argument("--host", default="")
    p.add_argument("--role", default="")
    p.add_argument("--field", default="ip", choices=["ip", "url", "host"])
    p.set_defaults(func=cmd_target)

    # select-tool
    p = sub.add_parser(
        "select-tool",
        help="Return a bounded, on-demand tool selection slice from tool-registry.yaml",
    )
    p.add_argument("--goal", default="", help="Goal or capability query")
    p.add_argument("--category", default="", help="Filter by registry category")
    p.add_argument(
        "--noninteractive",
        action="store_true",
        help="Only return non-interactive CLI tools safe for violin_exec",
    )
    p.add_argument(
        "--structured",
        action="store_true",
        help="Only return tools supporting structured output formats",
    )
    p.add_argument(
        "--max-results",
        type=int,
        default=5,
        help="Maximum tools in the returned slice (default: 5, capped at 10)",
    )
    p.set_defaults(func=cmd_select_tool)

    # reduce-evidence
    p = sub.add_parser(
        "reduce-evidence",
        help="Deterministically reduce a saved structured scanner artifact to a bounded navigation summary",
    )
    p.add_argument("--tool", required=True, help="Scanner/tool name (e.g. nmap, nuclei, ffuf)")
    p.add_argument(
        "--format",
        dest="fmt",
        default="",
        help="Artifact format (e.g. xml, jsonl, json, ejson); defaults to file suffix",
    )
    p.add_argument("--path", required=True, help="Path to saved raw evidence file")
    p.add_argument("--receipt", default="", help="Optional execution receipt path to cite")
    p.add_argument(
        "--max-items",
        type=int,
        default=50,
        help="Maximum items included in the summary (default: 50)",
    )
    p.add_argument(
        "--max-bytes",
        type=int,
        default=8192,
        help="Maximum UTF-8 byte budget for the serialized summary (default: 8192)",
    )
    p.set_defaults(func=cmd_reduce_evidence)

    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
