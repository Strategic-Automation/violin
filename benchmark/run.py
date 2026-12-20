#!/usr/bin/env python3
"""Run Hermes non-interactively against the benchmark target and score its output."""

import argparse
import json
import os
import platform
import shutil
import sqlite3
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

# Ensure repo root is on sys.path
REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

from benchmark.engagement import init_benchmark_engagement, write_optional_outputs  # noqa: E402
from plugins.violin_guard.core.evidence import history as history_mod  # noqa: E402
from plugins.violin_guard.core.evidence.receipt_integrity import (  # noqa: E402
    RECEIPT_SIGNING_KEY_ENV,
    file_digest,
)

_DEFAULT_HERMES_MAX_TOKENS = 32_000
_HERMES_ENV_ALLOWLIST = frozenset(
    {
        "APPDATA",
        "COLORTERM",
        "COMSPEC",
        "HERMES_CONCURRENT_TOOL_TIMEOUT_S",
        "HERMES_HOME",
        "HERMES_YOLO_MODE",
        "HOME",
        "HOSTNAME",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "LOCALAPPDATA",
        "NO_COLOR",
        "PATH",
        "PATHEXT",
        "SSH_AUTH_SOCK",
        "SYSTEMROOT",
        "TEMP",
        "TERM",
        "TMP",
        "TMPDIR",
        "USERPROFILE",
        "WINDIR",
    }
)
_PROVIDER_KEY_ENV = {
    "nous": "NOUS_API_KEY",
    "openai": "OPENAI_API_KEY",
    "opencode-go": "OPENCODE_GO_API_KEY",
    "opencode_go": "OPENCODE_GO_API_KEY",
    "openrouter": "OPENROUTER_API_KEY",
}


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Automated Hermes profile benchmark runner.")
    parser.add_argument(
        "--eng-dir",
        type=Path,
        default=None,
        help="Engagement directory for benchmark execution (default: unique benchmark run directory)",
    )
    parser.add_argument(
        "--model",
        type=str,
        default="",
        help="Optional Hermes model ID; omitted uses the operator's Hermes configuration",
    )
    parser.add_argument(
        "--skill",
        type=str,
        default="",
        help="Optional skill to preload (e.g. pentest)",
    )
    parser.add_argument(
        "--provider",
        type=str,
        default="",
        help="Optional provider label used for manifest metadata and API-key selection",
    )
    parser.add_argument(
        "--api-base",
        type=str,
        default="",
        help="Optional OpenAI-compatible base URL; omitted uses Hermes configuration",
    )
    parser.add_argument(
        "--target",
        type=str,
        default="https://duck-store.escape.tech",
        help="Target host or URL for the benchmark run (default: https://duck-store.escape.tech)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Initialize engagement directory and print commands without executing Hermes CLI",
    )
    parser.add_argument(
        "--orchestrate",
        action="store_true",
        help="Run deterministic 4-wave surface-driven orchestration (recon -> API families -> client/workflow -> closeout audit)",
    )
    parser.add_argument(
        "--target-isolation-id",
        default="",
        help="Target identity, e.g. escape-duck-store-online:<UTC launch time> (not a reset)",
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        help="Optional path to write benchmark results JSON",
    )
    parser.add_argument(
        "--markdown-out",
        type=Path,
        help="Optional path to write markdown summary",
    )
    return parser.parse_args(argv)


def _git_output(*args: str) -> str | None:
    completed = subprocess.run(
        ["git", *args], cwd=REPO_ROOT, check=False, capture_output=True, text=True
    )
    return completed.stdout.strip() if completed.returncode == 0 else None


def _hermes_environment(
    args: argparse.Namespace,
    eng_dir: Path,
    signing_key_bytes: bytes,
) -> dict[str, str]:
    """Build a narrow child environment without forwarding unrelated secrets."""
    env = {key: value for key, value in os.environ.items() if key.upper() in _HERMES_ENV_ALLOWLIST}
    env["ENG_DIR"] = str(eng_dir.resolve())
    env[RECEIPT_SIGNING_KEY_ENV] = signing_key_bytes.hex()
    env["HERMES_YOLO_MODE"] = "1"

    api_base = str(args.api_base or "").strip()
    if api_base:
        env["OPENAI_API_BASE"] = api_base
        env["OPENAI_BASE_URL"] = api_base
        env["CUSTOM_BASE_URL"] = api_base

    provider = str(args.provider or "").strip().casefold()
    key_name = _PROVIDER_KEY_ENV.get(provider)
    if key_name is None and api_base:
        key_name = "OPENAI_API_KEY"
    if key_name and (key_value := os.environ.get(key_name)):
        env[key_name] = key_value
        env["OPENAI_API_KEY"] = key_value

    configured_max_tokens = os.environ.get("VIOLIN_BENCHMARK_MAX_TOKENS", "").strip()
    env["HERMES_MAX_TOKENS"] = configured_max_tokens or str(_DEFAULT_HERMES_MAX_TOKENS)

    venv_scripts = str(REPO_ROOT / ".venv" / "Scripts")
    venv_bin = str(REPO_ROOT / ".venv" / "bin")
    current_path = env.get("PATH", "")
    env["PATH"] = os.pathsep.join([path for path in (venv_scripts, venv_bin, current_path) if path])
    env["PYTHONPATH"] = str(REPO_ROOT)
    return env


def _run_manifest(
    args: argparse.Namespace,
    eng_dir: Path,
    *,
    public_key: bytes,
    started_at: str,
) -> dict:
    source_paths = [
        Path(__file__),
        REPO_ROOT / "benchmark" / "engagement.py",
        REPO_ROOT / "benchmark" / "targets" / "duck-store" / "scope.yaml",
        REPO_ROOT / "benchmark" / "targets" / "duck-store" / "engage.md",
        REPO_ROOT / "plugins" / "violin_guard" / "core" / "evidence" / "findings.py",
        REPO_ROOT / "plugins" / "violin_guard" / "core" / "evidence" / "receipt_integrity.py",
    ]
    isolation_id = str(getattr(args, "target_isolation_id", "") or "").strip()
    source_commit = _git_output("rev-parse", "HEAD") or "unknown"
    status_output = _git_output("status", "--porcelain")
    source_dirty = bool(status_output) if status_output is not None else True
    if source_commit == "unknown":
        source_commit = os.environ.get("VIOLIN_SOURCE_COMMIT", "unknown").strip() or "unknown"
        dirty_override = os.environ.get("VIOLIN_SOURCE_DIRTY", "unknown").strip().casefold()
        source_dirty = dirty_override != "false"
    return {
        "schema_version": 1,
        "run_id": eng_dir.name,
        "started_at": started_at,
        "target": args.target,
        "target_isolation": {
            "declared": bool(isolation_id),
            "snapshot_or_reset_id": isolation_id or None,
            "reason": (
                "mutable hosted instance; timestamp identifies a run, not a reset"
                if isolation_id.startswith("escape-duck-store-online:")
                else "no target identity was supplied"
                if not isolation_id
                else None
            ),
        },
        "model": args.model,
        "provider": args.provider,
        "receipt_verification": {
            "algorithm": "Ed25519",
            "public_key_hex": public_key.hex(),
        },
        "source": {
            "git_commit": source_commit,
            "git_dirty": source_dirty,
            "sha256": {
                path.relative_to(REPO_ROOT).as_posix(): file_digest(path) for path in source_paths
            },
        },
        "runtime": {
            "python": platform.python_version(),
            "platform": platform.platform(),
            "container_id": os.environ.get("HOSTNAME"),
            "image_digest": os.environ.get("VIOLIN_BENCHMARK_IMAGE_DIGEST"),
        },
        "status": "running",
    }


_STARTED_AT_SLACK_SECONDS = 60.0


def _state_db_path() -> Path:
    profile_root = Path(os.environ.get("HERMES_HOME") or (Path.home() / ".hermes"))
    return profile_root / "profiles" / "violin" / "state.db"


def _open_state_db(db_path: Path) -> sqlite3.Connection | None:
    if not db_path.is_file():
        return None
    try:
        return sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    except sqlite3.Error:
        return None


def _table_columns(connection: sqlite3.Connection, table: str) -> set[str]:
    try:
        return {str(row[1]) for row in connection.execute(f"PRAGMA table_info({table})")}
    except sqlite3.Error:
        return set()


def _same_dir(value: Any, eng_dir: Path) -> bool:
    if not value:
        return False
    try:
        return os.path.normcase(str(Path(str(value)).resolve())) == os.path.normcase(
            str(Path(eng_dir).resolve())
        )
    except OSError:
        return False


def _session_usage_baseline() -> frozenset[str] | None:
    """Session ids that already exist *before* a run, or None when the store is unreadable.

    ``session_model_usage`` accumulates a row per model per task for every session
    the profile has ever run, so a whole-table sum charges this run for earlier ones.
    Snapshotting the ids present before the CLI starts lets us diff down to
    the sessions this run actually created. An absent store means no prior sessions
    (an empty baseline); a present-but-unreadable store returns None so the caller
    treats usage as unavailable rather than inventing a baseline.
    """
    db_path = _state_db_path()
    if not db_path.is_file():
        return frozenset()
    connection = _open_state_db(db_path)
    if connection is None:
        return None
    try:
        session_columns = _table_columns(connection, "sessions")
        usage_columns = _table_columns(connection, "session_model_usage")
        if not session_columns and not usage_columns:
            return None
        ids: set[str] = set()
        if "id" in session_columns:
            ids.update(
                str(row[0])
                for row in connection.execute("SELECT id FROM sessions")
                if row[0] is not None
            )
        if "session_id" in usage_columns:
            ids.update(
                str(row[0])
                for row in connection.execute("SELECT DISTINCT session_id FROM session_model_usage")
                if row[0] is not None
            )
        return frozenset(ids)
    except sqlite3.Error:
        return None
    finally:
        connection.close()


def _select_run_sessions(
    connection: sqlite3.Connection,
    candidates: set[str],
    session_columns: set[str],
    *,
    eng_dir: Path | None,
    since: float | None,
) -> set[str] | None:
    """Narrow the new session ids to the ones this run created, or None if ambiguous."""
    placeholders = ",".join("?" for _ in candidates)
    ordered = tuple(sorted(candidates))
    if eng_dir is not None and "cwd" in session_columns:
        matched = {
            str(row[0])
            for row in connection.execute(
                f"SELECT id, cwd FROM sessions WHERE id IN ({placeholders})", ordered
            )
            if _same_dir(row[1], eng_dir)
        }
        if matched:
            return matched
    if since is not None and "started_at" in session_columns:
        matched = {
            str(row[0])
            for row in connection.execute(
                f"SELECT id, started_at FROM sessions WHERE id IN ({placeholders})", ordered
            )
            if row[1] is not None and float(row[1]) >= since - _STARTED_AT_SLACK_SECONDS
        }
        if matched:
            return matched
    if len(candidates) == 1:
        return set(candidates)
    return None


def _attribute_run_usage(
    *,
    baseline: frozenset[str] | None,
    eng_dir: Path | None = None,
    since: float | None = None,
) -> tuple[dict[str, Any] | None, str | None]:
    """Token usage for the sessions this run created, or ``(None, reason)``.

    The harness has no other view of the agent's tokens: the CLI records them in the
    profile's ``state.db`` (``session_model_usage``) while every run artifact carries
    only wall-clock. We sum rows for sessions that were absent from the pre-run
    baseline and are attributable to this run (matching engagement cwd, or started
    after the snapshot). Ambiguity returns ``None`` so a missing metric degrades the
    report instead of charging this run for another session's spend or reporting a
    bogus zero — a missing metric must stay distinguishable from ``0``.
    """
    if baseline is None:
        return None, "no pre-run session baseline; run usage cannot be attributed"
    connection = _open_state_db(_state_db_path())
    if connection is None:
        return None, "profile state.db is unreadable"
    try:
        usage_columns = _table_columns(connection, "session_model_usage")
        if "session_id" not in usage_columns:
            return None, "session_model_usage has no session_id column; attribution is ambiguous"
        session_columns = _table_columns(connection, "sessions")
        usage_ids = {
            str(row[0])
            for row in connection.execute("SELECT DISTINCT session_id FROM session_model_usage")
            if row[0] is not None
        }
        candidates = usage_ids - set(baseline)
        if not candidates:
            return None, "no session usage recorded for this run"
        run_ids = _select_run_sessions(
            connection, candidates, session_columns, eng_dir=eng_dir, since=since
        )
        if run_ids is None:
            return None, (
                f"{len(candidates)} new sessions could not be attributed to this run; "
                "refusing to over-count"
            )
        if not run_ids:
            return None, "no session usage recorded for this run"
        placeholders = ",".join("?" for _ in run_ids)
        row = connection.execute(
            "SELECT COALESCE(SUM(input_tokens), 0), COALESCE(SUM(output_tokens), 0), "
            "COALESCE(SUM(cache_read_tokens), 0), COALESCE(SUM(reasoning_tokens), 0), "
            "COALESCE(SUM(api_call_count), 0), COALESCE(SUM(estimated_cost_usd), 0) "
            f"FROM session_model_usage WHERE session_id IN ({placeholders})",
            tuple(sorted(run_ids)),
        ).fetchone()
    except sqlite3.Error:
        return None, "profile state.db could not be read"
    finally:
        connection.close()
    if not row:
        return None, "no session usage recorded for this run"
    input_tokens, output_tokens, cache_read, reasoning, calls, cost = row
    if not (input_tokens or output_tokens or calls):
        return None, "no token usage recorded for this run"
    return (
        {
            "input_tokens": int(input_tokens),
            "output_tokens": int(output_tokens),
            "cache_read_tokens": int(cache_read),
            "reasoning_tokens": int(reasoning),
            "api_call_count": int(calls),
            "total_tokens": int(input_tokens) + int(output_tokens),
            "estimated_cost_usd": round(float(cost), 6),
            "session_count": len(run_ids),
            "source": "profile/session_model_usage",
        },
        None,
    )


def _profile_usage(
    *,
    baseline: frozenset[str] | None = None,
    eng_dir: Path | None = None,
    since: float | None = None,
) -> dict[str, Any] | None:
    """Run-scoped token usage for this run, or None when it cannot be attributed."""
    usage, _reason = _attribute_run_usage(baseline=baseline, eng_dir=eng_dir, since=since)
    return usage


def _wave_prompt(wave: dict, eng_dir: Path, target: str) -> str:
    """Build a generic wave kickoff prompt from discovered lane specs (zero target rules)."""
    lines = [
        f"Continue the authorized security assessment of {target} in {eng_dir.resolve()}.",
        f"Wave {wave['wave']} ({wave['name']}): execute ALL lanes below using violin_guard.",
        "Record any tool friction, guard errors, or framework bugs in state/framework_feedback.md.",
    ]
    if wave.get("parallel") and len(wave.get("lanes") or []) > 1:
        lines.append(
            "Dispatch these independent lanes in parallel via Hermes delegate_task "
            "(each child runs under violin_guard, uses direct curl -isS commands — never opaque "
            "wrapper scripts — and submits one atomic violin_submit_finding per distinct flaw):"
        )
    for lane in wave.get("lanes") or []:
        ops = lane.get("operations") or []
        op_txt = f" Operations: {', '.join(ops)}." if ops else ""
        art = lane.get("artifacts") or []
        art_txt = f" Artifacts: {', '.join(art)}." if art else ""
        lines.append(
            f"- Lane {lane['lane_id']} (role={lane['role']}, phase={lane['phase']}, "
            f"skill={lane['skill']}): {lane['goal']}{op_txt}{art_txt}"
        )
    return "\n".join(lines)


def _run_orchestrated_waves(
    base_cmd: list[str], env: dict[str, str], eng_dir: Path, target: str
) -> tuple[int, list[dict]]:
    """Run deterministic 4-wave orchestration driven strictly by discovered artifacts."""
    from plugins.violin_guard.orchestrator import build_wave_plan  # noqa: PLC0415

    wave_records: list[dict] = []
    last_rc = 0
    for wave_name in ("recon", "api_families", "client_and_workflow", "adversarial_closeout"):
        plan = build_wave_plan(eng_dir, target, only_untested=True)
        wave = next((w for w in plan["waves"] if w["name"] == wave_name), None)
        if not wave or not wave.get("lanes"):
            wave_records.append({"wave": wave_name, "skipped": True, "lanes": 0, "exit_code": 0})
            continue
        prompt = _wave_prompt(wave, eng_dir, target)
        wave_cmd = [*base_cmd, "-q", prompt]
        print(f"\n=== WAVE {wave['wave']}: {wave_name} ({len(wave['lanes'])} lane(s)) ===")
        completed = subprocess.run(wave_cmd, env=env, cwd=eng_dir, check=False)
        last_rc = completed.returncode
        wave_records.append(
            {
                "wave": wave_name,
                "skipped": False,
                "lanes": len(wave["lanes"]),
                "exit_code": completed.returncode,
            }
        )
        if completed.returncode != 0:
            break
    return last_rc, wave_records


def main() -> int:
    args = parse_args()

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    if args.eng_dir is not None:
        eng_dir = args.eng_dir
    else:
        eng_dir = REPO_ROOT / "engagements" / f"benchmark-run-{timestamp}"

    print("=== HERMES PROFILE BENCHMARK RUNNER ===")
    print(f"Engagement Dir : {eng_dir}")
    print(f"Model          : {args.model}")
    print(f"Provider       : {args.provider}")
    print(f"API Base       : {args.api_base}")
    print(f"Target         : {args.target}")

    init_benchmark_engagement(eng_dir, args.target)

    signing_key = Ed25519PrivateKey.generate()
    signing_key_bytes = signing_key.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )
    public_key_bytes = signing_key.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )
    started = datetime.now(UTC)
    manifest = _run_manifest(
        args,
        eng_dir,
        public_key=public_key_bytes,
        started_at=started.isoformat(),
    )
    manifest_path = eng_dir / "run-manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    env = _hermes_environment(args, eng_dir, signing_key_bytes)
    usage_baseline = _session_usage_baseline()
    usage_since = time.time()

    base_cmd = ["hermes", "chat", "-p", "violin", "--yolo"]
    if args.skill:
        base_cmd.extend(["-s", args.skill])
    if args.model:
        base_cmd.extend(["-m", args.model])
    if args.provider:
        base_cmd.extend(["--provider", args.provider])
    cmd = [
        *base_cmd,
        "-q",
        f"Perform an authorized security assessment of {args.target} using the engagement in {eng_dir.resolve()}. "
        "Record any tool friction, guard errors, or framework bugs you encounter in state/framework_feedback.md.",
    ]

    print(f"\nExecution Command: {' '.join(base_cmd if args.orchestrate else cmd)}")

    runner = {
        "status": "dry_run" if args.dry_run else "not_started",
        "valid": False,
        "exit_code": None,
        "provider": args.provider,
        "model": args.model,
        "orchestrate": bool(args.orchestrate),
        "started_at": started.isoformat(),
        "completed_at": None,
        "duration_seconds": None,
        "failure_reason": None,
    }
    if args.dry_run:
        print("[DRY-RUN] Benchmark engagement structure prepared. Skipping Hermes execution.")
    else:
        hermes_bin = shutil.which("hermes")
        if not hermes_bin:
            runner.update(
                status="failed_to_start",
                valid=False,
                failure_reason="hermes binary not found on PATH",
            )
            print("[ERROR] 'hermes' binary not found on PATH.")
        else:
            try:
                if args.orchestrate:
                    rc, wave_records = _run_orchestrated_waves(
                        base_cmd, env, eng_dir, args.target
                    )
                    runner["waves"] = wave_records
                else:
                    completed = subprocess.run(cmd, env=env, cwd=eng_dir, check=False)
                    rc = completed.returncode
                runner["exit_code"] = rc
                runner["valid"] = rc == 0
                runner["status"] = "completed" if rc == 0 else "failed"
                if rc != 0:
                    runner["failure_reason"] = f"Hermes exited with status {rc}"
            except Exception as exc:  # noqa: BLE001
                runner.update(status="failed_to_start", valid=False, failure_reason=str(exc))
                print(f"[ERROR] Hermes execution failed to start: {exc}")

            history_path = eng_dir / "state" / "history.md"
            execution_dir = eng_dir / "evidence" / "executions"
            has_commands = False
            try:
                has_commands = bool(history_mod.load_history(eng_dir))
            except (OSError, ValueError):
                has_commands = False
            if not has_commands and history_path.exists():
                has_commands = any(
                    line.strip().startswith("-")
                    for line in history_path.read_text(
                        encoding="utf-8", errors="replace"
                    ).splitlines()
                )
            has_receipts = execution_dir.exists() and any(execution_dir.glob("*.json"))
            if runner["valid"] and not (has_commands and has_receipts):
                runner.update(
                    status="failed",
                    valid=False,
                    failure_reason="Hermes returned without producing benchmark execution evidence",
                )

    finished = datetime.now(UTC)
    runner["completed_at"] = finished.isoformat()
    runner["duration_seconds"] = round((finished - started).total_seconds(), 3)
    usage, usage_reason = _attribute_run_usage(
        baseline=usage_baseline, eng_dir=eng_dir, since=usage_since
    )
    runner["usage"] = usage
    if usage is None:
        runner["usage_status"] = "unavailable"
        runner["usage_reason"] = usage_reason

    lanes_dir = eng_dir / "state" / "lanes"
    sessions_path = eng_dir / "state" / "sessions.json"
    child_sessions_count = 0
    if sessions_path.is_file():
        try:
            sess_data = json.loads(sessions_path.read_text(encoding="utf-8"))
            if isinstance(sess_data, dict):
                children = sess_data.get("children") or sess_data.get("sessions") or {}
                child_sessions_count = len(children) if isinstance(children, (dict, list)) else 0
        except (OSError, ValueError):
            child_sessions_count = 0
    runner["delegation"] = {
        "lanes_count": sum(1 for _ in lanes_dir.glob("*.json")) if lanes_dir.is_dir() else 0,
        "sessions_file_present": sessions_path.is_file(),
        "child_sessions_count": child_sessions_count,
    }

    results: dict = {"schema_version": 2, "runner": runner, "valid": runner["valid"]}
    golden_path = REPO_ROOT / "benchmark" / "private" / "duck-store-golden.json"
    if golden_path.is_file():
        from benchmark.score import (  # noqa: PLC0415
            generate_markdown_summary,
            print_result,
            score_engagement,
        )

        print("\n=== PRIVATE GOLDEN EVALUATION ===")
        results.update(score_engagement(eng_dir, receipt_public_key=public_key_bytes))
        results["runner"] = runner
        results["valid"] = runner["valid"]
        results["benchmark_pass"] = bool(runner["valid"] and results["benchmark_pass"])
        print_result(results)
        markdown = generate_markdown_summary(results)
    else:
        results["evaluation"] = "pending_private_evaluator"
        markdown = "# Violin Benchmark Run\n\nPrivate evaluation pending.\n"

    (eng_dir / "results.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    (eng_dir / "results.md").write_text(markdown, encoding="utf-8")
    manifest.update(
        status=runner["status"],
        completed_at=finished.isoformat(),
        results_sha256=file_digest(eng_dir / "results.json"),
    )
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(f"Wrote benchmark results to {eng_dir / 'results.json'} and {eng_dir / 'results.md'}")

    write_optional_outputs(
        args.json_out,
        args.markdown_out,
        results,
        markdown,
        verbose=True,
    )
    if args.dry_run:
        return 0
    if not runner["valid"]:
        return 1
    return 0 if "benchmark_pass" not in results or results["benchmark_pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
