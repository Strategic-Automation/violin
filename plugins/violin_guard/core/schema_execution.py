"""Execution and engagement lifecycle argument models."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

ALLOWED_READY_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})


def normalize_ready_host(value: str) -> str:
    """Validate that a local readiness probe host targets loopback only."""
    if not isinstance(value, str):
        raise ValueError("ready_host must be a string")
    normalized = value.strip().lower()
    if normalized not in ALLOWED_READY_HOSTS:
        raise ValueError("ready_host must be a loopback host ('127.0.0.1', '::1', or 'localhost')")
    return normalized


class RebindPendingBatchArgsModel(BaseModel):
    """Explicitly rebind a completed pending batch to the sole active phase-compatible PTT task. This does not review or unlock the batch."""

    model_config = ConfigDict(extra="forbid")

    eng_dir: str
    batch_id: str
    current_task_id: str
    replacement_task_id: str
    note: str = Field(..., description="Operator reason for rebinding")
    confirm: bool = Field(..., description="Must be explicitly true")


class HeartbeatDoneArgsModel(BaseModel):
    """Call AFTER heartbeat review. Clear sequence: 1) violin_status -> 2) violin_review_batch (if pending batch exists) -> 3) violin_heartbeat_done(eng_dir=...)."""

    model_config = ConfigDict(extra="forbid")

    eng_dir: str = Field(..., description="Engagement directory")


class ExecArgsModel(BaseModel):
    """Authorize and execute one target command using any installed non-interactive Kali/Parrot CLI tool; there is no binary allowlist. Commands execute under POSIX shell (/bin/sh, dash on Debian/Ubuntu containers). Builtins like 'source' do not exist in POSIX shell ('source: not found'); use '. vars.sh' or 'export $(cat vars.sh)' / 'export $(grep -v "^#" vars.sh | xargs)' to load session variables. Multi-command syntax (&&, ;) is supported, but bash-isms (source, [[ ]], <()) will fail. Bare curl calls may have '-i' injected on stdout (or '-w' when writing body to a file) and wget may have '-S' injected (see requested_command/command_note in the result). Requires one unambiguous [~] PTT task. Scope, phase, hypothesis, history, evidence, timeout, and sync gates still apply, and runtime requirements such as installation, root, hardware, services, GUI, or a TTY are not bypassed. The tool appends exact command history but never updates PTT progress. Hard BLOCK and sync_required never create a process."""

    model_config = ConfigDict(extra="forbid")

    eng_dir: str
    scope: str = Field(
        "",
        description="Optional filesystem path to scope.yaml; omit to use the engagement's canonical scope/scope.yaml",
    )
    phase: str
    command: str = Field(
        ..., description="Exact on-target command for any installed CLI executable"
    )
    target: str = Field(..., description="Explicit primary target host/IP/URL")
    session_id: str = ""
    backend: Literal["auto", "local", "docker"] = "auto"
    timeout_seconds: int = Field(
        180,
        ge=1,
        le=1800,
        description="Command deadline; long foreground timeouts require background=true and tracked status/cancel",
    )
    cwd: str = Field("", description="Engagement-relative working directory")
    label: str = ""
    evidence_outputs: list[str] = Field(
        default_factory=list,
        description=(
            "Engagement-relative files beneath evidence/ that this command will create or "
            "update. The files the command actually writes are hashed into its signed "
            "execution receipt. Use this for scripts and tools that write evidence outside "
            "captured stdout/stderr."
        ),
    )
    background: bool = Field(
        False,
        description=(
            "Run as a tracked background process; use status/cancel for lifecycle management"
        ),
    )
    reduce_output: bool = Field(
        False,
        description=(
            "Opt-in deterministic post-execution reduction of produced evidence_outputs "
            "into bounded navigation summaries (advisory only; raw evidence and receipts "
            "remain authoritative for findings)."
        ),
    )
    reducer_max_items: int = Field(
        50,
        ge=1,
        le=200,
        description="Maximum items returned per reduced output when reduce_output is true.",
    )
    startup_window_seconds: float = Field(
        0.0,
        ge=0.0,
        le=30.0,
        allow_inf_nan=False,
        description=(
            "Optional bounded startup observation window in seconds (0-30) for "
            "background=true executions to detect early exit or bind failures"
        ),
    )
    ready_port: int | None = Field(
        default=None,
        ge=1,
        le=65535,
        description=(
            "Optional local TCP port (1-65535) to probe for readiness on ready_host "
            "when background=true"
        ),
    )
    ready_host: str = Field(
        "127.0.0.1",
        description=(
            "Loopback host for local TCP readiness probing when ready_port is set "
            "('127.0.0.1', '::1', or 'localhost' only)"
        ),
    )
    ready_timeout_seconds: float = Field(
        5.0,
        ge=0.5,
        le=30.0,
        allow_inf_nan=False,
        description=(
            "Bounded TCP readiness timeout in seconds (0.5-30) when background=true "
            "and ready_port is set"
        ),
    )

    @field_validator("ready_host", mode="after")
    @classmethod
    def _validate_ready_host(cls, value: str) -> str:
        return normalize_ready_host(value)


class ExecBurstArgsModel(BaseModel):
    """Bounded command batch. Each command runs in a separate process; shell variables, exports, and directory changes do not carry to the next entry. Put dependent shell steps in one command. Preflight denies the whole batch before execution when any command requires review, unless HERMES_YOLO_MODE=1; hard blocks are always denied. Requires one unambiguous [~] PTT task. Every completed command is appended to history automatically, but the executor never updates PTT progress. Review the batch once with violin_review_batch. Sync credit limits per phase apply (Recon: 10, Vuln Research: 10, Exploitation/Post-Exploitation/PRIVESC/FLAGS: 20 per sync window) and are shared across execution tools. If a burst is denied with 'insufficient sync credit for burst: need N, have M', split the command set into smaller bursts (size <= M) and review the batch via violin_review_batch to refresh sync credit. A burst is denied with 'skill receipt binding belongs to a different session' when session_id does not match the session that viewed the skill, so read the value from violin_status.skill.session_id instead of inventing a label. Use for recon and exploit/race batches; never raw terminal for targets."""

    model_config = ConfigDict(extra="forbid")

    eng_dir: str = Field(
        ...,
        description="engagement dir; enables one-time sync-lock arming on the last command",
    )
    phase: str = Field(
        ...,
        description="engagement phase: recon|vuln-research|exploitation|post-exploitation",
    )
    target: str = Field(..., description="Explicit primary target shared by the batch")
    commands: list[str] = Field(
        default_factory=list,
        description="inline newline-free commands, PRE-APPROVED AS A BATCH by the operator; preferred over commands_file",
    )
    commands_file: str = Field(
        "",
        description=(
            "optional engagement-relative path to a newline-delimited regular file; absolute, "
            "symlinked, and escaping paths are rejected"
        ),
    )
    scope: str = Field("", description="path to scope.yaml")
    session_id: str = Field(
        "",
        description=(
            "session bound to the skill-load gate; read it from "
            "violin_status.skill.session_id - a burst is denied when it differs from the "
            "session that viewed the skill"
        ),
    )
    label: str = Field("", description="optional batch label for logging")
    backend: Literal["auto", "local", "docker"] = "auto"
    timeout_seconds: int = Field(
        180,
        ge=1,
        le=1800,
        description="Per-command maximum, clamped to Hermes' remaining foreground batch budget; exhausted budgets stop before the next command",
    )
    cwd: str = Field("", description="Engagement-relative working directory")
    continue_on_error: bool = Field(
        False,
        description=(
            "Continue executing remaining commands when a command returns a non-zero exit code "
            "(set true for probe bursts where grep/401/404 non-zero exits are expected; default "
            "false stops the burst on the first non-zero exit)."
        ),
    )
    evidence_outputs: list[str] = Field(
        default_factory=list,
        description=(
            "engagement-relative evidence files this batch may write (same paths you would "
            "pass to violin_exec). Bursts are approved as one batch, so declare the union of "
            "requested outputs; each command's evidence_paths.manifest and receipt identify "
            "only files that command actually wrote and sealed. Pair each cited file with "
            "that command's receipt when calling violin_submit_finding; a requested output "
            "that was not written is not authenticated evidence."
        ),
    )
    background: bool = Field(
        False,
        description=(
            "run the burst in a tracked background job and return immediately with a "
            "burst_id instead of blocking on the foreground budget"
        ),
    )
    max_parallel: int = Field(
        1,
        ge=1,
        le=16,
        description=(
            "Maximum concurrent commands within the engagement target concurrency limit. "
            "Requires omitting burst-level evidence_outputs when > 1 (keep max_parallel=1 "
            "when declaring shared evidence_outputs)."
        ),
    )


class ExecStatusArgsModel(BaseModel):
    """Read the receipt for an execution owned by this engagement."""

    model_config = ConfigDict(extra="forbid")

    eng_dir: str
    execution_id: str


class ExecCancelArgsModel(BaseModel):
    """Cancel only the exact tracked process group for a running execution."""

    model_config = ConfigDict(extra="forbid")

    eng_dir: str
    execution_id: str


class TargetArgsModel(BaseModel):
    """Resolve the canonical in-scope target for the engagement from scope.yaml (kills hardcoded-IP fragility: a box reset just edits scope.yaml, not every command in history). Query by --host (in-scope IP/CIDR) or --role (named role from scope.yaml targets.roles, e.g. 'web'). Returns the ip/url/host field, plus route-aware callback_diagnostics when callback_host is supplied or callback_hosts is configured. The agent should run THIS to get the target, then interpolate the result into the actual command instead of hardcoding an IP."""

    model_config = ConfigDict(extra="forbid")

    eng_dir: str = Field(
        ..., description="engagement dir (required; target resolution is engagement-scoped)"
    )
    scope: str = Field("", description="explicit scope.yaml path (else $ENG_DIR/scope/scope.yaml)")
    host: str = Field("", description="in-scope IP/CIDR to resolve")
    role: str = Field("", description="named role from scope.yaml targets.roles (e.g. web)")
    field: Literal["ip", "url", "host"] = Field("ip", description="what to print (default ip)")
    callback_host: str = Field(
        "",
        description=(
            "optional proposed callback IP/host to check against local routing and "
            "assessment_hosts.callback_hosts without sending target traffic"
        ),
    )


class StatusArgsModel(BaseModel):
    """Read-only status for the required engagement directory (pass ``eng_dir``), current task and phase, command requirements, pending commands, blockers, exact next actions, skill-load and heartbeat state, phase-aware sync credit, and runtime/preflight diagnostics. Optionally pass ``tool_goal`` or ``tool_category`` for an on-demand bounded tool selection slice."""

    model_config = ConfigDict(extra="forbid")

    eng_dir: str = Field(
        ..., description="Required engagement directory, e.g. violin_status(eng_dir='$ENG_DIR')"
    )
    tool_goal: str = Field(
        "",
        description=(
            "Optional goal query for on-demand bounded tool selection "
            "(e.g. 'tls cipher audit' or 'http directory fuzzing')"
        ),
    )
    tool_category: str = Field(
        "",
        description=(
            "Optional category filter for on-demand bounded tool selection "
            "(e.g. 'recon', 'web-discovery', 'network-services')"
        ),
    )
