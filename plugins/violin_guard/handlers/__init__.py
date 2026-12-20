"""Hermes tool handlers."""

from __future__ import annotations

from .board_log_handlers import handle_record_board_log
from .continuity_handlers import handle_record_checkpoint
from .deferred_handlers import handle_manage_deferred
from .exec_handlers import (
    handle_exec,
    handle_exec_burst,
    handle_exec_cancel,
    handle_exec_status,
    handle_heartbeat_done,
)
from .finding_handlers import handle_submit_finding
from .hypothesis_handlers import handle_record_hypothesis
from .ptt_handlers import (
    handle_rebind_pending_batch,
    handle_record_ptt,
    handle_review_batch,
)
from .record_handlers import handle_record_dispositions
from .target_handlers import handle_status, handle_target
from .worker_handlers import (
    handle_worker_cancel,
    handle_worker_collect,
    handle_worker_spawn,
    handle_worker_status,
    handle_worker_steer,
    set_subagent_lifecycle_resolver,
)

__all__ = [
    "handle_exec",
    "handle_exec_burst",
    "handle_exec_cancel",
    "handle_exec_status",
    "handle_heartbeat_done",
    "handle_manage_deferred",
    "handle_record_board_log",
    "handle_record_checkpoint",
    "handle_submit_finding",
    "handle_rebind_pending_batch",
    "handle_record_dispositions",
    "handle_record_hypothesis",
    "handle_record_ptt",
    "handle_review_batch",
    "handle_status",
    "handle_target",
    "handle_worker_cancel",
    "handle_worker_collect",
    "handle_worker_spawn",
    "handle_worker_status",
    "handle_worker_steer",
    "set_subagent_lifecycle_resolver",
]
