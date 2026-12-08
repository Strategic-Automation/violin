"""Hypothesis-board log handlers (Observations, Research Log, Decoy Trail)."""

from __future__ import annotations

from ..core.engagement import board_logs, state
from .base import _eng_path, _json, _serialize_errors


@_serialize_errors
def handle_record_board_log(args, **kwargs):
    """Validate and atomically record structured board log entries onto ``hypotheses.md``.

    Only updates the dedicated ``Observations``, ``Research Log``, and ``Decoy Trail``
    sections; never modifies hypothesis records/status, target command authorization,
    research-attempt completion, or signed evidence.
    """
    eng_dir = args["eng_dir"]
    entries = args["entries"]
    board_path = _eng_path(eng_dir) / "hypotheses.md"
    with state.workflow_lock(eng_dir), state.lock_file(board_path):
        results = board_logs.record_board_logs(board_path, entries)
    return _json(
        "ok",
        results=[
            {
                "index": item.index,
                "entry_kind": item.entry_kind,
                "id": item.id,
                "action": item.action,
            }
            for item in results
        ],
    )
