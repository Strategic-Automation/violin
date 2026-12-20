"""Typed tool schemas for the violin_guard plugin using Pydantic v2."""

from __future__ import annotations

from ..core.engagement import state
from .schema_base import to_tool_schema as to_tool_schema
from .schema_base import validate_args as validate_args
from .schema_board_logs import (
    DecoyTrailEntryModel as DecoyTrailEntryModel,
)
from .schema_board_logs import (
    ObservationLogEntryModel as ObservationLogEntryModel,
)
from .schema_board_logs import (
    RecordBoardLogArgsModel,
)
from .schema_board_logs import (
    ResearchLogEntryModel as ResearchLogEntryModel,
)
from .schema_continuity import (
    RECORD_CHECKPOINT_SCHEMA as RECORD_CHECKPOINT_SCHEMA,
)
from .schema_continuity import (
    RecordCheckpointArgsModel as RecordCheckpointArgsModel,
)
from .schema_deferred import (
    MANAGE_DEFERRED_SCHEMA as MANAGE_DEFERRED_SCHEMA,
)
from .schema_deferred import (
    ActivateWhenInputModel as ActivateWhenInputModel,
)
from .schema_deferred import (
    ManageDeferredArgsModel as ManageDeferredArgsModel,
)
from .schema_execution import (
    ExecArgsModel,
    ExecBurstArgsModel,
    ExecCancelArgsModel,
    ExecStatusArgsModel,
    HeartbeatDoneArgsModel,
    RebindPendingBatchArgsModel,
    StatusArgsModel,
    TargetArgsModel,
)
from .schema_findings import (
    FindingClaimModel as FindingClaimModel,
)
from .schema_findings import (
    FindingRecordModel as FindingRecordModel,
)
from .schema_findings import (
    SubmitFindingArgsModel,
)
from .schema_records import (
    DispositionEntryInputModel as DispositionEntryInputModel,
)
from .schema_records import (
    NegativeConfidenceModel as NegativeConfidenceModel,
)
from .schema_records import (
    RecordDispositionsArgsModel,
)
from .schema_tasks import (
    HypothesisBatchItemModel as HypothesisBatchItemModel,
)
from .schema_tasks import (
    RecordHypothesisArgsModel,
    RecordPttArgsModel,
    ReviewBatchArgsModel,
)
from .schema_workers import (
    WORKER_CANCEL_SCHEMA as WORKER_CANCEL_SCHEMA,
)
from .schema_workers import (
    WORKER_COLLECT_SCHEMA as WORKER_COLLECT_SCHEMA,
)
from .schema_workers import (
    WORKER_SPAWN_SCHEMA as WORKER_SPAWN_SCHEMA,
)
from .schema_workers import (
    WORKER_STATUS_SCHEMA as WORKER_STATUS_SCHEMA,
)
from .schema_workers import (
    WORKER_STEER_SCHEMA as WORKER_STEER_SCHEMA,
)
from .schema_workers import (
    WorkerCancelArgsModel as WorkerCancelArgsModel,
)
from .schema_workers import (
    WorkerCollectArgsModel as WorkerCollectArgsModel,
)
from .schema_workers import (
    WorkerSpawnArgsModel as WorkerSpawnArgsModel,
)
from .schema_workers import (
    WorkerStatusArgsModel as WorkerStatusArgsModel,
)
from .schema_workers import (
    WorkerSteerArgsModel as WorkerSteerArgsModel,
)

# Dynamic Tool Schemas (Derived directly from Pydantic models via native model_json_schema)

RECORD_PTT_SCHEMA = to_tool_schema(RecordPttArgsModel)
RECORD_HYPOTHESIS_SCHEMA = to_tool_schema(RecordHypothesisArgsModel)
RECORD_BOARD_LOG_SCHEMA = to_tool_schema(RecordBoardLogArgsModel, name="violin_record_board_log")
SUBMIT_FINDING_SCHEMA = to_tool_schema(SubmitFindingArgsModel)
EXEC_SCHEMA = to_tool_schema(ExecArgsModel)
REVIEW_BATCH_SCHEMA = to_tool_schema(ReviewBatchArgsModel)
REBIND_PENDING_BATCH_SCHEMA = to_tool_schema(RebindPendingBatchArgsModel)
HEARTBEAT_DONE_SCHEMA = to_tool_schema(
    HeartbeatDoneArgsModel,
    description=(
        f"Call AFTER heartbeat review. Required clear sequence: 1) violin_status -> 2) violin_review_batch "
        f"(if pending batch exists) -> 3) violin_heartbeat_done(eng_dir=...). Re-read skills/pentest/SKILL.md "
        f"and review scope.yaml / state/ptt.md / hypotheses.md / state/history.md. Cadence is {state.COMMAND_INTERVAL}"
        " executed target commands; exploitation/post-exploitation/PRIVESC/FLAGS suppress"
        " heartbeat. Clears heartbeat lock so violin_exec may release the next command."
    ),
)
EXEC_BURST_SCHEMA = to_tool_schema(ExecBurstArgsModel, name="violin_exec_burst")
EXEC_STATUS_SCHEMA = to_tool_schema(ExecStatusArgsModel)
EXEC_CANCEL_SCHEMA = to_tool_schema(ExecCancelArgsModel)
TARGET_SCHEMA = to_tool_schema(TargetArgsModel, name="violin_target")
STATUS_SCHEMA = to_tool_schema(StatusArgsModel, name="violin_status")
RECORD_DISPOSITIONS_SCHEMA = to_tool_schema(
    RecordDispositionsArgsModel, name="violin_record_dispositions"
)
