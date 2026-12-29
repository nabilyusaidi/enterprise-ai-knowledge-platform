"""Database access and migrations."""

from knowledge_platform.storage.action_cases import (
    ActionCaseExistsError,
    ApprovalQueue,
    OutdatedActionCaseError,
    StoredActionCaseError,
    add_action_case,
    load_action_case,
    load_approval_queue,
    save_action_case,
)
from knowledge_platform.storage.connector_positions import DatabaseCheckpointStore
from knowledge_platform.storage.database import create_database_engine, describe_database_error
from knowledge_platform.storage.documents import (
    Chunk,
    ChunkedDocument,
    delete_documents,
    delete_missing_documents,
    load_documents,
    store_documents,
)
from knowledge_platform.storage.jobs import (
    AddedJob,
    ClaimedJob,
    ClaimLostError,
    FailedJob,
    JobStatus,
    NewJob,
    add_job,
    claim_job,
    extend_claim,
    fail_job,
    fail_used_up_jobs,
    finish_job,
    has_open_job,
    remove_ended_jobs,
    retry_job,
)
from knowledge_platform.storage.record_search import count_records, search_records
from knowledge_platform.storage.records import (
    delete_missing_records,
    delete_records,
    load_records,
    store_records,
)
from knowledge_platform.storage.schema import metadata
from knowledge_platform.storage.settings import (
    DatabaseAccount,
    DatabaseSettings,
    DatabaseSettingsError,
    load_database_settings,
)

__all__ = [
    "ActionCaseExistsError",
    "AddedJob",
    "ApprovalQueue",
    "Chunk",
    "ChunkedDocument",
    "ClaimLostError",
    "ClaimedJob",
    "DatabaseAccount",
    "DatabaseCheckpointStore",
    "DatabaseSettings",
    "DatabaseSettingsError",
    "FailedJob",
    "JobStatus",
    "NewJob",
    "OutdatedActionCaseError",
    "StoredActionCaseError",
    "add_action_case",
    "add_job",
    "claim_job",
    "count_records",
    "create_database_engine",
    "delete_documents",
    "delete_missing_documents",
    "delete_missing_records",
    "delete_records",
    "describe_database_error",
    "extend_claim",
    "fail_job",
    "fail_used_up_jobs",
    "finish_job",
    "has_open_job",
    "load_action_case",
    "load_approval_queue",
    "load_database_settings",
    "load_documents",
    "load_records",
    "metadata",
    "remove_ended_jobs",
    "retry_job",
    "save_action_case",
    "search_records",
    "store_documents",
    "store_records",
]
