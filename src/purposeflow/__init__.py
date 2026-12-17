"""purposeflow: a tiny information-flow-control engine for purpose limitation."""

from .approvals import Approval, load_approvals, save_approval
from .audit import AuditLog
from .engine import Engine, Mode
from .errors import (
    ApprovalFileError,
    FlowViolation,
    JobError,
    LabelFileError,
    PurposeflowError,
    UnknownTableError,
    UnlabelledTableError,
)
from .job import Job, job
from .labels import Label, combine
from .table import Table, load_dataset

__all__ = [
    "Approval",
    "ApprovalFileError",
    "AuditLog",
    "Engine",
    "FlowViolation",
    "Job",
    "JobError",
    "Label",
    "LabelFileError",
    "Mode",
    "PurposeflowError",
    "Table",
    "UnknownTableError",
    "UnlabelledTableError",
    "combine",
    "job",
    "load_approvals",
    "load_dataset",
    "save_approval",
]

__version__ = "0.1.0"
