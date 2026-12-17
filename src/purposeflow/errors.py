"""Errors purposeflow can raise.

Each one has its own name so a test (or a person reading a stack trace)
can tell exactly what went wrong.
"""


class PurposeflowError(Exception):
    """Base class for every purposeflow error."""


class FlowViolation(PurposeflowError):
    """A job tried to use data for a purpose its label does not allow."""


class UnlabelledTableError(PurposeflowError):
    """A table has no label. We refuse to guess: unlabelled data is blocked."""


class UnknownTableError(PurposeflowError):
    """A job asked for a table that does not exist."""


class LabelFileError(PurposeflowError):
    """labels.json is malformed."""


class JobError(PurposeflowError):
    """A job's own code crashed. The crash is recorded in the audit log."""


class ApprovalFileError(PurposeflowError):
    """approvals.json is malformed."""
