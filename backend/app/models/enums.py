"""String enums. Stored as plain strings in the database (no DB enum migrations)."""

from enum import StrEnum


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class AlertStatus(StrEnum):
    OPEN = "open"
    INVESTIGATING = "investigating"
    CONTAINED = "contained"
    RESOLVED = "resolved"


class Disposition(StrEnum):
    TRUE_POSITIVE = "true_positive"
    BENIGN_TRUE_POSITIVE = "benign_true_positive"
    FALSE_POSITIVE = "false_positive"


class EventType(StrEnum):
    PROMPT_SUBMITTED = "prompt_submitted"
    FILE_READ = "file_read"
    FILE_WRITE = "file_write"
    SHELL_EXECUTION = "shell_execution"
    GIT_OPERATION = "git_operation"
    DEPENDENCY_OPERATION = "dependency_operation"
    API_REQUEST = "api_request"
    NETWORK_CONNECTION = "network_connection"
    # Bandit B105 flags the next name as a password; it is an event type. Same for SECRET_EXPOSURE below.
    SECRET_DETECTED = "secret_detected"  # nosec B105


class Category(StrEnum):
    """Threat categories, as listed in docs/alerting-and-response.md."""

    PROMPT_INJECTION = "prompt_injection"
    SECRET_EXPOSURE = "secret_exposure"  # nosec B105
    DEPENDENCY_CONFUSION = "dependency_confusion"
    UNAUTHORIZED_EXECUTION = "unauthorized_execution"
    DATA_EXFILTRATION = "data_exfiltration"
    MALICIOUS_GIT_ACTIVITY = "malicious_git_activity"


class Sensitivity(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class ResponseAction(StrEnum):
    QUARANTINE_FLAG = "quarantine_flag"
    SOC_WEBHOOK = "soc_webhook"
    AUDIT_LOG = "audit_log"
    ANALYST_QUEUE = "analyst_queue"


class ResponseStatus(StrEnum):
    PENDING_APPROVAL = "pending_approval"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    SKIPPED = "skipped"
