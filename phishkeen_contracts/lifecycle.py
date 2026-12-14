"""Application-owned pure state model; no persistence implementation."""
from .validation import ContractError, ROOT, require
import json

TERMINAL = frozenset({"completed", "partial", "failed", "cancelled", "interrupted"})
TRANSITIONS = {
    "awaiting_input": {"input_started": "receiving", "cancel_requested": "cancelling", "fatal": "failed"},
    "receiving": {"input_finalized": "queued", "cancel_requested": "cancelling", "upload_aborted": "failed", "fatal": "failed"},
    "queued": {"dispatch": "running", "cancel_requested": "cancelling", "fatal": "failed"},
    "running": {"worker_terminal": "finalizing", "cancel_requested": "cancelling", "fatal": "failed", "worker_lost": "interrupted", "lease_expired": "interrupted"},
    "finalizing": {"commit_completed": "completed", "commit_partial": "partial", "cancel_requested": "cancelling", "fatal": "failed", "worker_lost": "interrupted"},
    "cancelling": {"cancel_confirmed": "cancelled", "worker_lost": "interrupted", "lease_expired": "interrupted"},
}


def transition(state, event, *, actor):
    require(actor == "application", "STATE_AUTHORITY")
    require(state in TRANSITIONS or state in TERMINAL, "UNKNOWN_STATE")
    if event == "application_restart":
        return state if state in TERMINAL or state == "awaiting_input" else "interrupted"
    if state in TERMINAL:
        raise ContractError("TERMINAL_IMMUTABLE")
    require(event in TRANSITIONS[state], "INVALID_TRANSITION")
    return TRANSITIONS[state][event]


OBJECT_TRANSITIONS = {
    "staging": {"finalized_unreferenced", "pending_delete"},
    "finalized_unreferenced": {"available", "pending_delete"},
    "available": {"pending_delete", "expired", "missing", "corrupt"},
    "expired": {"pending_delete"}, "pending_delete": {"deleted"},
    "missing": {"available", "pending_delete"}, "corrupt": {"available", "pending_delete"}, "deleted": set(),
}


def object_transition(state, target, *, independently_verified=False):
    require(target in OBJECT_TRANSITIONS.get(state, ()), "OBJECT_STATE")
    if state in {"missing", "corrupt"} and target == "available":
        require(independently_verified, "RESTORE_NOT_VERIFIED")
    return target


def write_catalog():
    (ROOT / "lifecycle.json").write_text(json.dumps({"version": "1.0.0", "owner": "application", "terminal": sorted(TERMINAL),
        "transitions": TRANSITIONS, "restart": "terminal/awaiting_input unchanged; all other states interrupted",
        "object_transitions": {key: sorted(value) for key, value in OBJECT_TRANSITIONS.items()}}, indent=2) + "\n")
    (ROOT / "persistence.json").write_text(json.dumps({"version":"1.0.0", "object_transitions":{key:sorted(value) for key,value in OBJECT_TRANSITIONS.items()},
        "deletion_task_transitions":{"pending":["running"], "running":["retry","completed"], "retry":["running"], "completed":[]},
        "scratch_transitions":{"fresh":["in_use","discarded"], "in_use":["discarded"], "discarded":[]},
        "default_source_retention":"temporary", "default_preserve_evidence":False,
        "saved_report_retention_days":{"value":30,"status":"proposed_configurable_default"},
        "preserved_retention_unset":"preservation must be rejected until explicitly configured",
        "automatic_external_backup":False},indent=2)+"\n")


if __name__ == "__main__": write_catalog()
