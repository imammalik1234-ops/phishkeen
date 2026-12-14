# Investigation and run lifecycle

The application owns every authoritative transition. Worker messages are inputs
to decisions, not commands to change an investigation state. `transition` takes
an application event and rejects worker authority, unknown states, and invalid
events. `lifecycle.json` is the exact machine-readable table.

Investigation creation allocates an investigation and initial run, both
`awaiting_input`. The investigation's status is a projection of `current_run_id`;
`run_ids` is append-only (v1 hard limit 128). No arbitrary direct status update is
allowed. A run owns its frozen configuration, manifest and snapshots. Only the
current run changes the displayed status; historical runs remain unchanged.

| Current state | Event → next state |
|---|---|
| awaiting_input | input_started → receiving; cancel_requested → cancelling; fatal → failed |
| receiving | input_finalized → queued; upload_aborted/fatal → failed; cancel_requested → cancelling |
| queued | dispatch → running; fatal → failed; cancel_requested → cancelling |
| running | worker_terminal → finalizing; fatal → failed; cancel_requested → cancelling; worker_lost/lease_expired → interrupted |
| finalizing | commit_completed → completed; commit_partial → partial; fatal → failed; cancel_requested → cancelling; worker_lost → interrupted |
| cancelling | cancel_confirmed → cancelled; worker_lost/lease_expired → interrupted |
| completed, partial, failed, cancelled, interrupted | terminal; no new work or reassessment transition |

`input_finalized` requires a completely received/admitted input, actual byte-limit
enforcement, independent original-byte SHA-256, successful finalization, a queue
reservation, and frozen effective configuration. A partial upload cannot queue.
`dispatch` requires a fresh authenticated ready generation and valid lease;
started_at and generation become non-null together. Queued/receiving/awaiting
runs have no started_at or assigned worker. Terminal runs require ended_at;
successful completed/partial runs require an assessment reference. Times must be
ordered created ≤ started ≤ ended when present.

`worker_terminal` only starts finalization. `completed` means every planned
coverage record is completed; `partial` means an assessment was committed with
known missing/unsupported/failed/limited inspection. No state means “safe.”
`failed` means the application cannot produce a usable completed/partial
assessment. `interrupted` means unfinished execution lost continuity. Analyzer
coverage is a separate enum: completed, partial, unsupported, encrypted, failed,
skipped, limit_exceeded. For example, an encrypted attachment does not transition
the entire investigation to an `encrypted` lifecycle state.

## Restart, disappearance, cancellation and replay

At application startup, terminal states and awaiting_input remain unchanged.
Receiving, queued, running, finalizing and cancelling become interrupted. Leases
are revoked, app epoch rotates, and temporary objects are reconciled before new
dispatch. Do not resume uploads or automatically retry work in an old run.
Reanalysis is a new run and requires independently available preserved input.

Application transitions, cancellation and durable completion MUST be serialized
under the same run transaction/lock. If completion commits first, cancellation
returns CANCEL_CONFLICT (409) and cannot undo the snapshot. If cancellation wins
before durable completion, revoke the lease for new observations, discard
unverified streams, retain already admitted observations as unverified evidence,
and prevent the pending successful completion from committing. The worker may
send a cancelled/failed terminal outcome; the application commits an explicitly
incomplete snapshot if useful and confirms cancelled only once termination is
confirmed. If termination cannot be established, interrupted is appropriate;
silence is not proof that descendants stopped.

The admission reference model's phase `finalizing` is internal protocol state,
not permission for the worker to write the lifecycle state. Its cancellation
method also invalidates a terminal response that was accepted but not committed.
A duplicate accepted terminal has no state effect. An exact duplicate after
commit returns the original snapshot ID/digest; altered replay is rejected. A
reconnection with an old epoch/generation cannot revive a run. Loss before commit
never produces a committed acknowledgement. Loss after commit cannot erase or
duplicate that snapshot.

Validated byte records and schema/reference-checked analyzer observations may
survive cancellation/interruption. Unverified chunks, rejected observations,
invented object relationships and partially decoded buffers cannot become
evidence. Surviving findings keep their original uncertainty and analyzer trust;
they do not establish a successful assessment or cleanliness.
