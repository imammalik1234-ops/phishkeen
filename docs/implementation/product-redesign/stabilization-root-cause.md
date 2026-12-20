# Parser timeout stabilization

The preserved failed investigations were caused by the application's absolute
job-admission deadline expiring, rather than a demonstrated infinite MIME/HTML
parse. The actual diagnostic records at 2026-12-20 00:46:02 UTC and 00:49:56 UTC
contain `WORKER_ANALYSIS_LIMIT` followed by `ANALYSIS_TIMEOUT`. The latter is
raised by `Admission.check_deadlines()`. `Manager.execute()` subsequently creates
application-owned `parser_timeout` coverage through its existing safe fallback.
That label alone does not identify which part of the job consumed the budget.

The 15-second admission budget includes input delivery, child startup, analysis,
authenticated result transfer and control-message admission. Every control
message used the generic 21-alternative `WorkerMessage.oneOf` validator. Each
branch validates most common envelope fields even when its message type cannot
match. Multiple ACKs, grants and observations magnify that cost. These checks
run in the fixed 0.5-CPU application/worker containers. The overhead made an
otherwise small suspicious investigation sensitive to scheduling contention.

The exact synthetic suspicious message completed MIME/static processing in
0.015 seconds in one bounded profile, and 0.033 seconds in another; trusted
module startup took 2.30 and 3.27 seconds. These are diagnostic samples, not
latency guarantees. A same-process, same-schema comparison under the production
0.5-CPU/512-MiB/32-PID/no-network/seccomp controls measured 100 generic message
validations at 2.606 seconds wall / 1.300 seconds CPU, versus 0.214 seconds wall /
0.117 seconds CPU for the correction: approximately 91% less validation CPU.
The benchmark uses synthetic heartbeat envelopes, never credentials or emails.

## Targeted correction

`validation.worker_validators()` builds a cached index from the existing trusted
schema. Each alternative must be an object requiring a distinct string `type`
constant. Only that alternative can satisfy `oneOf`. Validation follows a local
reference to the original branch, retaining the complete payload/envelope schema,
formats, closed fields and all nested references. Unknown/missing/non-string
types fail. If a future schema makes branches overlap or adds outer constraints,
index construction fails closed instead of silently changing semantics.

No schema, HMAC, identity, sequence, scope, provenance, binary-integrity or
backpressure check is removed. No deadline, CPU, memory, process, output or
network limit is increased. The child still runs through the fixed disposable
parser/analysis process and its process limits. The approved UI is unchanged.

Four new contract tests compare the optimized validator with the unchanged full
schema for all 21 valid message variants, missing/extra fields, invalid payloads,
scope/auth/sequence types and malformed discriminators. They also verify that
schema changes invalidating the disjointness assumption fail closed. The real
socket regression adds the exact suspicious input and requires completed,
elevated, evidence-linked output under the original job budget. Its socket is
closed before joining a worker after failure, preventing a failed assertion from
leaving the test waiting indefinitely.

## Evidence and current scope

- [Validation cost comparison](../../../reports/product-redesign/batch1/stabilization-validation-cost.json)
- [Corrected-image native email workflows](../../../reports/product-redesign/batch1/stabilization-native-analysis.json)
- [45 native Chrome product checks](../../../reports/product-redesign/batch1/stabilization-product-browser.json)
- [Running-image and database verification](../../../reports/product-redesign/batch1/stabilization-deployment.json)

The earlier failed reports are retained. A quiet baseline retry also passed all
four email cases, confirming intermittency rather than an always-failing message.
This correction addresses measured protocol overhead; it does not guarantee
completion under arbitrary host starvation. Deadlines must continue producing
explicit incomplete coverage when genuinely exceeded. Final regression/runtime/
security results and remaining professional release gates are recorded separately
in the stabilization readiness report.
