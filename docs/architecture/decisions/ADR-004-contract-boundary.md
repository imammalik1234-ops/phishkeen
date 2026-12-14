# ADR-004 Day 2 contract boundary clarification

Status: protocol/identity interfaces specified; runtime orchestration **unapproved**.

## Batch 2 decision — 14 December 2026

The project owner explicitly approved Option A: a dedicated trusted host-side
lifecycle controller and a fresh worker container for each investigation. This
supersedes the unapproved status above; the original decision text below remains
historical. Implementation and qualification are required before release.

The controller alone may access the existing rootless Docker daemon. Application,
ingress and worker containers receive neither its socket nor arbitrary Docker
operations. Application requests select only bounded lifecycle operations and
application-owned investigation identifiers. Image, command, environment, mounts
and resource configuration are fixed by trusted host configuration. Fresh keys
are delivered through private provisioning channels, never command arguments,
logs, environment variables, browser APIs or persistent reports.

Controller compromise grants control over the rootless daemon and assets owned
by its host account. Rootless operation does not eliminate host risk. The
controller, host account, daemon, kernel, image/build supply chain, credentials
and fixed configuration are part of the trusted computing base.

## Historical Day 2 record (unchanged)

The approved three-container topology and provisional one-investigation-per-worker-
lifetime direction are unchanged. Day 1 disposable replacement commands were tests,
not an approved installed host controller. No controller, Docker socket grant,
persistent-supervisor fallback or production deployment is added by Day 2.

Contracts require a trusted registration provider to associate generation, expected
image identity and fresh key before authenticated readiness. Registration and
lease fields are stable independently of the future provider's implementation.
Until a human approves the lifecycle and secure provisioning mechanism, live
dispatch must fail closed. In-memory contract tests use explicit synthetic
Registration objects; they do not attest actual container identity or deliver keys.

The exact remaining human decision is whether to approve a host-side lifecycle
controller with its host privileges, or explicitly revise ADR-004 to a persistent
supervisor model with its weaker cross-investigation reset boundary and separately
demonstrated descendant containment. Day 2 selects neither. Browser/LAN gates and
the no-I/O-throttling limitation from the unchanged Day 1 report also remain.
