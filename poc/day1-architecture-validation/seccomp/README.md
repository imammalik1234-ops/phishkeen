# Candidate no-IP profile

`prepare.py` vendors the official Moby default profile and its license, records
the source SHA-256, and derives `no-ip.json`. Reuse the saved files on reruns;
do not fetch a moving upstream silently. This is an x86-64 POC only.

The candidate retains default-deny behavior, removes all existing socket creation
allow rules, and permits `socket`/`socketpair` only for AF_UNIX (family 1).
It denies multiplexed `socketcall`, io_uring, `pidfd_getfd`, and ancillary-message
receive paths to reduce alternate socket/descriptor acquisition paths. It is not
a complete production syscall review. It is a separate vendored policy, not a
claim that it exactly matches this Engine's compiled-in policy.

Network-none is used as a second boundary. Tests use only loopback, Unix IPC,
and DNS failure under the applied filter; no external endpoint is contacted.
Application and worker inherited descriptors are examined separately. A finite
set of syscall tests does not prove protection against every kernel vulnerability.

Upstream: https://github.com/moby/profiles (license retained alongside snapshot).
