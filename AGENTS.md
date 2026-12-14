# PhishKeen working instructions

Preserve existing user work, datasets and historical verification evidence.
Continue the approved three-container architecture plus a dedicated trusted
host-side lifecycle controller; containers must never receive Docker API access.

The project owner explicitly authorized Git checkpoints and remote backups on
14 December 2026. This supersedes older instructions against commits and pushes.

- Checkpoint substantial coherent milestones, aiming for 30–60 minutes during implementation.
- Run relevant tests before each checkpoint; use `python3 -B tools/test_all.py` for aggregate regression checks.
- Stage explicit reviewed paths. Never use indiscriminate `git add .`.
- Run `python3 -B tools/audit_git_checkpoint.py` and inspect the staged diff before committing.
- Never stage credentials, keys, raw messages, private datasets/derivatives, ML binaries, databases or runtime state.
- Use conventional commit messages and immediately push verified checkpoints to the current development branch.
- Verify the remote branch SHA and report SHA, message, tests and push verification after each checkpoint.
- Never force-push, reset/discard work, rewrite history, or merge into main without explicit authorization.
- After interruption, inspect branch history and the working tree before resuming.

Checkpointing should not interrupt independent implementation work unnecessarily.
