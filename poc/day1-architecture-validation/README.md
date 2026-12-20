# Architecture security test fixtures

This directory retains small synthetic protocol and browser-guard tests, plus
the pinned AF_UNIX-only seccomp profile used by the rootless container
controller. The tests are run as part of the repository regression suite:

```sh
.venv/app/bin/python -B -m unittest discover -s poc/day1-architecture-validation/tests -v
```

The Python modules here are isolated reference fixtures. The supported
application is implemented in `phishkeen_app/`, `phishkeen_runtime/`,
`phishkeen_input/`, `phishkeen_parser/`, `phishkeen_analysis/` and
`phishkeen_contracts/`.
