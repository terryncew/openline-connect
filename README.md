# OpenLine Connect

**Let an AI agent request a business action without giving the agent
control over the business's authorization policy.**

OpenLine Connect lets the receiving business decide which exact action
an agent may take, commit a permitted local record update once even
when the request is replayed, and produce a signed decision history a
different computer can audit. The runnable demo creates a grant, executes
a local update, replays the request and verifies the outcome offline.

Connect is the business-facing receiver in OpenLine. [Wallet](https://github.com/terryncew/openline-wallet)
preserves owner-controlled authority; [Bureau](https://github.com/terryncew/openline-bureau)
inspects consequence evidence; [Living Projects](https://github.com/terryncew/openline-living-projects)
preserves accepted project work. These are complementary components,
not a claim of a qualified integrated production deployment.

**Developer preview:** fictional SQLite-local effects on a trusted
host; no real funds, provider credentials, external side effects or
approved ChatGPT directory plugin. See [security and limits](docs/SECURITY.md).

[Run the demo](#one-command-fictional-smoke-test) · [Try the local MCP workflow](#four-commands)

## Four commands

Use Python 3.11+. After cloning the standalone public source into a directory with Python 3.11+ and package-index access:

```bash
python -m venv .venv
. .venv/bin/activate
python -m pip install ".[mcp]"
openline-connect init --home .openline
openline-connect allow --home .openline --action record.update --target customer-1 --value approved --amount-cents 100 --ttl-seconds 300
openline-connect serve --home .openline
# After an MCP client invokes openline_execute_protected_action using the grant JSON:
openline-connect verify --home .openline --seller-public <PINNED_PUBLIC_KEY_FROM_INIT>
```

`init` grants nothing and prints a receiver public key; pin that key outside any returned receipt. `allow` writes a fictional agent's signed request into `.openline/grants/`. The official SDK server uses local stdio and waits for a client. Run `serve` under an MCP client configured for that command; it doesn't silently execute an operation. `verify` returns a nonzero exit code when no receipt exists, the signature is wrong or the expected history is missing. Initial README docs do **not** promise a one-click ChatGPT connection.

## One-command fictional smoke test

```bash
openline-connect demo
python -m unittest discover -s tests -v
```

The demo creates fresh receiver and fictional buyer keys and a temporary receiver-signed grant, commits one local record update, safely replays it and verifies the signed history offline. It does not contact a chain, facilitator, provider or outside organization.

## Test a source checkout before installing

Python 3.11+ and `cryptography` are required. From the repository root:

```bash
python -m pip install 'cryptography>=42,<51'
python scripts/run_tests.py
PYTHONPATH="$PWD/src" python -m openline_connect.cli demo
```

The test runner supplies an absolute source path to subprocesses, including
those started from a temporary directory. It also works when invoked by its
absolute filename from another directory. The public package remains rc2;
`unified-demo` and Accept conformance belong to a separate candidate and are
not commands in this release.

## Security and limits

All exposed MCP execute tools go through the default-deny SQLite engine. Authorized effects are **SQLite-local**, within one trusted host, and concurrent retry protection is bounded by that transaction. The package cannot protect against a privileged operator, direct database writes or effects in external systems. A signature proves that the receiver made a claim and that an observer's pinned key can validate it; it does not independently prove delivery, payment settlement or historical completeness without a pinned expected head.

An MCP SDK is required for `serve`. The `--fallback-stdio` option is a test-only JSON-RPC fixture and is **not** MCP conformance evidence. Public ChatGPT connector eligibility and permissions must be checked separately. See `docs/SECURITY.md`, `docs/COMPATIBILITY.md`, and `docs/CONFORMANCE.md`.

**Preview verification status:** the core tests and fictional local onboarding have passed; the exact public export still needs fresh dependency installation and an official MCP SDK handshake on an internet-connected runner. No real payment or hosted ChatGPT connector was tested. Existing correctness comparisons show parity with standard EdDSA/JWS + SQLite. The commercial value of lower developer friction and independent adoption remains unverified.
