# Two-agent ABAC demonstration

From the repository root, set the paths to the installed patched PostgreSQL
binaries and built Cedar-Agent binary, then run:

```bash
export ABAC_TEST_POSTGRES_BIN="$PWD/.local/pg-install/bin"
export ABAC_TEST_CEDAR_BINARY="$PWD/cedar-agent/target/release/cedar-agent"
.venv/bin/python experiments/authorization_demo/run.py
```

Adjust the paths for your installation. See the [shared installation instructions](../README.md)
for building the binaries. The demo requires Linux, `/dev/fuse`, fusepy/libfuse,
Bubblewrap, working namespaces, and free localhost ports 8180, 8080, and 8081.

The launcher starts isolated Cedar-Agent, PostgreSQL, and HTTP services, creates
a temporary workspace and database, and cleans them up on exit. No existing
database or separate provisioning is required. Authorization caches and
PostgreSQL entity synchronization are disabled for the demo.

The workloads exercise filesystem, network, and database authorization for
`researcher` and `writer`, through tool calls and direct scoped execution. They
also check context, identity handoff, cancellation of pending managed work,
revocation, invalid credentials, and access after identity cleanup. No LLM is
used. Edit `filesystem_eval(agent)`, `network_eval(agent)`, and
`database_eval(agent)` in `main.py` to change the workloads.

| File | Researcher | Writer |
| --- | --- | --- |
| `data/file1.txt` | Read and write | Read |
| `data/file2.txt` | Read | Denied |
| `data/file3.txt` | Denied | Read and write |

`schema.json`, `entities.json`, and `policies.json` define the authorization
fixture. A successful run reports 10/10 tool-call groups, 10/10 direct-execution
groups, and 9/9 shared lifecycle groups. These are group counts, not individual
assertion counts, and the demo does not replace the full test suite.
