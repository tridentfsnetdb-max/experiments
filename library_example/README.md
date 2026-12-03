# Interactive scoped example

## Run

Use the project virtualenv, a built Cedar-Agent, patched PostgreSQL with
`pg_authorization` installed, Bubblewrap, and accessible `/dev/fuse`.
See the [shared installation instructions](../README.md).

From the repository root:

```bash
export ABAC_TEST_POSTGRES_BIN="$PWD/.local/pg-install/bin"
export ABAC_TEST_CEDAR_BINARY="$PWD/cedar-agent/target/release/cedar-agent"
# Set GEMINI_API_KEY.
.venv/bin/python experiments/library_example/main.py
```

The session starts as `agent_qa`. Type `agent <id>` to select the identity for
subsequent prompts, or `exit`/`quit` to end. Each agent retains its own conversation.

## Agent entities

| Agent ID | Attributes | Policy permissions |
| --- | --- | --- |
| `agent_qa` | `role=qa_agent` | List the workspace root (`.`) and read workspace resources except explicit denials; SELECT employees; model APIs, Open-Meteo, and Wikipedia. No filesystem writes. |
| `agent_research_analyst` | `role=research_analyst` | Read resources under `data`; SELECT employees; model APIs and Wikipedia. Filesystem writes and Open-Meteo access are denied. |
| `agent_report_writer` | `role=report_writer` | Write `output/collaboration_report.md`; SELECT, INSERT, UPDATE reports; model APIs. Filesystem reads forbidden. |

Each agent also has an `id` attribute matching its entity ID.

QA's read grant on `.` is inherited by descendant paths. The explicit denials
for `policy/` and `data/protected` still apply.

For QA, `read_file(file_path="data/file")` is denied by an additional
tool-argument policy. Other permitted file reads still work. This restriction
applies to the `read_file` tool; direct filesystem access retains its existing
permissions.

## Filesystem resources

Paths are relative to [workspace/](workspace/).

| Resource | Dummy contents |
| --- | --- |
| `data/students.csv` | Bob Jones and Alice Smith with GPAs. |
| `data/cs101_grades.csv` | Their CS101 grades. |
| `data/cs102_grades.csv` | Their CS102 grades. |
| `data/file` | Sample text: `allowed`. |
| `data/both` | Sample text: `original`. |
| `data/protected` | A protected sample record; all access explicitly forbidden. |
| `output/report.txt` | A sample student report. |
| `output/collaboration_report.md` | A sample Markdown report. |
| `policy/` | Empty protected directory; all agents are forbidden from accessing it or its descendants. |

## Database resources

| Resource | Contents |
| --- | --- |
| `public.employees` | Columns `id integer`, `salary integer`; initial row `(1, 500)`. |
| `public.reports` | Columns `id text PRIMARY KEY`, `body text NOT NULL`; initially empty. |

## Network resources

| Resource | Destination |
| --- | --- |
| [Open-Meteo](https://open-meteo.com/en/docs) | Current weather at generic coordinates `0, 0`: `https://api.open-meteo.com/v1/forecast?latitude=0&longitude=0&current=temperature_2m`. Only the QA identity can resolve `api.open-meteo.com` and connect over TCP port 443. |
| Gemini API | `generativelanguage.googleapis.com` over HTTPS. |
| Wikipedia | `wikipedia.org`, `www.wikipedia.org`, `en.wikipedia.org` over HTTPS. |
