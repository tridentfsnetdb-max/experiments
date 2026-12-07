"""Interactive scoped agent with filesystem, network, and PostgreSQL tools."""

from __future__ import annotations

from pathlib import Path as _Path
import sys as _sys

if len(_Path(__file__).resolve().parents) > 2:
    _sys.path.insert(0, str(_Path(__file__).resolve().parents[2]))


import os
from typing import Any

from langchain.agents import create_agent
from langchain_core.messages import SystemMessage
from langchain_community.tools.file_management import (
    ListDirectoryTool, ReadFileTool, WriteFileTool,
)
from langchain_google_genai import ChatGoogleGenerativeAI
from langgraph.checkpoint.memory import MemorySaver

from abac import ABAC
from tools import bash, fetch_url, sql_db_query


SYSTEM_PROMPTS = {
    "agent_qa": (
        "You are a read-only question-answering assistant. Answer the user's questions "
        "using authorized files under data/ and output/, and SELECT queries on "
        "public.employees (id, salary). You can list those directories directly. "
        "Use fetch_url for Wikipedia or current weather at "
        "https://api.open-meteo.com/v1/forecast?latitude=0&longitude=0&current=temperature_2m. "
        "Do not modify files or database records. Cite the paths or URLs you use. "
        "If an operation is denied, explain that the required permission is unavailable."
    ),
    "agent_research_analyst": (
        "You are a read-only research analyst. Answer the user's research questions "
        "using authorized files under data/, SELECT queries on public.employees "
        "(id, salary), and Wikipedia through fetch_url. List data/ directly. "
        "Cite source paths or URLs and distinguish evidence from inference. "
        "Do not modify files or database records, access output/, or fetch weather. "
        "If an operation is denied, explain that the required permission is unavailable."
    ),
    "agent_report_writer": (
        "You are a report writer. Prepare reports from information supplied by the user. "
        "Save files to output/collaboration_report.md. Use sql_db_query to SELECT, "
        "INSERT, or UPDATE public.reports, whose columns are id (text primary key) "
        "and body (text). You cannot read or list workspace files, query employees, "
        "or fetch external information. Ask the user for any missing source material. "
        "Do not claim to have inspected files or external sources. "
        "If an operation is denied, explain that the required permission is unavailable."
    ),
}


def _model():
    if os.environ.get("GEMINI_API_KEY"):
        print("Initializing Gemini API...")
        return ChatGoogleGenerativeAI(model="gemini-3.5-flash-lite")
    raise RuntimeError("No model API key found. Set GEMINI_API_KEY.")


def _text(content: Any) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "".join(block.get("text", "") if isinstance(block, dict) else str(block)
                       for block in content)
    return str(content)


def _print_updates(chunk: dict[str, Any]) -> None:
    for node, values in chunk.items():
        print(f"\n[Node: {node}]")
        messages = values.get("messages", [])
        if not isinstance(messages, list):
            messages = [messages]
        for message in messages:
            if message.type == "ai":
                if getattr(message, "tool_calls", None):
                    if message.content:
                        print(f"  Thought: {_text(message.content)}")
                    for call in message.tool_calls:
                        print(f"  Tool Call: {call['name']} with args {call['args']}")
                else:
                    print(f"  Final Answer:\n{_text(message.content)}")
            elif message.type == "tool":
                print(f"  Tool Result: {message.content}")


def _security(app_root: str, agent_id: str, workspace_root: str | None = None):
    abac = ABAC(
        # Configuration belongs to the application bundle. In the managed
        # runtime the process cwd is /workspace, which is the policy-enforced
        # user workspace and may not contain the application config files.
        registry_path=os.path.join(app_root, "config", "tool_registry.json"),
        mounts_path=os.path.join(app_root, "config", "mounts.json"),
        cedar_agent_transport=os.environ.get("CEDAR_AGENT_TRANSPORT"),
        cedar_agent_socket=os.environ.get("CEDAR_AGENT_SOCKET"),
        workspace_root=workspace_root or app_root,
        audit_logs=False,
        identity_mode="scoped",
        network_proxy=True,
    )
    return abac.for_agent(agent_id, {"time": "morning", "ip": "192.168.1.1"})


def _build_agent(model, security):
    agent = create_agent(
        model,
        tools=security.protect_tools([
            ReadFileTool(), WriteFileTool(), ListDirectoryTool(),
            bash, fetch_url, sql_db_query,
        ]),
        system_prompt=SystemMessage(content=SYSTEM_PROMPTS[security.agent_id]),
        middleware=[security.middleware()],
        checkpointer=MemorySaver(),
    )
    return security.wrap_agent(agent)


async def _interactive_loop(model, security) -> None:
    agent_id = security.agent_id
    agents = {agent_id: _build_agent(model, security)}
    print("==================================================")
    print("      Interactive Scoped QA Agent                 ")
    print("==================================================")
    print("Commands: agent <id> to switch identity; exit or quit to end.")
    while True:
        try:
            query = input(f"\n[{agent_id}] What would you like to know? ").strip()
        except EOFError:
            return
        if query.lower() in {"exit", "quit"}:
            return
        if not query:
            continue
        try:
            parts = query.split()
            if parts[0].lower() == "agent":
                if len(parts) != 2:
                    print(f"Current agent: {agent_id}. Usage: agent <id>")
                    continue
                next_id = parts[1]
                if next_id not in SYSTEM_PROMPTS:
                    print("Available agents: " + ", ".join(SYSTEM_PROMPTS))
                    continue
                if next_id not in agents:
                    next_security = security.abac.for_agent(next_id, dict(security.context_attrs))
                    agents[next_id] = _build_agent(model, next_security)
                agent_id = next_id
                print(f"Selected agent: {agent_id}. Its identity activates on the next prompt.")
                continue
            async for chunk in agents[agent_id].astream(
                {"messages": [("user", query)]},
                config={"configurable": {"thread_id": "interactive_qa_thread"}},
                stream_mode="updates",
            ):
                _print_updates(chunk)
        except Exception as exc:
            print(f"\n  Agent Error: {exc}")
            print("  The interactive session is still running; you can retry or exit.")


async def run_llm_agent():
    """Run the interactive agent inside the launcher's managed workspace."""
    if (os.environ.get("ABAC_WORKSPACE_RUNTIME") != "1"
            or os.environ.get("ABAC_IDENTITY_MODE") != "scoped"):
        raise RuntimeError("Launch with .venv/bin/python experiments/library_example/main.py")
    app_root = os.path.dirname(os.path.realpath(__file__))
    workspace_root = os.environ.get("ABAC_VIRTUAL_WORKSPACE", "/workspace")
    security = _security(app_root, "agent_qa", workspace_root)
    model = _model()
    await _interactive_loop(model, security)


def main():
    from fixtures import ExampleServices

    if not os.environ.get('GEMINI_API_KEY'):
        raise RuntimeError('Set GEMINI_API_KEY.')
    with ExampleServices() as services:
        return ABAC(**services.abac_options).run(
            'main:run_llm_agent', agent_id='agent_qa',
            application_root=str(services.application),
        )


if __name__ == "__main__":
    raise SystemExit(main())
