"""Minimal shell tool used by the sandbox workloads."""

import subprocess

from langchain_core.tools import tool


@tool
def bash(command: str) -> str:
    """Execute a foreground bash command inside the managed workspace runtime."""
    result = subprocess.run(['bash', '-c', command], capture_output=True, text=True)
    if result.returncode:
        return result.stderr or f'Exited with code {result.returncode}'
    return result.stdout
