import re
import json
from html.parser import HTMLParser
from urllib.error import HTTPError, URLError
from urllib.parse import urljoin, urlsplit
from urllib.request import Request, urlopen
from langchain_core.tools import tool


@tool
def sql_db_query(query: str) -> str:
    """Run SQL on the configured local PostgreSQL database under the active agent's policies.

    Each call closes its connection. Returns up to 100 rows or a database error.
    """
    try:
        import psycopg
    except ImportError:
        return "Database error: install the postgres extra with python -m pip install -e '.[postgres]'."
    try:
        with psycopg.connect(connect_timeout=5, options="-c statement_timeout=10000") as connection:
            with connection.execute(query) as cursor:
                if cursor.description:
                    rows = cursor.fetchmany(101)
                    result = json.dumps(rows[:100], default=str)
                    return result + ("\n[Results limited to 100 rows]" if len(rows) > 100 else "")
                return f"Database command completed (row count: {cursor.rowcount})."
    except psycopg.errors.InsufficientPrivilege as exc:
        return f"Database denied (42501): {exc}"
    except psycopg.Error as exc:
        return f"Database error: {exc}"


@tool
def bash(command: str) -> str:
    """Executes a bash command."""
    import subprocess
    res = subprocess.run(["bash", "-c", command], capture_output=True, text=True)
    return res.stdout if res.returncode == 0 else (res.stderr or f"Exited with code {res.returncode}")


@tool
def fetch_url(url: str) -> str:
    """Fetch readable page text and links (up to 12,000 characters); ABAC controls access."""
    try:
        parsed_url = urlsplit(url)
        if parsed_url.scheme not in {"http", "https"} or not parsed_url.hostname:
            return "Fetch error: only HTTP and HTTPS URLs are supported"
        request = Request(url, headers={
            "User-Agent": "abac-fetch/1.0 (research; contact administrator)",
            "Accept": "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.1",
        })
        with urlopen(request, timeout=15) as response:
            raw = response.read(1_000_001)
            content_type = getattr(response, "headers", {}).get("Content-Type", "")
            if content_type and not any(kind in content_type.lower() for kind in ("text/", "json", "xml", "html")):
                return f"Fetch error: unsupported content type {content_type}"
            charset = response.headers.get_content_charset() if hasattr(getattr(response, "headers", None), "get_content_charset") else None
            page = raw[:1_000_000].decode(charset or "utf-8", errors="replace")
            if "html" in content_type.lower() or page.lstrip().lower().startswith(("<!doctype html", "<html")):
                parser = _PageText(url)
                parser.feed(page)
                page = parser.text()
            truncated = len(raw) > 1_000_000 or len(page) > 12_000
            page = page[:12_000]
            if truncated:
                page += "\n[Content truncated]"
            return page or "[No readable text found]"
    except (HTTPError, URLError, OSError, ValueError, LookupError) as exc:
        return f"Fetch error: {exc}"


class _PageText(HTMLParser):
    """Keep visible text and link targets without returning page scripts or markup."""

    def __init__(self, url: str):
        super().__init__(convert_charrefs=True)
        self.url = url
        self.parts = []
        self.hidden = 0
        self.link = None

    def handle_starttag(self, tag, attrs):
        if tag in {"script", "style", "noscript", "svg", "nav", "footer"}:
            self.hidden += 1
        if self.hidden:
            return
        if tag in {"p", "div", "br", "li", "h1", "h2", "h3", "h4", "tr", "article", "section"}:
            self.parts.append("\n")
        if tag == "a":
            self.link = (dict(attrs).get("href"), len(self.parts))

    def handle_endtag(self, tag):
        if tag in {"script", "style", "noscript", "svg", "nav", "footer"} and self.hidden:
            self.hidden -= 1
            return
        if self.hidden:
            return
        if tag == "a" and self.link:
            href, start = self.link
            if href and "".join(self.parts[start:]).strip():
                target = urljoin(self.url, href)
                if urlsplit(target).scheme in {"http", "https"}:
                    self.parts.append(f" ({target})")
            self.link = None
        if tag in {"p", "div", "li", "h1", "h2", "h3", "h4", "tr", "article", "section"}:
            self.parts.append("\n")

    def handle_data(self, data):
        if not self.hidden:
            self.parts.append(data)

    def text(self):
        return "\n".join(filter(None, (re.sub(r"\s+", " ", line).strip()
                                         for line in "".join(self.parts).splitlines())))
