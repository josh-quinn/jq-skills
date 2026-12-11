"""The DAST fixture apps' own behaviour (jq-vet/tests/fixtures/dast/*), run in-process as plain
Python servers: no Docker, no sandbox. Each app is one deliberate bug; these tests prove the
bug is real before it is ever run inside the jail. The Docker-level proof (the sandbox jail
seeing ZAP find it with evidence) is manual, in the fixtures' own README, like marker-forward
and credential-sender."""

import importlib.util
import socket
import sys
import threading
import time
import urllib.parse
import urllib.request
from contextlib import contextmanager
from http.server import HTTPServer
from pathlib import Path

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "dast"


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@contextmanager
def running(app_dir: str, **env):
    """Import and serve a fixture app's HTTPServer on a free port, in a thread, torn down after."""
    port = free_port()
    spec = importlib.util.spec_from_file_location(f"fixture_{app_dir}", FIXTURES / app_dir / "app.py")
    module = importlib.util.module_from_spec(spec)
    old_argv, old_environ = sys.argv, dict(__import__("os").environ)
    import os
    for k, v in {**env, "PORT": str(port)}.items():
        os.environ[k] = v
    try:
        spec.loader.exec_module(module)
        server = HTTPServer(("127.0.0.1", port), module.Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        time.sleep(0.05)
        yield f"http://127.0.0.1:{port}"
    finally:
        server.shutdown()
        os.environ.clear()
        os.environ.update(old_environ)
        sys.argv = old_argv


def get(url: str) -> str:
    with urllib.request.urlopen(url, timeout=5) as r:  # noqa: S310 - a loopback URL this test started
        return r.read().decode()


def test_root_links_to_the_vulnerable_search_endpoint():
    with running("xss-reflected") as base:
        assert '/search?q=hello' in get(base + "/")


def test_the_search_endpoint_reflects_the_query_unescaped():
    with running("xss-reflected") as base:
        body = get(base + "/search?q=" + urllib.parse.quote("<script>alert(1)</script>"))
    assert "<script>alert(1)</script>" in body  # the bug: never html.escape()d
