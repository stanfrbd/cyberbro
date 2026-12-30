import json
import logging
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from typing import NoReturn, Protocol
from urllib.parse import parse_qs, quote_plus, urlsplit

import pytest
import requests
from flask import Flask, render_template

from engines import SerpApiEngine
from models.observable import Observable, ObservableFlag
from utils.config import Secrets, read_secrets_from_env

KEY = "test-key+/?="
ENCODED_KEY = quote_plus(KEY)
OBSERVABLE = Observable(value="example.com", type=ObservableFlag.FQDN)
API_ERROR = {"results": [], "total": None, "error": "API Error"}


SearchQueries = list[tuple[str, dict[str, list[str]]]]


class SearchService(Protocol):
    def __call__(
        self, payload: object, status: int = 200, location: str | None = None
    ) -> SearchQueries: ...


@pytest.fixture
def serve_search(monkeypatch: pytest.MonkeyPatch) -> Iterator[SearchService]:
    def start(payload: object, status: int = 200, location: str | None = None) -> SearchQueries:
        body = json.dumps(payload).encode()
        queries: SearchQueries = []

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                target = urlsplit(self.path)
                queries.append((target.path, parse_qs(target.query)))
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                if location:
                    self.send_header("Location", location)
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: object) -> None:
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        monkeypatch.setattr(
            "engines.serpapi.SERPAPI_URL", f"http://127.0.0.1:{server.server_port}/search"
        )
        thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
        thread.start()
        servers.append((server, thread))
        return queries

    servers: list[tuple[ThreadingHTTPServer, Thread]] = []
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")
    yield start
    for server, thread in servers:
        server.shutdown()
        server.server_close()
        thread.join()


def make_engine(monkeypatch: pytest.MonkeyPatch, backend: str | None = None) -> SerpApiEngine:
    monkeypatch.setenv("SERPAPI_API_KEY", KEY)
    if backend is None:
        monkeypatch.delenv("SERPAPI_ENGINE", raising=False)
    else:
        monkeypatch.setenv("SERPAPI_ENGINE", backend)
    return SerpApiEngine(read_secrets_from_env(Secrets()), proxies={}, ssl_verify=True)


def render_results(template: str, result: dict[str, object] | None) -> str:
    app = Flask(__name__, template_folder=Path(__file__).resolve().parents[2] / "templates")
    with app.test_request_context():
        return render_template(
            template,
            analysis_results={
                "selected_engines": ["serpapi"],
                "results": [{"observable": OBSERVABLE.value, "type": "FQDN", "serpapi": result}],
            },
        )


def assert_no_key(*outputs: str) -> None:
    for output in outputs:
        assert KEY not in output
        assert ENCODED_KEY not in output


@pytest.mark.parametrize(
    ("backend", "wire_engine", "results_key"),
    [
        (None, "google", "organic_results"),
        ("search_index", "search_index", "organic_results"),
        ("google_news", "google_news", "news_results"),
    ],
)
def test_search_wire_and_report(
    monkeypatch: pytest.MonkeyPatch,
    serve_search: SearchService,
    caplog: pytest.LogCaptureFixture,
    backend: str | None,
    wire_engine: str,
    results_key: str,
) -> None:
    queries = serve_search(
        {
            results_key: [
                {
                    "title": "Example <b>",
                    "link": "https://example.com",
                    "snippet": "Snippet",
                    "thumbnail": "data:image/png;base64,unused",
                },
                {"title": "Not a web link", "link": "javascript:alert(1)"},
            ],
        }
    )
    engine = make_engine(monkeypatch, backend)

    with caplog.at_level(logging.DEBUG):
        result = engine.analyze(OBSERVABLE)

    assert queries == [
        (
            "/search",
            {
                "engine": [wire_engine],
                "q": ['"example.com"'],
                "api_key": [KEY],
            },
        )
    ]
    assert result == {
        "results": [
            {"title": "Example <b>", "description": "Snippet", "url": "https://example.com"}
        ],
        "total": 1,
    }
    assert engine.create_export_row(result) == {"serpapi_results_count": 1}
    assert_no_key(caplog.text, repr(engine.secrets))
    for template in ("display_cards.html", "display_table.html"):
        html = render_results(template, result)
        assert 'href="https://example.com"' in html
        assert "Example &lt;b&gt;" in html
        assert "Not a web link" not in html


def test_success_with_no_results_is_not_a_failure(
    monkeypatch: pytest.MonkeyPatch, serve_search: SearchService, caplog: pytest.LogCaptureFixture
) -> None:
    serve_search(
        {"search_metadata": {"status": "Success"}, "error": "Google hasn't returned any results"}
    )
    engine = make_engine(monkeypatch)

    result = engine.analyze(OBSERVABLE)

    assert result == {"results": [], "total": 0}
    assert engine.create_export_row(result) == {"serpapi_results_count": 0}
    assert "Not Found" in render_results("display_cards.html", result)
    assert not caplog.records


@pytest.mark.parametrize(
    ("status", "reason"),
    [(401, "check SERPAPI_API_KEY"), (429, "rate limit or search quota"), (200, "search failed")],
)
def test_upstream_errors_do_not_disclose_credentials(
    monkeypatch: pytest.MonkeyPatch,
    serve_search: SearchService,
    caplog: pytest.LogCaptureFixture,
    status: int,
    reason: str,
) -> None:
    serve_search({"error": f"Rejected {KEY} in api_key={ENCODED_KEY}"}, status=status)
    engine = make_engine(monkeypatch)

    with caplog.at_level(logging.DEBUG):
        result = engine.analyze(OBSERVABLE)

    assert result == API_ERROR
    assert engine.create_export_row(result) == {"serpapi_results_count": None}
    html = render_results("display_table.html", result)
    assert "API Error" in html
    assert "Not Found" not in html
    assert reason in caplog.text
    assert_no_key(caplog.text, html, repr(result))
    assert all(record.exc_info is None for record in caplog.records)


def test_timeout_does_not_expose_original_exception(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    def timeout(url: str, *, params: dict[str, str], **kwargs: object) -> NoReturn:
        request = requests.Request("GET", url, params=params).prepare()
        raise requests.Timeout(f"Timed out: {request.url}", request=request)

    monkeypatch.setattr(requests, "get", timeout)
    result = make_engine(monkeypatch).analyze(OBSERVABLE)

    assert result == API_ERROR
    assert "timed out" in caplog.text
    assert_no_key(caplog.text, repr(result))
    assert all(record.exc_info is None for record in caplog.records)


@pytest.mark.parametrize(
    ("target", "reason"), [("/unexpected", "HTTP 302"), ("https://[unexpected", "request failed")]
)
def test_does_not_follow_redirects(
    monkeypatch: pytest.MonkeyPatch,
    serve_search: SearchService,
    caplog: pytest.LogCaptureFixture,
    target: str,
    reason: str,
) -> None:
    location = target + "?" + f"api_key={ENCODED_KEY}"
    queries = serve_search({}, status=302, location=location)

    with caplog.at_level(logging.DEBUG):
        result = make_engine(monkeypatch).analyze(OBSERVABLE)

    assert result == API_ERROR
    assert [path for path, _ in queries] == ["/search"]
    assert reason in caplog.text
    assert_no_key(caplog.text, repr(result))


def test_missing_key_skips_request(serve_search: SearchService) -> None:
    queries = serve_search({"organic_results": []})
    engine = SerpApiEngine(Secrets(), proxies={}, ssl_verify=True)

    assert engine.analyze(OBSERVABLE) is None
    assert not queries
