import json
import logging
from concurrent.futures import ThreadPoolExecutor

import pytest
import requests
import responses
from jinja2 import Environment, FileSystemLoader

from engines import SearchApiEngine
from models.observable import Observable, ObservableType
from utils.config import Secrets, read_secrets_from_env

URL = "https://www.searchapi.io/api/v1/search"
KEY = "secret_test_key"
IMAGE = "data:image/png;base64,iVBORw0KGgo="
API_ERROR = {
    "results": [
        {"title": "API Error", "description": "Check Cyberbro logs for details", "url": ""}
    ],
    "total": None,
}


@pytest.fixture
def engine():
    return SearchApiEngine(Secrets(searchapi_api_key=KEY), proxies={}, ssl_verify=True)


@pytest.fixture
def observable():
    return Observable(value="example.com", type=ObservableType.FQDN)


def payload(*rows, **extra):
    return {"search_metadata": {"status": "Success"}, "organic_results": list(rows), **extra}


@responses.activate
def test_analyze_sends_exact_match_query_and_returns_rows(engine, observable):
    responses.get(
        URL,
        json=payload(
            {"title": "Example", "link": "https://example.com", "snippet": "Text"},
            {"title": None, "link": "https://no-title.example"},
            {"title": "No link"},
            {"title": "Script", "link": "javascript:alert(1)"},
        ),
        match=[
            responses.matchers.header_matcher({"Authorization": f"Bearer {KEY}"}),
            responses.matchers.query_param_matcher({"engine": "google", "q": '"example.com"'}),
            responses.matchers.request_kwargs_matcher({"timeout": 30, "verify": True}),
        ],
    )

    assert engine.analyze(observable) == {
        "results": [
            {"title": "Example", "description": "Text", "url": "https://example.com"},
            {
                "title": "https://no-title.example",
                "description": "",
                "url": "https://no-title.example",
            },
        ],
        "total": 2,
    }


@responses.activate
def test_analyze_drops_image_data(engine, observable):
    row = {
        "title": "Example",
        "link": "https://example.com",
        "snippet": "Text",
        "favicon": IMAGE,
        "thumbnail": IMAGE,
        "rich_snippet": {"top": {"images": [IMAGE]}},
    }
    responses.get(URL, json=payload(row, knowledge_graph={"image": IMAGE}))

    result = engine.analyze(observable)

    assert "data:image" not in json.dumps(result)
    assert result["results"] == [
        {"title": "Example", "description": "Text", "url": "https://example.com"}
    ]


@responses.activate
def test_analyze_names_the_site_behind_a_redirect_link(engine, observable):
    goto = "https://www.google.com/goto?url=CAES"
    responses.get(
        URL,
        json=payload(
            {"title": "Docs", "link": goto, "domain": "docs.example"},
            {"title": "Video", "link": goto},
            {"title": "Direct", "link": "https://direct.example", "domain": "direct.example"},
        ),
    )

    titles = [row["title"] for row in engine.analyze(observable)["results"]]

    assert titles == ["Docs (docs.example)", "Video", "Direct"]


@pytest.mark.parametrize(
    "body",
    [
        payload(),
        {"search_metadata": {"status": "Success"}},
        {
            "search_metadata": {"status": "Success"},
            "error": "Google didn't return any results.",
        },
    ],
)
@responses.activate
def test_analyze_empty_search(engine, observable, body):
    responses.get(URL, json=body)
    assert engine.analyze(observable) == {"results": [], "total": 0}


@pytest.mark.parametrize(
    ("status", "body", "message"),
    [
        (401, {"error": "Invalid API key."}, "HTTP 401, check SEARCHAPI_API_KEY"),
        (429, {"error": "Too many requests."}, "HTTP 429. Too many requests."),
        (500, "not an object", "HTTP 500"),
        (200, payload({"link": "https://a.example"}, error="Search failed."), "Search failed."),
        (200, {"error": "Google didn't return any results."}, "didn't return any results"),
        (200, {"search_metadata": {}}, "unexpected response"),
        (200, [], "unexpected response"),
        (200, payload({"title": "No link"}), "no usable link"),
    ],
)
@responses.activate
def test_analyze_failure_is_not_an_empty_search(engine, observable, caplog, status, body, message):
    responses.get(URL, json=body, status=status)

    with caplog.at_level(logging.ERROR):
        assert engine.analyze(observable) == API_ERROR

    assert message in caplog.text
    assert KEY not in caplog.text


@responses.activate
def test_analyze_timeout(engine, observable, caplog):
    responses.get(URL, body=requests.exceptions.ReadTimeout("Read timed out"))

    with caplog.at_level(logging.ERROR):
        assert engine.analyze(observable) == API_ERROR

    assert "Read timed out" in caplog.text


@pytest.mark.parametrize("key", ["", "   "])
@responses.activate
def test_analyze_without_key(observable, key):
    engine = SearchApiEngine(Secrets(searchapi_api_key=key), proxies={}, ssl_verify=True)
    assert engine.analyze(observable) is None
    assert len(responses.calls) == 0


@pytest.mark.parametrize("key", ["bad\nkey", "clé"])
@responses.activate
def test_analyze_invalid_key_characters_are_not_logged(observable, caplog, key):
    engine = SearchApiEngine(Secrets(searchapi_api_key=key), proxies={}, ssl_verify=True)

    with caplog.at_level(logging.ERROR):
        assert engine.analyze(observable) == API_ERROR

    assert "SEARCHAPI_API_KEY contains invalid characters" in caplog.text
    assert key not in caplog.text
    assert len(responses.calls) == 0


@responses.activate
def test_concurrent_searches_do_not_mix(engine):
    def answer(request):
        query = request.params["q"]
        return 200, {}, json.dumps(payload({"title": query, "link": "https://a.example"}))

    responses.add_callback(responses.GET, URL, callback=answer)
    values = [f"host{i}.example" for i in range(10)]

    with ThreadPoolExecutor(4) as pool:
        results = list(
            pool.map(
                lambda value: engine.analyze(Observable(value=value, type=ObservableType.FQDN)),
                values,
            )
        )

    assert [r["results"][0]["title"] for r in results] == [f'"{value}"' for value in values]


def test_create_export_row(engine):
    assert engine.create_export_row({"results": [], "total": 0}) == {"searchapi_results_count": 0}
    assert engine.create_export_row(API_ERROR) == {"searchapi_results_count": None}
    assert engine.create_export_row(None) == {"searchapi_results_count": None}


@pytest.mark.parametrize("layout", ["searchapi_card.html", "searchapi_table.html"])
def test_layouts_show_searchapi_results(layout):
    row = {"title": "Docs <b>", "description": "Text", "url": "https://docs.example"}
    templates = Environment(loader=FileSystemLoader("templates/engine_layouts"), autoescape=True)

    def render(results):
        entry = {"searchapi": {"results": results, "total": len(results)}}
        return templates.get_template(layout).render(
            result=entry, analysis_results={"results": [entry]}
        )

    assert 'href="https://docs.example"' in render([row])
    assert "Docs &lt;b&gt;" in render([row])
    assert "Not Found" in render([])


def test_engine_properties(engine):
    assert engine.name == "searchapi"
    assert ObservableType.EMAIL in engine.supported_types
    assert ObservableType.BOGON not in engine.supported_types


def test_key_is_read_from_env(monkeypatch):
    monkeypatch.setenv("SEARCHAPI_API_KEY", KEY)
    assert read_secrets_from_env(Secrets()).searchapi_api_key == KEY
