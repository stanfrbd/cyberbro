import pytest
import requests
import responses

from engines.specstream import SPECSTREAM_SEARCH_URL, SpecStreamEngine
from models.observable import Observable, ObservableType
from utils.config import Secrets


@pytest.fixture
def secrets_with_key():
    s = Secrets()
    s.specstream = "test_api_key_value"
    return s


@pytest.fixture
def observable_domain():
    return Observable(value="example.com", type=ObservableType.FQDN)


@responses.activate
def test_analyze_success(secrets_with_key, observable_domain):
    engine = SpecStreamEngine(secrets_with_key, proxies={}, ssl_verify=True)
    responses.add(
        responses.GET,
        SPECSTREAM_SEARCH_URL,
        json={
            "data": {
                "sources": [
                    {
                        "title": "Example Domain",
                        "url": "https://example.com/",
                        "snippet": "This domain is for use in documentation examples.",
                    },
                    {"title": "", "url": "https://example.org/report", "snippet": None},
                    {"title": "No URL", "snippet": "dropped"},
                ],
                "passages": [],
                "answer": None,
            }
        },
        status=200,
    )

    result = engine.analyze(observable_domain)

    assert result == {
        "results": [
            {
                "title": "Example Domain",
                "description": "This domain is for use in documentation examples.",
                "url": "https://example.com/",
            },
            {
                "title": "https://example.org/report",
                "description": None,
                "url": "https://example.org/report",
            },
        ],
        "total": 2,
    }
    request = responses.calls[0].request
    assert request.headers["Authorization"] == "Bearer test_api_key_value"
    assert "q=%22example.com%22" in request.url
    assert "num=10" in request.url
    assert "speed=fast" in request.url


@responses.activate
def test_analyze_no_results(secrets_with_key, observable_domain):
    engine = SpecStreamEngine(secrets_with_key, proxies={}, ssl_verify=True)
    responses.add(
        responses.GET,
        SPECSTREAM_SEARCH_URL,
        json={"data": {"sources": [], "passages": [], "answer": None}},
        status=200,
    )

    assert engine.analyze(observable_domain) == {"results": [], "total": 0}


def test_analyze_missing_api_key(observable_domain, caplog):
    engine = SpecStreamEngine(Secrets(), proxies={}, ssl_verify=True)

    assert engine.analyze(observable_domain) is None
    assert "Missing SpecStream API key" in caplog.text


@responses.activate
def test_analyze_http_error(secrets_with_key, observable_domain):
    engine = SpecStreamEngine(secrets_with_key, proxies={}, ssl_verify=True)
    responses.add(
        responses.GET,
        SPECSTREAM_SEARCH_URL,
        json={"error": {"code": "invalid_api_key", "message": "Invalid API key", "details": {}}},
        status=401,
    )

    result = engine.analyze(observable_domain)

    assert result["total"] == 0
    assert result["results"][0]["title"] == "API Error"


@responses.activate
def test_analyze_non_json(secrets_with_key, observable_domain):
    engine = SpecStreamEngine(secrets_with_key, proxies={}, ssl_verify=True)
    responses.add(responses.GET, SPECSTREAM_SEARCH_URL, body="not json", status=200)

    assert engine.analyze(observable_domain) is None


@responses.activate
def test_analyze_network_error(secrets_with_key, observable_domain):
    engine = SpecStreamEngine(secrets_with_key, proxies={}, ssl_verify=True)
    responses.add(
        responses.GET, SPECSTREAM_SEARCH_URL, body=requests.ConnectionError("unreachable")
    )

    assert engine.analyze(observable_domain) is None


def test_create_export_row():
    engine = SpecStreamEngine(Secrets(), proxies={}, ssl_verify=True)

    assert engine.create_export_row({"results": [], "total": 3}) == {"specstream_results_count": 3}
    assert engine.create_export_row(None) == {"specstream_results_count": None}
