import time

import pytest
import requests
import responses

from engines.netapi import API_URL, MAX_HOLD, MIN_REQUEST_INTERVAL, USER_AGENT, NetAPIEngine
from models.observable import Observable, ObservableType
from utils.config import Secrets


@pytest.fixture(autouse=True)
def slept(monkeypatch):
    """Advance a fake clock on every sleep and reset the shared throttle."""
    waits: list[float] = []
    monkeypatch.setattr(NetAPIEngine, "_next_request_at", 0.0)
    clock = [1000.0]

    def advance(seconds: float) -> None:
        waits.append(seconds)
        clock[0] += seconds

    monkeypatch.setattr(time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(time, "sleep", advance)
    return waits


@pytest.fixture
def engine():
    return NetAPIEngine(Secrets(), proxies={}, ssl_verify=True)


def _answer(
    value="192.0.2.10",
    kind="ip",
    listed_now=True,
    listed_ever=True,
    matched_value="192.0.2.10",
    block_reason="NetAPI network sensors: brute force",
    threat_type=None,
):
    page = (
        "https://netapi.com/compromised-ips/"
        if kind == "ip"
        else "https://netapi.com/compromised-urls/"
    )
    return {
        "value": value,
        "type": kind,
        "listed_now": listed_now,
        "listed_ever": listed_ever,
        "matched_value": matched_value,
        "first_seen": "2026-12-01" if listed_ever else None,
        "last_seen": "2026-12-08 10:00:00 UTC" if listed_ever else None,
        "block_reason": block_reason if listed_ever else None,
        "threat_type": threat_type,
        "registrar": None,
        "note": "",
        "lists": {"page": page},
        "source": "NetAPI",
    }


def _mock(json=None, status=200, headers=None, body=None):
    if body is not None:
        responses.add(responses.GET, API_URL, body=body, status=status, headers=headers)
    else:
        responses.add(responses.GET, API_URL, json=json, status=status, headers=headers)


def test_name_and_supported_types(engine):
    assert engine.name == "netapi"
    for kind in (
        ObservableType.FQDN,
        ObservableType.URL,
        ObservableType.IPV4,
        ObservableType.IPV6,
    ):
        assert kind in engine.supported_types
    assert ObservableType.EMAIL not in engine.supported_types


@responses.activate
def test_ip_listed(engine):
    _mock(_answer())
    result = engine.analyze(Observable(value="192.0.2.10", type=ObservableType.IPV4))

    assert result == {
        "listed_now": True,
        "listed_ever": True,
        "matched_value": "192.0.2.10",
        "first_seen": "2026-12-01",
        "last_seen": "2026-12-08 10:00:00 UTC",
        "block_reason": "NetAPI network sensors: brute force",
        "threat_type": None,
        "link": "https://netapi.com/compromised-ips/",
    }
    request = responses.calls[0].request
    assert "method=compromised-check" in request.url
    assert "value=192.0.2.10" in request.url
    assert request.headers["User-Agent"] == USER_AGENT


@responses.activate
def test_hostname_matches_listed_parent(engine):
    _mock(
        _answer(
            value="login.phish.example",
            kind="domain",
            matched_value="phish.example",
            block_reason="NetAPI: related to a listed phishing domain",
            threat_type="related-phishing",
        )
    )
    result = engine.analyze(Observable(value="login.phish.example", type=ObservableType.FQDN))

    assert result is not None
    assert result["listed_now"] is True
    assert result["matched_value"] == "phish.example"
    assert result["threat_type"] == "related-phishing"
    assert result["link"] == "https://netapi.com/compromised-urls/"


@responses.activate
def test_url_is_checked_by_its_host(engine):
    _mock(_answer(value="phish.example", kind="domain", matched_value="phish.example"))
    engine.analyze(Observable(value="https://phish.example/login?x=1", type=ObservableType.URL))

    assert "value=phish.example" in responses.calls[0].request.url
    assert "login" not in responses.calls[0].request.url


def test_url_without_host_is_not_sent(engine, monkeypatch):
    monkeypatch.setattr(Observable, "_return_fqdn_from_url", lambda self: "")
    with responses.RequestsMock() as mocked:
        result = engine.analyze(Observable(value="not a url", type=ObservableType.URL))
        assert len(mocked.calls) == 0
    assert result is None


@pytest.mark.parametrize(
    ("listed_now", "listed_ever"),
    [(False, False), (False, True), (True, True)],
)
@responses.activate
def test_listing_flags(engine, listed_now, listed_ever):
    _mock(
        _answer(
            value="example.com",
            kind="domain",
            listed_now=listed_now,
            listed_ever=listed_ever,
            matched_value="example.com" if listed_ever else None,
        )
    )
    result = engine.analyze(Observable(value="example.com", type=ObservableType.FQDN))

    assert result is not None
    assert result["listed_now"] is listed_now
    assert result["listed_ever"] is listed_ever


@responses.activate
def test_link_falls_back_when_lists_missing(engine):
    answer = _answer(value="example.com", kind="domain", listed_now=False, listed_ever=False)
    del answer["lists"]
    _mock(answer)
    result = engine.analyze(Observable(value="example.com", type=ObservableType.FQDN))

    assert result is not None
    assert result["link"] == "https://netapi.com/compromised-urls/"


@pytest.mark.parametrize(
    ("status", "json", "body"),
    [
        (500, None, "server error"),
        (200, None, "<html>not json</html>"),
        (400, {"error": {"code": "invalid_value", "message": "bad"}}, None),
        (200, {"error": {"code": "invalid_value", "message": "bad"}}, None),
        (200, ["not", "a", "dict"], None),
    ],
)
@responses.activate
def test_bad_answers_return_none(engine, status, json, body):
    _mock(json=json, status=status, body=body)
    assert engine.analyze(Observable(value="192.0.2.10", type=ObservableType.IPV4)) is None


@responses.activate
def test_network_error_returns_none(engine):
    responses.add(responses.GET, API_URL, body=requests.exceptions.ConnectionError("down"))
    assert engine.analyze(Observable(value="192.0.2.10", type=ObservableType.IPV4)) is None


@pytest.mark.parametrize(
    ("retry_after", "expected"),
    [("60", 60), ("3600", MAX_HOLD), ("", MAX_HOLD), ("soon", MAX_HOLD), ("5", 5)],
)
@responses.activate
def test_rate_limit_holds_next_lookups(engine, slept, retry_after, expected):
    _mock(
        json={"error": {"code": "rate_limited"}},
        status=429,
        headers={"Retry-After": retry_after},
    )
    _mock(_answer())
    ip = Observable(value="192.0.2.10", type=ObservableType.IPV4)

    assert engine.analyze(ip) is None
    assert engine.analyze(ip) is not None
    assert slept == [pytest.approx(expected)]


@responses.activate
def test_requests_are_spaced(engine, slept):
    for _ in range(3):
        _mock(_answer())
    ip = Observable(value="192.0.2.10", type=ObservableType.IPV4)
    for _ in range(3):
        engine.analyze(ip)

    assert slept == [pytest.approx(MIN_REQUEST_INTERVAL), pytest.approx(MIN_REQUEST_INTERVAL)]


def test_export_row_empty(engine):
    assert engine.create_export_row(None) == {
        "netapi_listed_now": None,
        "netapi_listed_ever": None,
        "netapi_threat": None,
        "netapi_last_seen": None,
    }


@pytest.mark.parametrize(
    ("threat_type", "block_reason", "expected"),
    [
        ("sinkhole-ns", "NetAPI: sinkholed malware domain", "sinkhole-ns"),
        (None, "NetAPI network sensors: brute force", "NetAPI network sensors: brute force"),
    ],
)
def test_export_row(engine, threat_type, block_reason, expected):
    row = engine.create_export_row(
        {
            "listed_now": True,
            "listed_ever": True,
            "threat_type": threat_type,
            "block_reason": block_reason,
            "last_seen": "2026-12-08 10:00:00 UTC",
        }
    )
    assert row == {
        "netapi_listed_now": True,
        "netapi_listed_ever": True,
        "netapi_threat": expected,
        "netapi_last_seen": "2026-12-08 10:00:00 UTC",
    }
