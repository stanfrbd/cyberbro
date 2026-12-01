import pytest
import responses

from engines.darkradar import API_URL, DarkRadarEngine
from models.observable import Observable, ObservableType
from utils.config import Secrets


@pytest.fixture
def engine():
    return DarkRadarEngine(Secrets(), proxies={}, ssl_verify=True)


EMAIL_FOUND = {
    "success": True,
    "data": {
        "level": "teaser",
        "searchType": "email",
        "found": True,
        "lastSeen": "2026-11",
        "services": "100-999",
        "stealerFamily": "LUMMAC",
        "source": {
            "name": "Dark Radar",
            "url": "https://darkradar.com",
            "details": "https://darkradar.com/register",
        },
    },
}

DOMAIN_FOUND = {
    "success": True,
    "data": {
        "level": "teaser",
        "searchType": "domain",
        "found": True,
        "range": "1000+",
        "counts": {"total": 20261, "employees": 489, "users": 19772, "thirdParties": 5058},
        "lastEmployee": "2026-11-07",
        "lastUser": "2026-11-26",
        "families": [{"name": "LUMMAC", "share": 32}, {"name": "VIDAR", "share": 14}],
    },
}


@responses.activate
def test_analyze_email_found(engine):
    responses.add(responses.GET, API_URL, json=EMAIL_FOUND, status=200)
    result = engine.analyze(Observable(value="test@example.com", type=ObservableType.EMAIL))
    assert result["found"] is True
    assert result["stealerFamily"] == "LUMMAC"
    assert "searchType=email" in responses.calls[0].request.url
    assert "searchValue=test%40example.com" in responses.calls[0].request.url


@responses.activate
def test_analyze_domain_found(engine):
    responses.add(responses.GET, API_URL, json=DOMAIN_FOUND, status=200)
    result = engine.analyze(Observable(value="example.com", type=ObservableType.FQDN))
    assert result["counts"]["total"] == 20261
    assert "searchType=domain" in responses.calls[0].request.url


@responses.activate
def test_analyze_url_uses_fqdn(engine):
    responses.add(responses.GET, API_URL, json=DOMAIN_FOUND, status=200)
    result = engine.analyze(Observable(value="https://example.com/path", type=ObservableType.URL))
    assert result is not None
    assert "searchValue=example.com" in responses.calls[0].request.url


@responses.activate
def test_analyze_not_found(engine):
    body = {"success": True, "data": {"found": False}}
    responses.add(responses.GET, API_URL, json=body, status=200)
    result = engine.analyze(Observable(value="nobody@example.com", type=ObservableType.EMAIL))
    assert result == {"found": False}


@responses.activate
def test_analyze_rate_limited_returns_none(engine):
    responses.add(responses.GET, API_URL, json={"success": False, "message": "limit"}, status=429)
    assert engine.analyze(Observable(value="test@example.com", type=ObservableType.EMAIL)) is None


def test_analyze_unsupported_type(engine):
    assert engine.analyze(Observable(value="1.1.1.1", type=ObservableType.IPV4)) is None


def test_export_row_domain(engine):
    row = engine.create_export_row(DOMAIN_FOUND["data"])
    assert row["dr_total"] == 20261
    assert row["dr_families"] == "LUMMAC (32%), VIDAR (14%)"


def test_export_row_empty(engine):
    row = engine.create_export_row(None)
    assert all(v is None for v in row.values())
    assert "dr_found" in row
