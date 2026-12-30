import logging
from contextvars import ContextVar

import requests
from pydantic import BaseModel
from typing_extensions import override

from models.base_engine import BaseEngine
from models.observable import Observable, ObservableFlag

logger = logging.getLogger(__name__)

SERPAPI_URL = "https://serpapi.com/search"

_serpapi_request = ContextVar("serpapi_request", default=False)


class _SerpApiRequestLogFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        # urllib3 logs the request target, including the query string, at DEBUG.
        return not _serpapi_request.get()


logging.getLogger("urllib3.connectionpool").addFilter(_SerpApiRequestLogFilter())


class SerpApiResult(BaseModel):
    title: str
    description: str
    url: str


class SerpApiAnalysis(BaseModel):
    results: list[SerpApiResult]
    total: int | None
    error: str | None = None


class SerpApiEngine(BaseEngine):
    @property
    @override
    def name(self) -> str:
        return "serpapi"

    @property
    @override
    def supported_types(self) -> ObservableFlag:
        return (
            ObservableFlag.CHROME_EXTENSION
            | ObservableFlag.FQDN
            | ObservableFlag.IPV4
            | ObservableFlag.IPV6
            | ObservableFlag.MD5
            | ObservableFlag.SHA1
            | ObservableFlag.SHA256
            | ObservableFlag.URL
            | ObservableFlag.EMAIL
        )

    @override
    def analyze(self, observable: Observable) -> dict[str, object] | None:
        api_key = self.secrets.serpapi_api_key.strip()
        if not api_key:
            logger.warning("Missing SERPAPI_API_KEY")
            return None

        token = _serpapi_request.set(True)
        try:
            response = requests.get(
                SERPAPI_URL,
                params={
                    "engine": self.secrets.serpapi_engine.strip() or "google",
                    "q": f'"{observable.value}"',
                    "api_key": api_key,
                },
                proxies=self.proxies,
                verify=self.ssl_verify,
                timeout=10,
                allow_redirects=False,
            )
        except requests.Timeout:
            return self._api_error("request timed out")
        except (requests.RequestException, ValueError):
            # Requests parses redirect targets even when redirects are disabled.
            # Neither the exception nor the response body is safe to log.
            return self._api_error("request failed")
        finally:
            _serpapi_request.reset(token)

        if response.status_code in (401, 403):
            return self._api_error(f"HTTP {response.status_code}; check SERPAPI_API_KEY")
        if response.status_code == 429:
            return self._api_error("HTTP 429; rate limit or search quota reached")
        if response.status_code != 200:
            return self._api_error(f"HTTP {response.status_code}")

        try:
            payload = response.json()
        except ValueError:
            return self._api_error("invalid JSON response")
        if not isinstance(payload, dict):
            return self._api_error("unexpected response")

        metadata = payload.get("search_metadata")
        status = metadata.get("status") if isinstance(metadata, dict) else None
        if payload.get("error"):
            if status == "Success":
                return SerpApiAnalysis(results=[], total=0).model_dump(exclude_unset=True)
            return self._api_error("search failed")
        if status == "Error":
            return self._api_error("search failed")

        rows = payload.get("organic_results", payload.get("news_results"))
        if rows is None and status == "Success":
            return SerpApiAnalysis(results=[], total=0).model_dump(exclude_unset=True)
        if not isinstance(rows, list):
            return self._api_error("unexpected response")

        results: list[SerpApiResult] = []
        for row in rows:
            if not isinstance(row, dict):
                continue
            url = row.get("link")
            if not isinstance(url, str) or not url.startswith(("https://", "http://")):
                continue
            title = row.get("title")
            snippet = row.get("snippet")
            results.append(
                SerpApiResult(
                    title=title if isinstance(title, str) and title else url,
                    description=snippet if isinstance(snippet, str) else "",
                    url=url,
                )
            )
        return SerpApiAnalysis(results=results, total=len(results)).model_dump(exclude_unset=True)

    @staticmethod
    def _api_error(reason: str) -> dict[str, object]:
        logger.warning("SerpApi search: %s", reason)
        return SerpApiAnalysis(results=[], total=None, error="API Error").model_dump()

    @override
    def create_export_row(self, analysis_result: dict[str, object] | None) -> dict[str, int | None]:
        total = analysis_result.get("total") if analysis_result else None
        return {"serpapi_results_count": total if isinstance(total, int) else None}
