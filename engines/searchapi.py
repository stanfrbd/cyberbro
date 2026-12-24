import logging
from typing import TypedDict
from urllib.parse import urlsplit

import requests
from pydantic import BaseModel, ValidationError
from typing_extensions import override

from models.base_engine import BaseEngine
from models.observable import Observable, ObservableFlag

logger = logging.getLogger(__name__)

SEARCHAPI_URL: str = "https://www.searchapi.io/api/v1/search"
NO_RESULTS_ERROR: str = "didn't return any results"


class SearchApiMetadata(BaseModel):
    status: str = ""


class SearchApiRow(BaseModel):
    # Rows also carry base64 favicons and thumbnails: fields not declared here are dropped.
    title: str | None = None
    link: str | None = None
    snippet: str | None = None
    domain: str | None = None


class SearchApiResponse(BaseModel):
    search_metadata: SearchApiMetadata = SearchApiMetadata()
    error: str = ""
    organic_results: list[SearchApiRow] | None = None


class SearchApiResult(TypedDict):
    title: str
    description: str
    url: str


SearchApiAnalysis = dict[str, int | list[SearchApiResult] | None]


class SearchApiEngine(BaseEngine):
    @property
    @override
    def name(self) -> str:
        return "searchapi"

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
    def analyze(self, observable: Observable) -> SearchApiAnalysis | None:
        api_key: str = self.secrets.searchapi_api_key.strip()
        if not api_key:
            logger.error("Missing SEARCHAPI_API_KEY for %s observable", observable.value)
            return None
        if not (api_key.isascii() and api_key.isprintable()):
            logger.error("SEARCHAPI_API_KEY contains invalid characters")
            return self._api_error()

        try:
            response = requests.get(
                SEARCHAPI_URL,
                headers={"Authorization": f"Bearer {api_key}"},
                params={"engine": "google", "q": f'"{observable.value}"'},
                proxies=self.proxies,
                verify=self.ssl_verify,
                timeout=30,
            )
        except requests.exceptions.RequestException as e:
            logger.error("Network error querying SearchApi for '%s': %s", observable.value, e)
            return self._api_error()

        try:
            payload = SearchApiResponse.model_validate_json(response.content)
        except ValidationError:
            payload = None

        problem = self._find_problem(response.status_code, payload)
        if payload is None or problem:
            logger.error("SearchApi error for '%s': %s", observable.value, problem)
            return self._api_error()

        results = self._format_rows(payload.organic_results or [])
        if payload.organic_results and not results:
            logger.error("SearchApi returned no usable link for '%s'", observable.value)
            return self._api_error()
        return {"results": results, "total": len(results)}

    @staticmethod
    def _find_problem(status_code: int, payload: SearchApiResponse | None) -> str:
        """Describe why a response is not a valid search, or return an empty string."""
        error = payload.error if payload else ""
        if status_code in (401, 403):
            return f"HTTP {status_code}, check SEARCHAPI_API_KEY. {error}"
        if status_code >= 400:
            return f"HTTP {status_code}. {error}"
        if payload is None:
            return "unexpected response"
        success = payload.search_metadata.status == "Success"
        if error and not (success and NO_RESULTS_ERROR in error):
            return error
        if not success and payload.organic_results is None:
            return "unexpected response"
        return ""

    @staticmethod
    def _api_error() -> SearchApiAnalysis:
        # Shown in the report, so that a failed search does not look like "Not Found".
        return {
            "results": [
                {
                    "title": "API Error",
                    "description": "Check Cyberbro logs for details",
                    "url": "",
                }
            ],
            "total": None,
        }

    @staticmethod
    def _format_rows(rows: list[SearchApiRow]) -> list[SearchApiResult]:
        results: list[SearchApiResult] = []
        for row in rows:
            if not row.link or not row.link.startswith(("http://", "https://")):
                continue
            title = row.title or row.link
            link = urlsplit(row.link)
            # A Google redirect link hides the destination, so the title names the site.
            if row.domain and link.path == "/goto" and link.netloc == "www.google.com":
                title = f"{title} ({row.domain})"
            results.append({"title": title, "description": row.snippet or "", "url": row.link})
        return results

    @override
    def create_export_row(self, analysis_result: SearchApiAnalysis | None) -> dict[str, int | None]:
        total = analysis_result.get("total") if analysis_result else None
        return {"searchapi_results_count": total if isinstance(total, int) else None}
