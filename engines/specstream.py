import logging
from typing import Any

import requests

from models.base_engine import BaseEngine
from models.observable import Observable, ObservableType

logger = logging.getLogger(__name__)

SPECSTREAM_SEARCH_URL: str = "https://api.specstream.ai/v1/web-search"


class SpecStreamEngine(BaseEngine):
    @property
    def name(self):
        return "specstream"

    @property
    def supported_types(self) -> ObservableType:
        return (
            ObservableType.CHROME_EXTENSION
            | ObservableType.FQDN
            | ObservableType.IPV4
            | ObservableType.IPV6
            | ObservableType.MD5
            | ObservableType.SHA1
            | ObservableType.SHA256
            | ObservableType.URL
            | ObservableType.EMAIL
        )

    def analyze(self, observable: Observable) -> dict[str, Any] | None:
        api_key: str = self.secrets.specstream

        if not api_key:
            logger.error("Missing SpecStream API key for %s observable", observable.value)
            return None

        # A quoted phrase is searched as a phrase, so pages holding the exact observable come first.
        params: dict[str, str | int] = {"q": f'"{observable.value}"', "num": 10, "speed": "fast"}
        headers: dict[str, str] = {"Authorization": f"Bearer {api_key}"}

        try:
            resp = requests.get(
                SPECSTREAM_SEARCH_URL,
                params=params,
                headers=headers,
                proxies=self.proxies,
                verify=self.ssl_verify,
                timeout=15,
            )

            if resp.status_code >= 400:
                logger.warning(
                    "SpecStream error for '%s': HTTP %s %s",
                    observable.value,
                    resp.status_code,
                    resp.text[:200],
                )
                return {
                    "results": [
                        {
                            "title": "API Error",
                            "description": "Check Cyberbro logs for details",
                            "url": "",
                        }
                    ],
                    "total": 0,
                }

            try:
                body = resp.json()
            except ValueError:
                logger.error(
                    "Expected JSON from SpecStream for '%s' but got none.", observable.value
                )
                return None

            data = body.get("data") or {}
            sources: list = data.get("sources") or []
            search_results = [
                {
                    "title": item.get("title") or item.get("url"),
                    "description": item.get("snippet"),
                    "url": item.get("url"),
                }
                for item in sources
                if isinstance(item, dict) and item.get("url")
            ]

            return {"results": search_results, "total": len(search_results)}

        except requests.RequestException as e:
            logger.error(
                "Network error querying SpecStream for '%s': %s", observable.value, e, exc_info=True
            )
        except Exception as e:
            logger.error(
                "Unexpected error querying SpecStream for '%s': %s",
                observable.value,
                e,
                exc_info=True,
            )

        return None

    def create_export_row(self, analysis_result: Any) -> dict:
        return {
            "specstream_results_count": analysis_result.get("total") if analysis_result else None
        }
