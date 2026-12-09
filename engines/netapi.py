import logging
import threading
import time
from typing import Any, ClassVar

import requests
from requests.exceptions import HTTPError, JSONDecodeError, RequestException
from typing_extensions import override

from models.base_engine import BaseEngine
from models.observable import Observable, ObservableType

logger = logging.getLogger(__name__)

API_URL = "https://netapi.com/api-json/"
USER_AGENT = "netapi-cyberbro/1.0"

IP_TYPES = ObservableType.IPV4 | ObservableType.IPV6

# Without a token the compromised-check method allows 30 requests a minute and
# 1,000 a day per client IP. A bulk analysis starts one thread per observable
# at once, so requests are started at most one per interval, shared by every
# thread of the process. A single lookup is not delayed.
MIN_REQUEST_INTERVAL = 2.0  # seconds: 30 requests a minute

# On a 429 the API sends Retry-After (60 s for the per-minute limit, the time
# until 00:00 UTC for the daily one). The other lookups of the run are held
# back for that long, up to the cap, and this lookup is given up.
MAX_HOLD = 60

LIST_PAGES = {
    "ip": "https://netapi.com/compromised-ips/",
    "domain": "https://netapi.com/compromised-urls/",
}


class NetAPIEngine(BaseEngine):
    """Check an observable against the NetAPI compromised domain and IP lists.

    An IP is checked against the addresses that attacked NetAPI's own honeypot
    sensors (listed for 48 hours after the last attack). A domain is checked
    against the live list of malware domains held by sinkhole name servers,
    domains related to confirmed phishing domains and the CERT Polska list; a
    hostname also matches a listed parent domain. Both lists are CC BY 4.0.
    The method needs no key.
    """

    # Shared by every thread in the process, because the limit is per client IP.
    _throttle_lock: ClassVar[threading.Lock] = threading.Lock()
    _next_request_at: ClassVar[float] = 0.0

    @property
    def name(self) -> str:
        return "netapi"

    @property
    @override
    def supported_types(self) -> ObservableType:
        return ObservableType.FQDN | ObservableType.URL | IP_TYPES

    def analyze(self, observable: Observable) -> dict[str, Any] | None:
        value = self._query_value(observable)
        if not value:
            logger.error("Could not extract a host from %s", observable.value)
            return None

        data = self._check(value)
        if data is None:
            return None

        kind = "ip" if observable.type in IP_TYPES else "domain"
        lists = data.get("lists")
        page = lists.get("page") if isinstance(lists, dict) else None
        return {
            "listed_now": bool(data.get("listed_now")),
            "listed_ever": bool(data.get("listed_ever")),
            "matched_value": data.get("matched_value"),
            "first_seen": data.get("first_seen"),
            "last_seen": data.get("last_seen"),
            "block_reason": data.get("block_reason"),
            "threat_type": data.get("threat_type"),
            "link": page if isinstance(page, str) and page else LIST_PAGES[kind],
        }

    @staticmethod
    def _query_value(observable: Observable) -> str:
        """The IP or host to check; a URL is checked by its host."""
        if observable.type is ObservableType.URL:
            return observable._return_fqdn_from_url()
        return observable.value.strip()

    def _check(self, value: str) -> dict[str, Any] | None:
        self._wait_for_turn()
        try:
            response = requests.get(
                API_URL,
                params={"method": "compromised-check", "value": value},
                headers={"User-Agent": USER_AGENT},
                proxies=self.proxies,
                verify=self.ssl_verify,
                timeout=10,
            )
            if response.status_code == 429:
                self._hold_after_rate_limit(response)
                return None
            response.raise_for_status()
            data = response.json()
        except (HTTPError, JSONDecodeError, RequestException, ValueError) as e:
            logger.error("Error querying NetAPI for '%s': %s", value, e, exc_info=True)
            return None

        if not isinstance(data, dict) or "error" in data:
            logger.error("Unexpected answer from NetAPI for '%s': %s", value, data)
            return None
        return data

    @classmethod
    def _wait_for_turn(cls) -> None:
        with cls._throttle_lock:
            now = time.monotonic()
            start = max(now, cls._next_request_at)
            cls._next_request_at = start + MIN_REQUEST_INTERVAL
        if start > now:
            time.sleep(start - now)

    @classmethod
    def _hold_after_rate_limit(cls, response: requests.Response) -> None:
        header = response.headers.get("Retry-After", "").strip()
        seconds = min(int(header) if header.isdigit() else MAX_HOLD, MAX_HOLD)
        with cls._throttle_lock:
            cls._next_request_at = max(cls._next_request_at, time.monotonic() + seconds)
        logger.warning("NetAPI rate limit reached, holding NetAPI lookups for %d s", seconds)

    def create_export_row(self, analysis_result: Any) -> dict[str, Any]:
        if not analysis_result:
            return {
                f"netapi_{k}": None for k in ["listed_now", "listed_ever", "threat", "last_seen"]
            }

        return {
            "netapi_listed_now": analysis_result.get("listed_now"),
            "netapi_listed_ever": analysis_result.get("listed_ever"),
            "netapi_threat": analysis_result.get("threat_type")
            or analysis_result.get("block_reason"),
            "netapi_last_seen": analysis_result.get("last_seen"),
        }
