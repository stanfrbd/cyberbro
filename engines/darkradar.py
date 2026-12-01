import logging
from typing import Any

import requests
from requests.exceptions import JSONDecodeError, RequestException

from models.base_engine import BaseEngine
from models.observable import Observable, ObservableType

logger = logging.getLogger(__name__)

# Dark Radar free search API: no key, masked summary.
# Docs: https://darkradar.com/docs/free-api
API_URL = "https://api.darkradar.com/api/data"


class DarkRadarEngine(BaseEngine):
    @property
    def name(self):
        return "darkradar"

    @property
    def supported_types(self) -> ObservableType:
        return ObservableType.EMAIL | ObservableType.FQDN | ObservableType.URL

    def analyze(self, observable: Observable) -> dict[str, Any] | None:
        if observable.type is ObservableType.URL:
            lookup_value: str = observable._return_fqdn_from_url()
            if not lookup_value:
                logger.error("Invalid URL passed to Dark Radar: %s", observable.value)
                return None
            lookup_type = ObservableType.FQDN
        else:
            lookup_value = observable.value
            lookup_type = observable.type

        match lookup_type:
            case ObservableType.EMAIL:
                search_type = "email"
            case ObservableType.FQDN:
                search_type = "domain"
            case _:
                logger.error("Unsupported observable type for Dark Radar: %s", lookup_type)
                return None

        try:
            response = requests.get(
                API_URL,
                params={"searchType": search_type, "searchValue": lookup_value},
                headers={"User-Agent": "cyberbro", "Accept-Language": "en"},
                proxies=self.proxies,
                verify=self.ssl_verify,
                timeout=30,
            )
            response.raise_for_status()
            data = response.json().get("data")
        except (RequestException, JSONDecodeError, AttributeError) as e:
            logger.error(
                "Error while querying Dark Radar for '%s': %s", observable.value, e, exc_info=True
            )
            return None

        if not isinstance(data, dict):
            return None
        return data

    def create_export_row(self, analysis_result: Any) -> dict:
        keys = [
            "found",
            "last_seen",
            "stealer_family",
            "total",
            "employees",
            "users",
            "third_parties",
            "families",
        ]
        if not analysis_result:
            return {f"dr_{k}": None for k in keys}

        counts = analysis_result.get("counts") or {}
        families = analysis_result.get("families") or []
        return {
            "dr_found": analysis_result.get("found"),
            "dr_last_seen": analysis_result.get("lastSeen"),
            "dr_stealer_family": analysis_result.get("stealerFamily"),
            "dr_total": counts.get("total"),
            "dr_employees": counts.get("employees"),
            "dr_users": counts.get("users"),
            "dr_third_parties": counts.get("thirdParties"),
            "dr_families": ", ".join(
                f"{f.get('name')} ({f.get('share')}%)" for f in families if f.get("name")
            ),
        }
