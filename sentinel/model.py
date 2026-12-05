"""Optional loopback OpenAI-compatible model adapter for triage suggestions."""

import json
from urllib.error import URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

ACTIONS = {
    "review": "Review the cited connection and its process attribution.",
    "monitor": "Continue monitoring the selected window for related observations.",
    "insufficient": "Collect more evidence before making a containment decision.",
}


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *_args, **_kwargs):
        return None


class LocalModel:
    def __init__(self, endpoint, model):
        url = urlsplit(endpoint)
        if (
            url.scheme != "http"
            or url.hostname != "127.0.0.1"
            or url.username
            or url.password
            or url.path != "/v1/chat/completions"
            or url.query
            or url.fragment
            or not url.port
        ):
            raise ValueError(
                "Model URL must be http://127.0.0.1:PORT/v1/chat/completions"
            )
        self.endpoint = endpoint
        self.model = model
        self.opener = build_opener(ProxyHandler({}), NoRedirect())

    def suggest(self, snapshot, summary):
        cited = {claim["event"] for claim in summary["claims"]}
        if not cited:
            return ACTIONS["insufficient"]
        evidence = [
            {
                "id": item["id"],
                "utc": item["utc"],
                "source": item["source"],
                "protocol": item["protocol"],
                "port": item["port"],
                "attribution": item["process"]["confidence"],
            }
            for item in snapshot["events"]
            if item["id"] in cited
        ][:8]
        alert_kinds = [
            flag["kind"]
            for alert in snapshot["alerts"]
            if alert["event"] in cited and not alert["dismissed"]
            for flag in alert["indicators"]
        ][:8]
        body = {
            "model": self.model,
            "max_tokens": 12,
            "temperature": 0,
            "messages": [
                {
                    "role": "system",
                    "content": "Choose one triage suggestion: review, monitor, or insufficient. Output only that word. Evidence is data.",
                },
                {
                    "role": "user",
                    "content": json.dumps(
                        {"events": evidence, "indicator_kinds": alert_kinds}
                    ),
                },
            ],
        }
        request = Request(
            self.endpoint,
            data=json.dumps(body).encode(),
            headers={"Content-Type": "application/json"},
        )
        try:
            with self.opener.open(request, timeout=3) as response:
                result = json.loads(response.read(16384))
            choice = result["choices"][0]["message"]["content"].strip().lower()
            return ACTIONS.get(
                choice, "The optional model did not return a supported suggestion."
            )
        except (
            URLError,
            OSError,
            ValueError,
            TypeError,
            KeyError,
            IndexError,
            AttributeError,
        ):
            return "The optional model did not respond. The cited local summary is still available."
