"""Bounded local evidence queries and export data minimization."""


def matches(item, entity):
    return entity in (
        item["flow"],
        item["id"],
        item["a"],
        item["b"],
        item["process"].get("id"),
    )


def investigate(snapshot, entity, question):
    selected = (
        [item for item in snapshot["events"] if matches(item, entity)]
        if entity
        else snapshot["events"]
    )
    evidence = {item["id"]: item for item in selected[-40:]}
    alerts = [
        alert
        for alert in snapshot["alerts"]
        if alert["event"] in evidence and not alert["dismissed"]
    ]
    claims = []

    def cite(text, item):
        claims.append({"text": text, "event": item["id"], "utc": item["utc"]})

    if alerts:
        alert = alerts[-1]
        item = evidence[alert["event"]]
        cite(
            f"{alert['title']}. "
            + " ".join(flag["detail"] for flag in alert["indicators"]),
            item,
        )
    if evidence:
        first, last = next(iter(evidence.values())), next(reversed(evidence.values()))
        if question != "process":
            cite(
                f"First matching observation in the available evidence used {first['protocol']} port {first['port']}.",
                first,
            )
        process = last["process"]
        if process["confidence"] == "unknown":
            cite(
                "The collector did not identify a unique local process for this observation.",
                last,
            )
        else:
            cite(
                f"Process: {process['name']} (PID {process['pid']}, {process['confidence']} attribution).",
                last,
            )
    if not claims:
        missing = "No matching event had been recorded at this replay cursor."
    elif not alerts:
        missing = "No active alert matches this selection at this cursor. Earlier or later observations may differ."
    else:
        missing = "Heuristics indicate unusual behavior. Intent, payload content, and compromise are unverified."
    return {
        "title": "What changed" if question == "changes" else "Process attribution",
        "claims": claims,
        "missing": missing,
        "engine": "local evidence",
        "start": snapshot["start"],
        "end": snapshot["end"],
    }


def export_report(snapshot, entity):
    selected = [
        item for item in snapshot["events"] if not entity or matches(item, entity)
    ]
    event_ids = {item["id"] for item in selected}
    devices = {}
    flows = {}

    def alias(mapping, key, prefix):
        return mapping.setdefault(key, f"{prefix}-{len(mapping) + 1}")

    events = [
        {
            "id": item["id"],
            "utc": item["utc"],
            "source": item["source"],
            "flow": alias(flows, item["flow"], "flow"),
            "protocol": item["protocol"],
            "port": item["port"],
            "bytes": item["bytes"],
            "origin": alias(devices, item["src"], "device"),
            "peer": alias(devices, item["dst"], "device"),
            "attribution": item["process"]["confidence"],
        }
        for item in selected
    ]
    alerts = [
        {
            **{
                key: alert[key]
                for key in (
                    "id",
                    "event",
                    "utc",
                    "severity",
                    "confidence",
                    "indicators",
                )
            },
            "flow": flows[alert["flow"]],
        }
        for alert in snapshot["alerts"]
        if alert["event"] in event_ids
    ]
    return {
        "schema": 1,
        "mode": snapshot["mode"],
        "start": snapshot["start"],
        "end": snapshot["end"],
        "truncated": snapshot["truncated"],
        "events": events,
        "alerts": alerts,
    }
