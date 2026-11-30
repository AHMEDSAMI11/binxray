"""VirusTotal v3 lookup (optional, requires an API key)."""

import os

import requests

VT_ENDPOINT = "https://www.virustotal.com/api/v3/files/{id}"


class VTError(Exception):
    pass


def resolve_api_key(cli_key=None):
    """API key priority: CLI arg > BINXRAY_VT_KEY > VT_API_KEY."""
    return cli_key or os.environ.get("BINXRAY_VT_KEY") or os.environ.get("VT_API_KEY")


def fetch_report(file_hash, api_key, timeout=30):
    """Fetch the report for a sha256/md5 *file_hash* from VirusTotal."""
    key = resolve_api_key(api_key)
    if not key:
        raise VTError(
            "no API key. Pass --api-key or export BINXRAY_VT_KEY=... "
            "(free key: https://www.virustotal.com/gui/my-apikey)"
        )
    try:
        response = requests.get(
            VT_ENDPOINT.format(id=file_hash),
            headers={"x-apikey": key, "User-Agent": "BinXray/1.0"},
            timeout=timeout,
        )
    except requests.RequestException as exc:
        raise VTError("network error: %s" % exc)

    if response.status_code == 404:
        raise VTError("file is unknown to VirusTotal (hash not found)")
    if response.status_code == 401:
        raise VTError("invalid API key (401)")
    if response.status_code == 429:
        raise VTError("rate limit exceeded (429) — free tier allows 4 lookups/min")
    if response.status_code != 200:
        raise VTError("HTTP %d from VirusTotal" % response.status_code)
    return response.json()


def parse_report(payload):
    """Extract compact stats + top detections from the raw VT JSON."""
    attributes = payload["data"]["attributes"]
    stats = attributes.get("last_analysis_stats", {})
    results = attributes.get("last_analysis_results", {})

    detections = []
    for engine, verdict in results.items():
        category = verdict.get("category", "undetected")
        if category in ("malicious", "suspicious"):
            detections.append(
                {
                    "engine": engine,
                    "category": category,
                    "result": verdict.get("result") or "-",
                }
            )
    detections.sort(key=lambda d: d["category"])

    names = attributes.get("names") or []
    return {
        "sha256": attributes.get("sha256"),
        "names": names[:5],
        "type": attributes.get("type_description"),
        "size": attributes.get("size"),
        "stats": {
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "undetected": stats.get("undetected", 0),
            "harmless": stats.get("harmless", 0),
            "timeout": stats.get("timeout", 0),
        },
        "detections": detections,
        "reputation": attributes.get("reputation"),
        "first_seen": attributes.get("first_submission_date"),
        "last_seen": attributes.get("last_analysis_date"),
    }
