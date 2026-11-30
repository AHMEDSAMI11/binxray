"""YARA scanning with built-in and user-supplied rule sets."""

import os

try:
    import yara

    _HAS_YARA = True
except ImportError:  # pragma: no cover
    yara = None
    _HAS_YARA = False

BUILTIN_RULES_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "rules", "builtin.yar")

_SEVERITY_RANK = {"high": 3, "medium": 2, "info": 1}


def is_available():
    return _HAS_YARA


def _match_strings(match, limit=6):
    """Normalize yara match strings across yara-python 3.x and 4.x."""
    out = []
    raw = getattr(match, "strings", []) or []
    for item in raw:
        # yara-python 4.3+: StringMatch objects
        ident = getattr(item, "identifier", None)
        if ident is not None:
            offsets = []
            for inst in getattr(item, "instances", [])[:limit]:
                offsets.append(getattr(inst, "offset", None))
            out.append({"id": str(ident), "offsets": [o for o in offsets if o is not None]})
        else:
            # yara-python 3.x: (offset, id, data) tuples
            try:
                offset, iid, _data = item
                out.append({"id": str(iid), "offsets": [offset]})
            except (TypeError, ValueError):
                continue
        if len(out) >= limit:
            break
    return out


def load_rule_files(extra_paths=None, builtin=True):
    """Compile rule files individually; bad files are skipped with an error.

    Returns ``(compiled_rulesets, errors)``.
    """
    if not _HAS_YARA:
        return [], ["yara-python is not installed"]
    paths = []
    if builtin:
        paths.append(("builtin", BUILTIN_RULES_PATH))
    for path in extra_paths or []:
        paths.append((os.path.basename(path), path))

    rulesets = []
    errors = []
    for label, path in paths:
        try:
            rulesets.append(yara.compile(filepath=path))
        except yara.Error as exc:
            errors.append("%s: %s" % (label, exc))
    return rulesets, errors


def scan_file(path, extra_paths=None, builtin=True):
    """Scan *path* with YARA. Returns a summary dict."""
    if not _HAS_YARA:
        return {
            "available": False,
            "error": "yara-python is not installed (pip install yara-python)",
            "matches": [],
            "rulesets_loaded": 0,
        }

    rulesets, errors = load_rule_files(extra_paths, builtin=builtin)
    matches = []
    for ruleset in rulesets:
        try:
            for match in ruleset.match(path):
                meta = dict(getattr(match, "meta", {}) or {})
                severity = str(meta.get("severity", "medium")).lower()
                if severity not in _SEVERITY_RANK:
                    severity = "medium"
                matches.append(
                    {
                        "rule": match.rule,
                        "severity": severity,
                        "meta": meta,
                        "strings": _match_strings(match),
                    }
                )
        except yara.Error as exc:
            errors.append("scan failed: %s" % exc)

    matches.sort(key=lambda m: _SEVERITY_RANK.get(m["severity"], 0), reverse=True)
    return {
        "available": True,
        "rulesets_loaded": len(rulesets),
        "errors": errors,
        "matches": matches,
        "n_matches": len(matches),
    }
