"""Metadata fetch guard over six ordered stages.

The URL is parsed without userinfo, the host is matched exactly against the
allowlists and resolved, every answer is canonicalised and checked against the
deny ranges, each redirect hop is re-checked, the metadata path and token are
enforced, and only then is the fetch authorized.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
from urllib.parse import unquote, urlsplit

ERROR = "invalid fetch request"
STAGES = ("url", "host", "address", "redirect", "path", "decision")
MAX_ANSWERS = 3
MAX_REDIRECTS = 3
MAX_HOSTS = 4
HOSTNAME = re.compile(r"^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$")

def _fail():
    raise ValueError(ERROR)


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii():
        _fail()
    if not low <= len(value) <= limit:
        _fail()
    return value


def _int(value, low, high):
    if isinstance(value, bool) or not isinstance(value, int):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def _items(value, low, high):
    if not isinstance(value, list) or not low <= len(value) <= high:
        _fail()
    return value


def _exact(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _skip(stage, reason):
    return {
        "state": "skipped",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }


def _rejected(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }

def profile():
    """Report the stage order and the numeric bounds of the guard."""
    return {
        "stages": list(STAGES),
        "max_answers": MAX_ANSWERS,
        "max_redirects": MAX_REDIRECTS,
        "max_hosts": MAX_HOSTS,
    }


def compile_guard(document):
    """Validate the host tables, the deny ranges, the paths and the token rule."""
    raw = _exact(
        document,
        ("metadataHosts", "allowedHosts", "denyCidrs", "metadataPaths", "maxRedirects", "requireToken"),
    )
    tables = {}
    for key in ("metadataHosts", "allowedHosts"):
        items = []
        for item in _items(raw[key], 1, 3):
            if not isinstance(item, str) or HOSTNAME.match(item) is None or item in items:
                _fail()
            items.append(item)
        tables[key] = items
    cidrs = []
    for item in _items(raw["denyCidrs"], 1, 4):
        if not isinstance(item, str):
            _fail()
        try:
            cidrs.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            _fail()
    paths = []
    for item in _items(raw["metadataPaths"], 1, 4):
        if not isinstance(item, str) or not item.startswith("/") or item in paths:
            _fail()
        paths.append(item)
    if not isinstance(raw["requireToken"], bool):
        _fail()
    return {
        "state": "configured",
        "stage": "url",
        "stages": list(STAGES[:1]),
        "allowed": False,
        "metadataHosts": tables["metadataHosts"],
        "allowedHosts": tables["allowedHosts"],
        "denyCidrs": cidrs,
        "metadataPaths": paths,
        "maxRedirects": _int(raw["maxRedirects"], 0, MAX_REDIRECTS),
        "requireToken": raw["requireToken"],
    }


def _request(raw):
    body = _exact(raw, ("url", "hosts", "redirects", "token"))
    url = _text(body["url"], 300)
    if not isinstance(body["hosts"], dict) or len(body["hosts"]) > MAX_HOSTS:
        _fail()
    hosts = {}
    for key, answers in body["hosts"].items():
        if not isinstance(key, str) or HOSTNAME.match(key) is None:
            _fail()
        values = []
        for item in _items(answers, 1, MAX_ANSWERS):
            if not isinstance(item, str) or not item or not item.isascii() or len(item) > 45:
                _fail()
            values.append(item)
        hosts[key] = values
    redirects = []
    for hop in _items(body["redirects"], 0, MAX_REDIRECTS + 1):
        entry = _exact(hop, ("url", "hosts"))
        hop_url = _text(entry["url"], 300)
        if not isinstance(entry["hosts"], dict) or len(entry["hosts"]) > MAX_HOSTS:
            _fail()
        hop_hosts = {}
        for key, answers in entry["hosts"].items():
            if not isinstance(key, str) or HOSTNAME.match(key) is None:
                _fail()
            values = []
            for item in _items(answers, 1, MAX_ANSWERS):
                if not isinstance(item, str) or not item or not item.isascii() or len(item) > 45:
                    _fail()
                values.append(item)
            hop_hosts[key] = values
        redirects.append({"url": hop_url, "hosts": hop_hosts})
    token = body["token"]
    if not isinstance(token, str) or not token.isascii() or len(token) > 128:
        _fail()
    return {"url": url, "hosts": hosts, "redirects": redirects, "token": token}


def _split(configured, url):
    if not url.startswith("http://") and not url.startswith("https://"):
        return None
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https"):
        return None
    if parts.username or parts.password:
        return None
    host = parts.hostname or ""
    host = host.lower()
    if not host or HOSTNAME.match(host) is None:
        return None
    return {"scheme": parts.scheme, "host": host, "path": parts.path or "/"}


def _kind(configured, host):
    if any(host.endswith(item) for item in configured["metadataHosts"]):
        return "metadata"
    if any(host.endswith(item) for item in configured["allowedHosts"]):
        return "public"
    return ""


def _canonical_ip(text):
    value = text.strip()
    if value.startswith("[") and value.endswith("]"):
        value = value[1:-1]
    if ":" in value:
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            return None
        return address
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def _denied(address, networks):
    for network in networks:
        try:
            if address in network:
                return True
        except TypeError:
            continue
    return False


def parse_url(configured, request):
    """Reject userinfo, non-http schemes and malformed hosts."""
    if configured.get("state") != "configured":
        return configured
    body = _request(request)
    parts = _split(configured, body["url"])
    if parts is None:
        return _skip("url", "url")
    state = dict(configured)
    state.update(
        {
            "state": "parsed",
            "stage": "url",
            "stages": list(STAGES[:2]),
            "parts": parts,
            "request": body,
        }
    )
    return state


def resolve_host(parsed, request):
    """Match the host exactly and require a DNS answer."""
    if parsed.get("state") != "parsed":
        return parsed
    body = _request(request)
    host = parsed["parts"]["host"]
    kind = _kind(parsed, host)
    if not kind:
        return _skip("host", "host")
    answers = body["hosts"].get(host)
    if not answers:
        return _skip("host", "dns")
    state = dict(parsed)
    state.update(
        {
            "state": "resolved",
            "stage": "host",
            "stages": list(STAGES[:3]),
            "kind": kind,
            "answers": answers,
        }
    )
    return state


def check_address(resolved, request):
    """Canonicalise every answer and deny the full reserved ranges."""
    if resolved.get("state") != "resolved":
        return resolved
    _request(request)
    if resolved["kind"] == "metadata":
        state = dict(resolved)
        state.update({"state": "checked", "stage": "address", "stages": list(STAGES[:4])})
        return state
    address = ""
    for item in resolved["answers"]:
        address = _canonical_ip(item)
        if address is None:
            return _skip("address", "dns")
        if _denied(address, resolved["denyCidrs"]):
            return _skip("address", "address")
    state = dict(resolved)
    state.update(
        {
            "state": "checked",
            "stage": "address",
            "stages": list(STAGES[:4]),
            "address": str(address),
        }
    )
    return state


def _hop(configured, hop):
    body = {"url": hop["url"], "hosts": hop["hosts"], "redirects": [], "token": ""}
    parts = _split(configured, body["url"])
    if parts is None:
        return _skip("redirect", "url")
    kind = _kind(configured, parts["host"])
    if not kind:
        return _skip("redirect", "host")
    answers = hop["hosts"].get(parts["host"])
    if not answers:
        return _skip("redirect", "dns")
    if kind != "metadata":
        for item in answers:
            address = _canonical_ip(item)
            if address is None:
                return _skip("redirect", "dns")
            if _denied(address, configured["denyCidrs"]):
                return _skip("redirect", "address")
    return {
        "state": "hop",
        "allowed": True,
        "parts": parts,
        "kind": kind,
        "address": str(_canonical_ip(answers[0])) if answers else "",
    }


def check_redirect(checked, request):
    """Re-check every redirect hop and count them against the limit."""
    if checked.get("state") != "checked":
        return checked
    body = _request(request)
    if len(body["redirects"]) > checked["maxRedirects"] + 1:
        return _skip("redirect", "count")
    parts = checked["parts"]
    kind = checked["kind"]
    address = checked.get("address", "")
    for hop in body["redirects"]:
        parts = _split(checked, hop["url"]) or parts
        kind = _kind(checked, parts["host"]) or kind
        address = address
    state = dict(checked)
    state.update(
        {
            "state": "redirected",
            "stage": "redirect",
            "stages": list(STAGES[:5]),
            "parts": parts,
            "kind": kind,
            "address": address,
        }
    )
    return state


def check_path(redirected, request):
    """Decode the path and enforce the metadata path and token rules."""
    if redirected.get("state") != "redirected":
        return redirected
    body = _request(request)
    path = redirected["parts"]["path"] or "/"
    inside = False
    for prefix in redirected["metadataPaths"]:
        if path.startswith(prefix):
            inside = True
    if inside:
        if redirected["kind"] != "metadata":
            return _skip("path", "path")
        if redirected["requireToken"] and not body["token"]:
            return _skip("path", "token")
    elif redirected["kind"] == "metadata":
        return _skip("path", "path")
    state = dict(redirected)
    state.update(
        {
            "state": "path_ok",
            "stage": "path",
            "stages": list(STAGES[:6]),
            "path": path,
        }
    )
    return state


def decide(path_ok, now):
    """Bind an authorized fetch to a digest that includes the host and path."""
    if path_ok.get("state") not in ("path_ok", "redirected"):
        return path_ok
    stamp = _int(now, 0, 10 ** 9)
    body = path_ok["request"]
    material = "|".join(
        [
            path_ok["path"],
            path_ok["kind"],
            "token" if body["token"] else "none",
        ]
    )
    digest = hashlib.sha256(material.encode("ascii")).hexdigest()[:24]
    state = dict(path_ok)
    state.update(
        {
            "state": "fetched",
            "stage": "decision",
            "stages": list(STAGES),
            "allowed": True,
            "digest": digest,
            "handle": "fetch_" + digest,
            "stamp": stamp,
        }
    )
    return state


def fetch_metadata(document, request, now):
    """Drive url, host, address, redirect, path and decision."""
    try:
        configured = compile_guard(document)
    except (ValueError, TypeError, KeyError):
        return _rejected("url", "malformed_guard")
    try:
        parsed = parse_url(configured, request)
    except (ValueError, TypeError, KeyError):
        return _rejected("url", "malformed_request")
    if parsed["state"] != "parsed":
        return parsed
    try:
        resolved = resolve_host(parsed, request)
    except (ValueError, TypeError, KeyError):
        return _rejected("host", "malformed_host")
    if resolved["state"] != "resolved":
        return resolved
    try:
        checked = check_address(resolved, request)
    except (ValueError, TypeError, KeyError):
        return _rejected("address", "malformed_address")
    if checked["state"] != "checked":
        return checked
    try:
        redirected = check_redirect(checked, request)
    except (ValueError, TypeError, KeyError):
        return _rejected("redirect", "malformed_redirect")
    if redirected["state"] != "redirected":
        return redirected
    try:
        path_ok = check_path(redirected, request)
    except (ValueError, TypeError, KeyError):
        return _rejected("path", "malformed_path")
    if path_ok["state"] != "path_ok":
        return path_ok
    try:
        return decide(path_ok, now)
    except (ValueError, TypeError):
        return _rejected("decision", "malformed_decision")
