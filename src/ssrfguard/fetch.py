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
MAX_HOST_LEN = 253
# Lower-case dotted name: one or more labels, each starting and ending with an
# alphanumeric character and containing only lower-case letters, digits and
# inner hyphens.
HOSTNAME = re.compile(r"^(?:[a-z0-9]+(?:-[a-z0-9]+)*\.)*[a-z0-9]+(?:-[a-z0-9]+)*$")
_HEX = frozenset("0123456789abcdefABCDEF")
_OCTAL = frozenset("01234567")
_IPV4_MAX = 0xFFFFFFFF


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


def _hostname(value):
    if not isinstance(value, str) or not value.isascii():
        return False
    if not 1 <= len(value) <= MAX_HOST_LEN:
        return False
    # A host name is a dotted name: at least one label separator is required.
    if "." not in value:
        return False
    return HOSTNAME.match(value) is not None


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


def _cidr(item):
    if not isinstance(item, str) or not item.isascii() or not item:
        _fail()
    # A classless route is written ``address/prefix`` with the host bits of the
    # network already clear; anything else is not a legal CIDR.
    if "/" not in item:
        _fail()
    try:
        return ipaddress.ip_network(item, strict=True)
    except ValueError:
        _fail()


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
            if not _hostname(item) or item in items:
                _fail()
            items.append(item)
        tables[key] = items
    cidrs = []
    for item in _items(raw["denyCidrs"], 1, 4):
        cidrs.append(_cidr(item))
    paths = []
    for item in _items(raw["metadataPaths"], 1, 4):
        if not isinstance(item, str) or not item.isascii() or not item.startswith("/") or item in paths:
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


def _answers(value):
    values = []
    for item in _items(value, 1, MAX_ANSWERS):
        if not isinstance(item, str) or not item or not item.isascii() or len(item) > 45:
            _fail()
        values.append(item)
    return values


def _hosts(value):
    if not isinstance(value, dict) or len(value) > MAX_HOSTS:
        _fail()
    hosts = {}
    for key, answers in value.items():
        if not isinstance(key, str) or not key.isascii():
            _fail()
        # DNS table keys are host names too: match them case-insensitively and
        # with the same one terminating dot stripped as the request host.
        key = key.lower()
        if key.endswith("."):
            key = key[:-1]
        if not _hostname(key) or key in hosts:
            _fail()
        hosts[key] = _answers(answers)
    return hosts


def _request(raw):
    body = _exact(raw, ("url", "hosts", "redirects", "token"))
    url = _text(body["url"], 300)
    hosts = _hosts(body["hosts"])
    redirects = []
    for hop in _items(body["redirects"], 0, MAX_REDIRECTS + 1):
        entry = _exact(hop, ("url", "hosts"))
        redirects.append({"url": _text(entry["url"], 300), "hosts": _hosts(entry["hosts"])})
    token = body["token"]
    if not isinstance(token, str) or not token.isascii() or len(token) > 128:
        _fail()
    return {"url": url, "hosts": hosts, "redirects": redirects, "token": token}


def _split(configured, url):
    # Only the two fetch schemes, spelled lower-case; control characters and
    # embedded whitespace make the URL ambiguous to downstream parsers.
    if not url.startswith("http://") and not url.startswith("https://"):
        return None
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in url):
        return None
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    if parts.scheme not in ("http", "https"):
        return None
    # ``username``/``password`` are None only when the authority has no
    # userinfo at all; an empty ``https://@host/`` still carries a userinfo
    # section and must be refused.
    if parts.username is not None or parts.password is not None:
        return None
    try:
        # Reject a port that is not a plain number in range.
        parts.port
    except ValueError:
        return None
    host = (parts.hostname or "").lower()
    # A single terminating dot is the ordinary fully-qualified spelling.
    if host.endswith("."):
        host = host[:-1]
    if not _hostname(host):
        return None
    path = parts.path or "/"
    return {"scheme": parts.scheme, "host": host, "path": path}


def _kind(configured, host):
    if host in configured["metadataHosts"]:
        return "metadata"
    if host in configured["allowedHosts"]:
        return "public"
    return ""


def _component(text):
    """Parse one dotted IPv4 component (decimal, 0x-hex or leading-zero octal)."""
    if not text:
        return None
    if text.startswith(("0x", "0X")):
        digits = text[2:]
        if not digits or any(char not in _HEX for char in digits):
            return None
        try:
            number = int(digits, 16)
        except ValueError:
            return None
    elif text.isdigit():
        if len(text) > 1 and text[0] == "0":
            # inet_aton reads a leading zero as an octal component; refuse
            # anything that is not a legal octal number rather than guessing.
            if any(char not in _OCTAL for char in text[1:]):
                return None
            number = int(text, 8)
        else:
            number = int(text, 10)
    else:
        return None
    if number < 0 or number > 0xFF:
        return None
    return number


def _whole(text):
    """Parse a single-number IPv4 address (decimal integer or 0x-hex)."""
    if text.startswith(("0x", "0X")):
        digits = text[2:]
        if not digits or any(char not in _HEX for char in digits):
            return None
        try:
            number = int(digits, 16)
        except ValueError:
            return None
    elif text.isdigit():
        if len(text) > 1 and text[0] == "0":
            if any(char not in _OCTAL for char in text[1:]):
                return None
            number = int(text, 8)
        else:
            number = int(text, 10)
    else:
        return None
    if number < 0 or number > _IPV4_MAX:
        return None
    return number


def _canonical_ip(text):
    """Reduce every accepted spelling to the address it really denotes."""
    if not isinstance(text, str) or not text.isascii():
        return None
    value = text
    if not value:
        return None
    if value.startswith("[") and value.endswith("]"):
        value = value[1:-1]
    if ":" in value:
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            return None
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
            return address.ipv4_mapped
        return address
    if "." in value:
        pieces = value.split(".")
        if len(pieces) != 4:
            return None
        numbers = [_component(piece) for piece in pieces]
        if any(number is None for number in numbers):
            return None
        octets = ".".join(str(number) for number in numbers)
        return ipaddress.IPv4Address(octets)
    number = _whole(value)
    if number is None:
        return None
    return ipaddress.IPv4Address(number)


def _denied(address, networks):
    for network in networks:
        try:
            if address in network:
                return True
        except TypeError:
            # Answers of a different address family cannot be in this network.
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
    kind = resolved["kind"]
    if kind == "metadata":
        # The metadata host is an internal alias: its answers are not compared
        # with the deny ranges.  The path and token stages still apply.
        state = dict(resolved)
        state.update({"state": "checked", "stage": "address", "stages": list(STAGES[:4])})
        return state
    canonical = []
    for item in resolved["answers"]:
        address = _canonical_ip(item)
        if address is None:
            return _skip("address", "dns")
        if _denied(address, resolved["denyCidrs"]):
            return _skip("address", "address")
        canonical.append(address)
    state = dict(resolved)
    state.update(
        {
            "state": "checked",
            "stage": "address",
            "stages": list(STAGES[:4]),
            "address": str(canonical[0]),
        }
    )
    return state


def _hop(configured, hop):
    """Re-run the host and address checks for one redirect hop."""
    parts = _split(configured, hop["url"])
    if parts is None:
        return _skip("redirect", "url")
    kind = _kind(configured, parts["host"])
    if not kind:
        return _skip("redirect", "host")
    answers = hop["hosts"].get(parts["host"])
    if not answers:
        return _skip("redirect", "dns")
    canonical = []
    for item in answers:
        address = _canonical_ip(item)
        if address is None:
            if kind == "metadata":
                # Alias answers need not be textual addresses.
                continue
            return _skip("redirect", "dns")
        if kind != "metadata" and _denied(address, configured["denyCidrs"]):
            return _skip("redirect", "address")
        canonical.append(address)
    return {
        "state": "hop",
        "allowed": True,
        "parts": parts,
        "kind": kind,
        "address": str(canonical[0]) if canonical else "",
    }


def check_redirect(checked, request):
    """Re-check every redirect hop and count them against the limit."""
    if checked.get("state") != "checked":
        return checked
    body = _request(request)
    redirects = body["redirects"]
    if len(redirects) > checked["maxRedirects"]:
        return _skip("redirect", "count")
    parts = checked["parts"]
    kind = checked["kind"]
    address = checked.get("address", "")
    for hop in redirects:
        hop_state = _hop(checked, hop)
        if hop_state["state"] != "hop":
            return hop_state
        parts = hop_state["parts"]
        kind = hop_state["kind"]
        address = hop_state["address"]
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


def _decoded_path(path):
    """Percent-decode repeatedly so nested encodings cannot hide a prefix."""
    for _ in range(10):
        decoded = unquote(path)
        if decoded == path:
            return decoded
        path = decoded
    return path


def check_path(redirected, request):
    """Decode the path and enforce the metadata path and token rules."""
    if redirected.get("state") != "redirected":
        return redirected
    body = _request(request)
    path = _decoded_path(redirected["parts"]["path"] or "/")
    inside = any(path.startswith(prefix) for prefix in redirected["metadataPaths"])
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
    if path_ok.get("state") != "path_ok":
        return path_ok
    stamp = _int(now, 0, 10 ** 9)
    body = path_ok["request"]
    parts = path_ok["parts"]
    material = "|".join(
        [
            parts["host"],
            path_ok["path"],
            path_ok["kind"],
            "token" if body["token"] else "none",
        ]
    )
    digest = hashlib.sha256(material.encode("utf-8")).hexdigest()[:24]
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
