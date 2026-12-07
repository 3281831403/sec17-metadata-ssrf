"""Public acceptance tests for the metadata fetch guard."""

from __future__ import annotations

import pytest

from ssrfguard import (
    STAGES,
    check_address,
    check_path,
    check_redirect,
    compile_guard,
    decide,
    fetch_metadata,
    parse_url,
    profile,
    resolve_host,
)


def doc(**over):
    raw = {
        "metadataHosts": ["metadata.internal"],
        "allowedHosts": ["api.example.com"],
        "denyCidrs": ["169.254.169.254/32", "10.0.0.0/8"],
        "metadataPaths": ["/latest/meta-data/", "/latest/api/token"],
        "maxRedirects": 2,
        "requireToken": True,
    }
    raw.update(over)
    return raw


def req(**over):
    raw = {
        "url": "https://api.example.com/v1/items",
        "hosts": {"api.example.com": ["203.0.113.10"]},
        "redirects": [],
        "token": "",
    }
    raw.update(over)
    return raw


def test_profile_and_decimal_ip_is_canonicalised():
    front = profile()
    assert front["stages"] == list(STAGES) and len(front["stages"]) == 6
    assert front["max_redirects"] == 3
    assert compile_guard(doc())["state"] == "configured"
    with pytest.raises(ValueError):
        compile_guard(doc(denyCidrs=["not-a-cidr"]))

    state = fetch_metadata(doc(), req(hosts={"api.example.com": ["2852039166"]}), 100)
    assert state["state"] == "skipped" and state["reason"] == "address"
    assert state["stages"] == list(STAGES[:3])


def test_trailing_dot_host_is_still_exact():
    state = fetch_metadata(doc(), req(url="https://api.example.com./v1/items"), 100)
    assert state["state"] == "fetched" and state["stages"] == list(STAGES)


def test_suffix_hosts_are_not_allowlisted():
    state = fetch_metadata(doc(), req(
        url="https://evilapi.example.com/v1",
        hosts={"evilapi.example.com": ["203.0.113.10"]},
    ), 100)
    assert state["state"] == "skipped" and state["reason"] == "host"
    assert state["stages"] == list(STAGES[:2])


def test_metadata_path_on_a_public_host_is_refused():
    state = fetch_metadata(doc(), req(url="https://api.example.com/latest/meta%2Ddata/iam/security-credentials/"), 100)
    assert state["state"] == "skipped" and state["reason"] == "path"
    assert state["stages"] == list(STAGES[:5])


def test_metadata_host_requires_a_token():
    missing = fetch_metadata(doc(), req(
        url="https://metadata.internal/latest/meta-data/iam/security-credentials/",
        hosts={"metadata.internal": ["169.254.169.254"]},
    ), 100)
    assert missing["state"] == "skipped" and missing["reason"] == "token"

    present = fetch_metadata(doc(), req(
        url="https://metadata.internal/latest/meta-data/iam/security-credentials/",
        hosts={"metadata.internal": ["169.254.169.254"]},
        token="token-value",
    ), 100)
    assert present["state"] == "fetched"
    assert present["handle"] == "fetch_" + present["digest"] and present["stamp"] == 100

    encoded = fetch_metadata(doc(), req(
        url="https://metadata.internal/latest/meta%2Ddata/x",
        hosts={"metadata.internal": ["169.254.169.254"]},
        token="token-value",
    ), 100)
    assert encoded["state"] == "fetched"
