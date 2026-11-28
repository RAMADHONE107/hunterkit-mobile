"""Authorization and scope enforcement.

This module is the safety boundary of hunterkit. The agent may *suggest*
actions, but every tool call is checked here first. Default is deny.
"""
from __future__ import annotations

import fnmatch
import ipaddress
import json


def normalize_host(host: str) -> str:
    """Strip scheme/path/port/whitespace so scope rules match predictable hosts."""
    value = host.strip().lower().rstrip(".")
    if "://" in value:
        value = value.split("://", 1)[1]
    value = value.split("/", 1)[0]
    if value.startswith("[") and "]" in value:  # IPv6 literal
        return value[1 : value.index("]")]
    if value.count(":") == 1:  # host:port
        value = value.rsplit(":", 1)[0]
    return value


def host_matches(host: str, pattern: str) -> bool:
    """Match a host against an include/exclude pattern.

    Supported patterns: exact domain, `*.example.com` (subdomains + apex),
    fnmatch globs, and CIDR networks.
    """
    value = normalize_host(host)
    rule = pattern.strip().lower()
    if not rule:
        return False

    if "/" in rule:
        try:
            network = ipaddress.ip_network(rule, strict=False)
            return ipaddress.ip_address(value) in network
        except ValueError:
            return False

    if rule.startswith("*."):
        base = rule[2:]
        return value == base or value.endswith("." + base)

    return fnmatch.fnmatchcase(value, rule)


def check_authorization(db, target_id: int, host: str | None = None):
    """Return (True, auth_row) when a scan is allowed, else (False, reason)."""
    target = db.get_target(target_id)
    if target is None:
        return False, "target_not_found"

    auth = db.active_auth(target_id)
    if auth is None:
        return False, "no_active_authorization"

    candidate = normalize_host(host or target["host"])
    includes = json.loads(auth["includes"])
    excludes = json.loads(auth["excludes"])

    if any(host_matches(candidate, rule) for rule in excludes):
        return False, "explicitly_excluded"
    if not any(host_matches(candidate, rule) for rule in includes):
        return False, "out_of_scope"

    return True, auth


def scope_summary(auth: dict) -> dict:
    return {
        "program": auth["program"],
        "valid_until": auth["valid_until"],
        "includes": json.loads(auth["includes"]),
        "excludes": json.loads(auth["excludes"]),
    }
