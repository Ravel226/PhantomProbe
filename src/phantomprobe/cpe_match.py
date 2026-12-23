#!/usr/bin/env python3
"""
Whether a CVE record covers a version of a product.

An NVD record lists criteria: a CPE name, either with one version in it or
with "*" and bounds beside it, and a flag saying whether that product is the
flawed one or only what the flaw needs around it. NVD applies them when asked
by cpeName. This module applies them again to what comes back, because NVD
stopped doing so for virtualMatchString without any error: on 2026-12-23 it
returned the same 103 CVEs for IIS 7.5 and for a made-up IIS 99.99.

This can only take a wrong CVE out. One that NVD fails to return stays
missing, so how NVD is asked (nvd.py) matters as much as this check.
"""

import re
from typing import List, Optional, Tuple

# Components are separated by colons; one that belongs to a name is escaped.
_SEPARATOR = re.compile(r"(?<!\\):")
_COMPONENTS = 13

# Suffixes that name a release made before the version they are attached to.
# "3.0.0-rc1" precedes 3.0.0, while any other suffix ("8.9p1", "1.1.1w")
# follows it.
_PRE_RELEASE = frozenset({
    'alpha', 'beta', 'cr', 'dev', 'milestone', 'pre', 'preview', 'rc',
    'snapshot',
})
# These count only with a number behind them: 2.0b1 is a beta, while OpenSSL
# 1.0.2b is the second fix release.
_NUMBERED_PRE_RELEASE = {'a': 'alpha', 'b': 'beta', 'm': 'milestone'}


def split_cpe(cpe: str) -> List[str]:
    """The components of a CPE string, leaving escaped colons alone."""
    return _SEPARATOR.split(cpe)


def cpe_version(cpe: str) -> Optional[str]:
    """The version a CPE string names, or None when it stops at the product."""
    parts = split_cpe(cpe)
    return parts[5] if len(parts) > 5 and parts[5] != '*' else None


def full_cpe_name(cpe: str) -> str:
    """The CPE string written out to its thirteen components."""
    parts = split_cpe(cpe)
    return ":".join(parts + ['*'] * (_COMPONENTS - len(parts)))


def _version_key(version: str) -> List[Tuple[int, int, str]]:
    """
    A version as a list that sorts in release order.

    Each part ranks as pre-release < end of the version < other suffix <
    number, so 3.0.0-rc1 < 3.0.0 < 3.0.0a < 3.0.0.1. Zeros that change nothing
    are dropped, so 1.24 and 1.24.0 are the same release.
    """
    text = version.replace("\\", "").lower()
    parts = re.findall(r"\d+|[a-z]+", text)
    key: List[Tuple[int, int, str]] = []
    for index, part in enumerate(parts):
        if part.isdigit():
            key.append((2, int(part), ''))
            continue
        if index + 1 < len(parts) and parts[index + 1].isdigit():
            part = _NUMBERED_PRE_RELEASE.get(part, part)
        while key and key[-1] == (2, 0, ''):
            key.pop()
        key.append((-1 if part in _PRE_RELEASE else 1, 0, part))
    while key and key[-1] == (2, 0, ''):
        key.pop()
    return key


def compare_versions(one: str, other: str) -> int:
    """Negative when one is the older release, positive when newer, else 0."""
    left, right = _version_key(one), _version_key(other)
    # The end of a version is a rank of its own, between a pre-release and
    # any other suffix.
    end = (0, 0, '')
    width = max(len(left), len(right))
    left += [end] * (width - len(left))
    right += [end] * (width - len(right))
    return (left > right) - (left < right)


def covers_version(cpe_match: dict, version: str) -> bool:
    """
    Whether one criterion covers a version.

    An exact version covers itself, "*" covers what its bounds allow, and "*"
    without bounds covers every version. The components after the version are
    not compared: a banner does not carry them, and OpenSSH_8.9p1 is looked up
    as 8.9 where NVD writes 8.9 with the update p1.
    """
    parts = split_cpe(cpe_match.get('criteria', ''))
    named = parts[5] if len(parts) > 5 else '*'
    if named == '-':
        # "Not applicable": the criterion speaks of no version at all.
        return False
    if named != '*':
        return compare_versions(version, named) == 0

    bounds = (
        ('versionStartIncluding', lambda order: order >= 0),
        ('versionStartExcluding', lambda order: order > 0),
        ('versionEndIncluding', lambda order: order <= 0),
        ('versionEndExcluding', lambda order: order < 0),
    )
    return all(
        within(compare_versions(version, cpe_match[name]))
        for name, within in bounds if cpe_match.get(name)
    )


def vulnerable_criteria(cve_data: dict, cpe: str) -> List[dict]:
    """
    The criteria of a record that name the product asked about as flawed.

    A single CVE often lists many products, and lists some only as the
    platform the flawed one runs on (vulnerable: false).
    """
    product = split_cpe(cpe)[:5]
    return [
        cpe_match
        for config in cve_data.get('configurations', [])
        for node in config.get('nodes', [])
        for cpe_match in node.get('cpeMatch', [])
        if cpe_match.get('vulnerable')
        and split_cpe(cpe_match.get('criteria', ''))[:5] == product
    ]


def affects(cve_data: dict, cpe: str) -> bool:
    """Whether a record names this product, at this version if it has one."""
    version = cpe_version(cpe)
    return any(
        version is None or covers_version(cpe_match, version)
        for cpe_match in vulnerable_criteria(cve_data, cpe)
    )
