"""Bounded offline lookup in a trusted, pinned CISA KEV mirror snapshot.

The local manifest is trusted launcher configuration, not HTTP input. Its hashes
detect a changed file; they are not a publisher signature or administrator-proof
storage. Catalog membership describes the published CVE reference only, never a
particular asset's vulnerability, exploitation, incident verdict or live state.
No network, automatic refresh, model input or operational action is performed.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from copy import deepcopy
from datetime import date, datetime
from pathlib import Path

ORIGIN = "EXTERNAL_PUBLISHED_REFERENCE"
REPOSITORY = "https://github.com/cisagov/kev-data"
MAX_CATALOG_BYTES = 8 * 1024 * 1024
MAX_RECORDS = 20000
_CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}\Z")
_COMMIT = re.compile(r"[0-9a-f]{40}\Z")
_SHA = re.compile(r"[0-9a-f]{64}\Z")
_REQUIRED_ROW = {"cveID", "vendorProject", "product", "vulnerabilityName", "dateAdded",
                 "shortDescription", "requiredAction", "dueDate", "knownRansomwareCampaignUse", "notes"}
_OPTIONAL_ROW = {"forensicTriage", "cwes"}


class CatalogUnavailable(ValueError):
    """Fixed content-free catalog/configuration rejection."""


class CatalogQueryError(ValueError):
    """The requested CVE identifier is outside the bounded query contract."""


def _need(value):
    if not value:
        raise CatalogUnavailable("KEV_CATALOG_UNAVAILABLE")


def _json(raw):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            _need(key not in result)
            result[key] = value
        return result

    def reject_constant(_value):
        raise CatalogUnavailable("KEV_CATALOG_UNAVAILABLE")

    value = json.loads(raw.decode("utf-8", "strict"), object_pairs_hook=unique,
                       parse_constant=reject_constant)
    _need(type(value) is dict)
    return value


def _identity(info):
    return info.st_dev, info.st_ino, info.st_mode, info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _same_named_fd(named, opened):
    if os.name == "nt":
        # Windows named/descriptor stat APIs project ctime differently. Bracket
        # each API separately and compare their common file identity here.
        def common(info):
            return info.st_dev, info.st_ino, stat.S_IFMT(info.st_mode), info.st_nlink, info.st_size, info.st_mtime_ns
        return common(named) == common(opened)
    return _identity(named) == _identity(opened)


def _plain_file(info):
    return (stat.S_ISREG(info.st_mode) and not stat.S_ISLNK(info.st_mode) and
            not getattr(info, "st_file_attributes", 0) & 0x400)


def _read(path, maximum):
    before = path.lstat()
    _need(_plain_file(before) and 0 < before.st_size <= maximum)
    with path.open("rb") as stream:
        opened = os.fstat(stream.fileno())
        _need(_plain_file(opened) and _same_named_fd(before, opened))
        raw = stream.read(maximum + 1)
        after = os.fstat(stream.fileno())
    named = path.lstat()
    _need(_plain_file(named) and _identity(opened) == _identity(after) and
          _identity(before) == _identity(named) and _same_named_fd(named, after)
          and len(raw) == after.st_size)
    return raw


def _text(value, maximum, *, empty=False):
    _need(type(value) is str and len(value) <= maximum and (empty or bool(value.strip()))
          and not any(ord(char) < 32 and char not in "\n\t" for char in value))
    value.encode("utf-8", "strict")
    return value


def _timestamp(value):
    _text(value, 64)
    parsed = datetime.fromisoformat(value)
    _need(parsed.tzinfo is not None and parsed.utcoffset() is not None)


def _row(row):
    _need(type(row) is dict and _REQUIRED_ROW <= set(row) <= _REQUIRED_ROW | _OPTIONAL_ROW)
    _need(type(row["cveID"]) is str and _CVE.fullmatch(row["cveID"]))
    for key, maximum in (("vendorProject", 256), ("product", 1024), ("vulnerabilityName", 2048),
                         ("shortDescription", 8192), ("requiredAction", 4096)):
        _text(row[key], maximum)
    _text(row["notes"], 8192, empty=True)
    for key in ("dateAdded", "dueDate"):
        _need(type(row[key]) is str and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", row[key]))
        date.fromisoformat(row[key])
    _need(row["knownRansomwareCampaignUse"] in {"Known", "Unknown"})
    if "forensicTriage" in row:
        _text(row["forensicTriage"], 64, empty=True)
    if "cwes" in row:
        values = row["cwes"]
        _need(type(values) is list and len(values) <= 32 and
              all(type(value) is str and re.fullmatch(r"[A-Za-z0-9-]{1,64}", value) for value in values)
              and len(set(values)) == len(values))
    return deepcopy(row)


class KnownExploitedCatalog:
    """Load one immutable in-memory view from an explicit local source manifest."""

    def __init__(self, manifest_path: Path):
        try:
            _need(isinstance(manifest_path, Path) and manifest_path.is_absolute()
                  and ".." not in manifest_path.parts and manifest_path.name == "source-manifest.json")
            manifest = _json(_read(manifest_path, 32768))
            _need(set(manifest) == {"schema_version", "publisher", "origin", "repository", "commit",
                                    "retrieved_at_utc", "catalog", "license"})
            _need(type(manifest["schema_version"]) is int and manifest["schema_version"] == 1
                  and manifest["publisher"] == "CISA" and manifest["origin"] == ORIGIN
                  and manifest["repository"] == REPOSITORY and type(manifest["commit"]) is str
                  and _COMMIT.fullmatch(manifest["commit"]))
            _timestamp(manifest["retrieved_at_utc"])
            catalog, license_info = manifest["catalog"], manifest["license"]
            _need(type(catalog) is dict and set(catalog) == {"path", "source_url", "bytes", "sha256",
                                                            "catalog_version", "date_released", "count"})
            _need(type(license_info) is dict and set(license_info) == {"path", "spdx", "source_url", "bytes", "sha256"}
                  and license_info["spdx"] == "CC0-1.0")
            base = "https://raw.githubusercontent.com/cisagov/kev-data/" + manifest["commit"] + "/"
            for item, filename, bound in ((catalog, "known_exploited_vulnerabilities.json", MAX_CATALOG_BYTES),
                                           (license_info, "LICENSE", 65536)):
                _need(item["path"] == filename and item["source_url"] == base + filename
                      and type(item["bytes"]) is int and 0 < item["bytes"] <= bound
                      and type(item["sha256"]) is str and _SHA.fullmatch(item["sha256"]))
                raw = _read(manifest_path.parent / filename, bound)
                _need(len(raw) == item["bytes"] and hashlib.sha256(raw).hexdigest() == item["sha256"])
                if filename == "LICENSE":
                    _need(b"CC0 1.0" in raw and b"Creative Commons" in raw)
                else:
                    document = _json(raw)
            _need(set(document) == {"title", "catalogVersion", "dateReleased", "count", "vulnerabilities"})
            _text(document["title"], 512)
            _need(type(catalog["catalog_version"]) is str and
                  re.fullmatch(r"[0-9]{4}\.[0-9]{2}\.[0-9]{2}", catalog["catalog_version"]))
            _timestamp(catalog["date_released"])
            _need(document["catalogVersion"] == catalog["catalog_version"]
                  and document["dateReleased"] == catalog["date_released"]
                  and type(catalog["count"]) is int and type(document["count"]) is int
                  and document["count"] == catalog["count"]
                  and type(document["vulnerabilities"]) is list
                  and 0 < catalog["count"] == len(document["vulnerabilities"]) <= MAX_RECORDS)
            records = [_row(row) for row in document["vulnerabilities"]]
            self._records = {row["cveID"]: row for row in records}
            _need(len(self._records) == len(records))
            self._source = {"publisher": "CISA", "repository": REPOSITORY, "commit": manifest["commit"],
                            "source_url": catalog["source_url"], "catalog_version": catalog["catalog_version"],
                            "date_released": catalog["date_released"], "retrieved_at_utc": manifest["retrieved_at_utc"],
                            "sha256": catalog["sha256"], "bytes": catalog["bytes"], "count": catalog["count"],
                            "license": "CC0-1.0", "freshness": "PINNED_SNAPSHOT_NOT_LIVE",
                            "integrity": "SHA256_MATCH"}
        except (OSError, UnicodeError, ValueError, TypeError, KeyError, AttributeError):
            raise CatalogUnavailable("KEV_CATALOG_UNAVAILABLE") from None

    def metadata(self):
        return deepcopy(self._source)

    def lookup(self, cve: str):
        if type(cve) is not str or not _CVE.fullmatch(cve):
            raise CatalogQueryError("KEV_CVE_ID_INVALID")
        record = self._records.get(cve)
        return {"cve_id": cve, "origin": ORIGIN, "runtime_verified": False,
                "catalog_membership": "IN_CATALOG" if record is not None else "NOT_LISTED_IN_THIS_SNAPSHOT",
                "source": self.metadata(), "record": deepcopy(record),
                "asset_applicability": "NOT_EVALUATED", "incident_verdict": "NOT_EVALUATED",
                "limitations": [
                    "Published CVE catalog reference only; no asset applicability or compromise assessment.",
                    "A missing CVE is not evidence that a vulnerability or asset is safe.",
                    "Pinned snapshot only; no live refresh, invented confidence, operational action or expiry claim."]}
