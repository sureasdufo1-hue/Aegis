"""Pinned collection-time runtime facts, separate from the asset registry context.

No collection commands, network access, assessment or runtime identity promotion.
The trusted launcher supplies the exact subject and receipt pin.
"""
from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from uuid import UUID

from dashboard.integrated_assets import (
    IntegratedAssetError,
    SourcePin,
    _hash,
    _json,
    _need,
    _read,
    _text,
    canonical_sha256,
    validate_asset_id,
)

SCOPE = "ASSET_RUNTIME_COLLECTION_ONLY"
RECEIPT_SCOPE = "ASSET_RUNTIME_COLLECTION_RECEIPT"
_ERROR = "ASSET_RUNTIME_OBSERVATION_UNAVAILABLE"
_EXPECTED = {"asset_id", "registry_context_sha256", "vmx_sha256", "vmware_bios_uuid",
             "guest_dmi_uuid", "ssh_host_key_sha256"}
_IDENTITY = {"vmx_sha256", "vmware_bios_uuid", "guest_dmi_uuid", "ssh_host_key_sha256"}
_PACKAGE = {"name", "status", "full_version", "architecture"}
_SERVICE = {"name", "pid", "start_ticks", "exe_sha256"}
_LIMITATIONS = [
    "등록 자산과 명시한 VM·SSH·부팅·프로세스의 수집 시점 결속만 확인한 자료입니다.",
    "현재 실행 상태나 사건 발생 시점의 자산 신원을 증명하지 않습니다.",
    "설치 패키지와 프로세스에 매핑된 라이브러리 관측은 별도 자료입니다.",
    "라이브러리 SHA는 수집한 파일의 SHA이며 메모리 전체의 동일성을 증명하지 않습니다.",
    "CVE 영향·패치 완료·침해·조치 승인·기존 AI 검토 범위를 판정하지 않습니다.",
]


def _object(value, keys):
    _need(type(value) is dict and value.keys() == keys, _ERROR)
    return value


def _uuid(value):
    _need(type(value) is str, _ERROR)
    try:
        parsed = UUID(value)
    except (ValueError, AttributeError) as error:
        raise IntegratedAssetError(_ERROR) from error
    _need(str(parsed) == value and parsed.int != 0, _ERROR)
    return value


def _optional_text(value):
    return None if value is None else _text(value, 128)


def _basename(value):
    value = _text(value, 128)
    _need("/" not in value and "\\" not in value and value not in {".", ".."}, _ERROR)
    return value


def _expected(value):
    _object(value, _EXPECTED)
    validate_asset_id(value["asset_id"])
    for field in ("registry_context_sha256", "vmx_sha256", "ssh_host_key_sha256"):
        _hash(value[field])
    for field in ("vmware_bios_uuid", "guest_dmi_uuid"):
        _uuid(value[field])
    return deepcopy(value)


def _service(value):
    _object(value, _SERVICE)
    result = {"name": _basename(value["name"]), "exe_sha256": _hash(value["exe_sha256"])}
    for field in ("pid", "start_ticks"):
        _need(type(value[field]) is int and 0 < value[field] <= 2 ** 53 - 1, _ERROR)
        result[field] = value[field]
    return result


def _package(value):
    _object(value, _PACKAGE)
    result = {"name": _basename(value["name"]),
              **{key: _optional_text(value[key]) for key in ("status", "full_version", "architecture")}}
    result["installed"] = None if result["status"] is None else result["status"] == "install ok installed"
    return result


def _libraries(value):
    if value is None:
        return None
    _need(type(value) is list and len(value) <= 128, _ERROR)
    result = []
    for row in value:
        _object(row, {"file_name", "sha256", "mapping_verified", "package_owner"})
        _need(type(row["mapping_verified"]) is bool, _ERROR)
        result.append({"file_name": _basename(row["file_name"]),
            "sha256": None if row["sha256"] is None else _hash(row["sha256"]),
            "mapping_verified": row["mapping_verified"],
            "package_owner": None if row["package_owner"] is None else _package(row["package_owner"])})
    _need(len({(row["file_name"], row["sha256"]) for row in result}) == len(result), _ERROR)
    return result


def _collected(value):
    _text(value, 80)
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as error:
        raise IntegratedAssetError(_ERROR) from error
    _need(parsed.tzinfo is not None and parsed.utcoffset() == timedelta(0), _ERROR)
    return value


@dataclass(frozen=True, repr=False)
class AssetRuntimeObservationSource:
    root: Path
    pin: SourcePin
    expected_subject: dict

    def __post_init__(self):
        _need(isinstance(self.root, Path) and type(self.pin) is SourcePin, _ERROR)
        object.__setattr__(self, "expected_subject", _expected(self.expected_subject))

    def read(self, registry_context_sha256: str) -> dict:
        """Return only a collection-bound annotation, or fail the annotation closed."""
        expected = _expected(self.expected_subject)
        _need(_hash(registry_context_sha256) == expected["registry_context_sha256"], _ERROR)
        receipt = _json(_read(self.root, self.pin))
        _object(receipt, {"schema_version", "scope", "collected_at_utc", "identity", "boot_before",
                          "boot_after", "service_before", "service_after", "packages", "loaded_libraries"})
        _need(type(receipt["schema_version"]) is int and receipt["schema_version"] == 1 and
              receipt["scope"] == RECEIPT_SCOPE, _ERROR)
        identity = _object(receipt["identity"], _IDENTITY)
        _need(all(identity[key] == expected[key] for key in _IDENTITY), _ERROR)
        boot = _uuid(receipt["boot_before"])
        _need(_uuid(receipt["boot_after"]) == boot, _ERROR)
        service = _service(receipt["service_before"])
        _need(_service(receipt["service_after"]) == service, _ERROR)
        _need(type(receipt["packages"]) is list and len(receipt["packages"]) <= 128, _ERROR)
        packages = [_package(row) for row in receipt["packages"]]
        _need(len({row["name"] for row in packages}) == len(packages), _ERROR)
        libraries = _libraries(receipt["loaded_libraries"])
        gaps = []
        if not packages:
            gaps.append("패키지 자료가 제공되지 않았습니다. 설치 부재를 의미하지 않습니다.")
        if any(row["status"] is None or row["full_version"] is None for row in packages):
            gaps.append("일부 패키지의 설치 상태 또는 전체 버전이 미확인입니다.")
        if libraries is None:
            gaps.append("프로세스의 라이브러리 매핑 자료가 수집되지 않았습니다.")
        elif not libraries:
            gaps.append("제공된 매핑 관측에 라이브러리 행이 없습니다. 모든 라이브러리의 부재 판정은 아닙니다.")
        elif any(not row["mapping_verified"] or row["sha256"] is None or row["package_owner"] is None
                 for row in libraries):
            gaps.append("일부 라이브러리의 매핑·파일 SHA·소유 패키지 자료가 미확인입니다.")
        result = {"schema_version": 1, "scope": SCOPE, "status": "AVAILABLE",
            "asset_id": expected["asset_id"], "registry_context_sha256": registry_context_sha256,
            "collected_at_utc": _collected(receipt["collected_at_utc"]),
            "binding": {**deepcopy(identity), "verified_at_collection": True},
            "boot": {"boot_id": boot, "stable": True}, "service": {**service, "stable": True},
            "packages": packages, "loaded_libraries": libraries,
            "gaps": gaps, "limitations": list(_LIMITATIONS),
            "source_receipt_sha256": self.pin.sha256,
            "reference": {"id": "host-runtime-" + self.pin.sha256[:24], "sha256": self.pin.sha256,
                "hash_scope": "PINNED_COLLECTION_RECEIPT", "origin": "measured"},
            "current_identity_verified": False, "cve_impact": "NOT_EVALUATED",
            "patch_status": "NOT_EVALUATED", "incident_verdict": "UNRESOLVED",
            "counts_as_accepted_alert": False, "actions_created": 0, "model_calls": 0}
        result["context_sha256"] = canonical_sha256(result)
        return result


def append_asset_runtime_report(report: str, annotations: list[dict]) -> str:
    """Append distinct runtime facts; leave every original report byte as prefix."""
    _need(type(report) is str and type(annotations) is list and len(annotations) <= 8, _ERROR)
    if not annotations:
        return report
    sections = []
    for annotation in annotations:
        _need(type(annotation) is dict and type(annotation.get("schema_version")) is int and
              annotation["schema_version"] == 1 and annotation.get("scope") == SCOPE, _ERROR)
        if annotation.get("status") == "UNAVAILABLE":
            _object(annotation, {"schema_version", "scope", "status", "asset_id", "error"})
            _need(annotation["error"] == _ERROR, _ERROR)
            asset_id = validate_asset_id(annotation["asset_id"])
            sections.append("\n## 수집 시점 호스트 실행 정보\n\n"
                            f"- 자산: {asset_id}\n"
                            "- 실행 정보 주석: UNAVAILABLE. 수집 원천·신원 결속을 확인하지 못했습니다.\n"
                            "- 현재 신원·CVE 영향·패치·침해 판정으로 사용하지 않습니다.")
            continue
        _need(annotation.get("status") == "AVAILABLE", _ERROR)
        digest = annotation.get("context_sha256")
        _need(_hash(digest) == canonical_sha256({key: value for key, value in annotation.items()
                                               if key != "context_sha256"}), _ERROR)
        # Render only the closed projection produced above, never arbitrary source text.
        _need(annotation.get("current_identity_verified") is False and
              annotation.get("cve_impact") == annotation.get("patch_status") == "NOT_EVALUATED" and
              annotation.get("incident_verdict") == "UNRESOLVED" and
              annotation.get("counts_as_accepted_alert") is False and
              type(annotation.get("actions_created")) is int and annotation["actions_created"] == 0 and
              type(annotation.get("model_calls")) is int and annotation["model_calls"] == 0, _ERROR)
        asset_id = validate_asset_id(annotation["asset_id"])
        service = annotation["service"]
        _object(service, _SERVICE | {"stable"})
        _need(service["stable"] is True, _ERROR)
        service = _service({key: service[key] for key in _SERVICE})
        lines = ["", "## 수집 시점 호스트 실행 정보", "",
            f"- 자산: {asset_id}", f"- 수집 UTC: {_collected(annotation['collected_at_utc'])}",
            f"- 별도 실행 정보 SHA-256: {digest}",
            f"- 수집 원천 SHA-256: {_hash(annotation['source_receipt_sha256'])}",
            f"- 서비스: {service['name']}; PID {service['pid']}; start ticks {service['start_ticks']}",
            f"- 실행 파일 SHA-256: {_hash(service['exe_sha256'])}",
            "- 현재 신원·사건 시점 신원: 미확인. CVE 영향·패치·침해 판정: 미평가.", "",
            "설치 패키지(프로세스 로딩 버전과 별도):"]
        for package in annotation["packages"]:
            name = _basename(package["name"])
            status = _optional_text(package["status"]) or "NOT VERIFIED"
            version = _optional_text(package["full_version"]) or "NOT VERIFIED"
            lines.append(f"- {name}: 상태={status}; 전체 버전={version}")
        if not annotation["packages"]:
            lines.append("- SOURCE_NOT_PROVIDED")
        lines.extend(["", "라이브러리 매핑 관측:"])
        if annotation["loaded_libraries"] is None:
            lines.append("- NOT VERIFIED (미수집)")
        elif not annotation["loaded_libraries"]:
            lines.append("- 제공된 관측 행 없음. 부재·안전 판정 아님.")
        else:
            for library in annotation["loaded_libraries"]:
                name = _basename(library["file_name"])
                file_sha = _hash(library["sha256"]) if library["sha256"] is not None else "NOT VERIFIED"
                mapping = "수집 시점 매핑 확인" if library["mapping_verified"] else "매핑 미확인"
                lines.append(f"- {name}: {mapping}; 파일 SHA-256={file_sha}")
                if library["package_owner"] is not None:
                    owner = library["package_owner"]
                    lines.append(f"  소유 패키지={_basename(owner['name'])}; "
                                 f"전체 버전={_optional_text(owner['full_version']) or 'NOT VERIFIED'}; "
                                 f"설치 상태={_optional_text(owner['status']) or 'NOT VERIFIED'}")
        lines.extend(["", *[f"- {_text(text, 1024)}" for text in annotation["gaps"]],
                      *[f"- {_text(text, 1024)}" for text in annotation["limitations"]]])
        sections.append("\n".join(lines))
    return report + "\n" + "\n".join(sections) + "\n"
