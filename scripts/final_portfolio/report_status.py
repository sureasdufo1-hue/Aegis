"""Pure reporting boundaries: offline gate review and unverified legacy templates.

This module never builds documents, runs tests, probes hosts or approves a release.
An offline PASS means only that submitted declarations/artifact bytes met the
existing evaluator's contract; it does not observe the live SOC pipeline.
"""
from __future__ import annotations

from pathlib import Path

TEMPLATE_LABEL = "[보고서 템플릿 | 출처 UNKNOWN | 실측 NOT VERIFIED]"
OFFLINE_SCOPE = (
    "실행선언과 참조 파일의 오프라인 검토입니다. 이 보고서 생성기는 호스트, "
    "패킷 가시성, 탐지 성능, 시험 실행 또는 전체 EVE→Wazuh→Dashboard 경로를 실측하지 않습니다."
)
GATE_DESIGN = (
    ("GATE-HOST-01", "호스트", "Windows/VMware Workstation Pro 및 필요한 런타임 준비 증거"),
    ("GATE-NET-01", "동일 흐름 가시성", "10.77.20.20→10.77.30.20 흐름을 센서 tcpdump에서 확인"),
    ("GATE-FW-01", "방화벽", "Default Deny 및 Attack→MGMT 차단 검증"),
    ("GATE-MIRROR-01", "패시브 패킷 전달", "VMware Victim 구간→Sensor monitor NIC 실제 패킷 확인"),
    ("GATE-SURI-01", "Primary IDS", "Suricata 8.0.6 passive AF_PACKET 설정/런타임 검증"),
    ("GATE-DETECT-01", "탐지", "승인 트래픽·룰·동일 EVE 연결 증거"),
    ("GATE-PCAP-01", "PCAP", "보존 PCAP 구조·SHA-256 및 사건 연결 검증"),
    ("GATE-SNORT-01", "Secondary IDS", "Snort 3.12.2.0/libDAQ 3.0.27 동일 PCAP 오프라인 검증"),
    ("GATE-WAZUH-01", "SIEM", "Wazuh 4.14.7 Docker single-node 런타임 검증"),
    ("GATE-SIEM-01", "동일 이벤트", "EVE→Agent→Manager→Indexer→Dashboard 추적"),
    ("GATE-ANALYSIS-01", "조사", "Raw EVE·PCAP·룰·근거 있는 verdict/ATT&CK 연결"),
    ("GATE-TUNE-01", "튜닝", "정상 트래픽 오탐 감소와 공격 탐지 유지의 전후 재시험"),
    ("GATE-E2E-01", "종단 간", "승인된 SOC 전체 흐름의 연결 증거"),
    ("GATE-PORTFOLIO-01", "포트폴리오", "검증된 결과·출처·한계·필수 문서 검토"),
)


def template_text(value: object) -> str:
    """Preserve a manual narrative as a quotation, never a runtime assertion."""
    text = str(value)
    if text.startswith(TEMPLATE_LABEL):
        return text
    return f"{TEMPLATE_LABEL} 기존 수동서술 인용(검증 결과·실행 승인 아님): «{text}»"


def load_report_status(registry_path: Path | None = None, *, repo_root: Path | None = None) -> dict:
    """Use the shared evaluator, preserving FAIL/BLOCKED and its limited PASS scope."""
    root = Path(repo_root) if repo_root is not None else Path(__file__).resolve().parents[2]
    selected = Path(registry_path) if registry_path is not None else root / "evidence/runtime-gates.json"
    try:
        from scripts.verify_master_release_gate import evaluate_quality_gates

        review = evaluate_quality_gates(selected, repo_root=root)
    except Exception as exc:  # noqa: BLE001 - Reporting cannot promote an unavailable evaluator.
        # An unavailable evaluator/read must not promote legacy text to a PASS.
        review = {"status": "BLOCKED", "gates": {}, "reasons": [f"Offline review unavailable: {type(exc).__name__}"]}
    status = review.get("status")
    if status not in {"PASS", "FAIL", "BLOCKED"}:
        status = "BLOCKED"
    entries = review.get("gates") if isinstance(review.get("gates"), dict) else {}
    rows = []
    for gate_id, target, criteria in GATE_DESIGN:
        entry = entries.get(gate_id, {})
        state = entry.get("status", "BLOCKED") if isinstance(entry, dict) else "BLOCKED"
        if state not in {"PASS", "FAIL", "BLOCKED"}:
            state = "BLOCKED"
        reason = entry.get("reason", "No reviewed execution declaration; NOT VERIFIED") if isinstance(entry, dict) else "NOT VERIFIED"
        rows.append([gate_id, target, criteria, str(reason), state])
    return {
        "gate_review_status": status,
        "gate_rows": rows,
        "gate_counts": {state: sum(row[4] == state for row in rows)
                        for state in ("PASS", "FAIL", "BLOCKED")},
        "registry_path": str(selected),
        "scope": OFFLINE_SCOPE,
        "implementation_status": "IMPLEMENTATION IN PROGRESS",
        "release_approval": "NOT VERIFIED",
        "test_execution": "NOT VERIFIED",
        "live_validation": "NOT VERIFIED BY THIS OFFLINE REVIEW",
        "reasons": review.get("reasons", []),
    }


def render_gate_review(renderer, doc, status: dict) -> None:
    """Render only evaluated statuses; renderer can be a small fake in tests."""
    renderer.add_body_p(doc, status["scope"])
    renderer.add_body_p(doc, f"오프라인 검토 결과: {status['gate_review_status']} | Registry: {status['registry_path']}")
    counts = status["gate_counts"]
    renderer.add_body_p(doc, f"선언·파일 검토 {len(status['gate_rows'])}개: PASS {counts['PASS']} / FAIL {counts['FAIL']} / BLOCKED {counts['BLOCKED']}. 전체 릴리스 승인과 별개입니다.")
    renderer.add_custom_table(doc, ["게이트", "승인 설계 대상", "검증 요구(실측 아님)", "오프라인 검토 근거/한계", "판정"], status["gate_rows"])


def summary_lines(status: dict) -> list[str]:
    return [
        f"Offline gate review: {status['gate_review_status']}",
        f"Reviewed gate declarations: {len(status['gate_rows'])} | PASS {status['gate_counts']['PASS']} / FAIL {status['gate_counts']['FAIL']} / BLOCKED {status['gate_counts']['BLOCKED']}",
        f"Registry: {status['registry_path']}",
        f"Project state: {status['implementation_status']}",
        f"Release approval: {status['release_approval']}",
        f"Test execution/counts: {status['test_execution']}",
        f"Live validation: {status['live_validation']}",
    ]


class TemplateRenderer:
    """Mark every legacy narrative/table/figure at its rendering boundary.

    Baseline and evaluator results use the underlying renderer directly. This
    adapter never infers provenance from an image filename or legacy result badge.
    """

    def __init__(self, renderer):
        self.renderer = renderer

    def add_body_p(self, doc, text, bold_prefix=None, space_after=4):
        return self.renderer.add_body_p(doc, template_text((bold_prefix or "") + str(text)), space_after=space_after)

    def add_bullet_p(self, doc, text, bold_prefix=None, space_after=3):
        return self.renderer.add_bullet_p(doc, template_text((bold_prefix or "") + str(text)), space_after=space_after)

    def add_callout_box(self, doc, title, text, *args, **kwargs):
        return self.renderer.add_callout_box(doc, template_text(title), template_text(text), *args, **kwargs)

    def add_code_box(self, doc, text, *args, **kwargs):
        self.renderer.add_body_p(doc, TEMPLATE_LABEL + " 코드/로그 예시이며 실행 또는 원본 로그 확인 결과가 아닙니다.")
        return self.renderer.add_code_box(doc, text, *args, **kwargs)

    def add_custom_table(self, doc, headers, rows, *args, **kwargs):
        self.renderer.add_body_p(doc, TEMPLATE_LABEL + " 아래 표는 수동 자료이며 실제 실행 집계·성능·승인 결과가 아닙니다.")
        rendered = []
        for row in rows:
            cells = []
            for header, cell in zip(headers, row):
                if any(word in str(header) for word in ("판정", "결과")):
                    cells.append("BLOCKED")
                elif any(word in str(header) for word in ("실측", "달성", "케이스 수")):
                    cells.append("NOT VERIFIED")
                else:
                    cells.append(template_text(cell))
            rendered.append(cells)
        return self.renderer.add_custom_table(doc, headers, rendered, *args, **kwargs)

    def add_evidence_figure(self, doc, image, title, description, meta_data=None):
        meta = dict(meta_data or {})
        meta["result"] = "BLOCKED"
        meta["data_provenance"] = "UNKNOWN"
        for key in ("title", "target", "details"):
            meta[key] = template_text(meta.get(key, "NOT VERIFIED"))
        return self.renderer.add_evidence_figure(doc, image, template_text(title), template_text(description), meta_data=meta)
