"""Repository ATT&CK catalogue and explicit rule declarations, never telemetry.

Catalogue labels are retained for navigation. A declaration is not observed
behavior, validated ATT&CK mapping, deployed coverage, or an active threat.
"""
from __future__ import annotations

from datetime import datetime, timezone
import re
from typing import Any

from pydantic import BaseModel, Field

from dashboard.xai_engine import EvidenceUnavailable


class TechniqueInfo(BaseModel):
    id: str
    name: str
    name_ko: str = ""
    tactic_id: str | None = None
    tactic_name: str | None = None
    tactic_name_ko: str = ""
    description: str = "Repository catalogue metadata; observed behavior is NOT VERIFIED."
    mitigation: str = "NOT VERIFIED"
    mapped_sids: list[int] = Field(default_factory=list)
    rule_references: list[dict[str, Any]] = Field(default_factory=list)
    rule_declaration_status: str = "NOT VERIFIED"
    mapping_validation_status: str = "NOT VERIFIED"
    runtime_status: str = "NOT VERIFIED"
    hit_count: int | None = None
    severity: str | None = None
    active: bool | None = None
    last_seen: str | None = None


class TacticInfo(BaseModel):
    id: str
    name: str
    name_ko: str
    order: int
    techniques: list[TechniqueInfo] = Field(default_factory=list)
    tactic_hit_count: int | None = None
    total_hits: int | None = None
    coverage_percentage: float | None = None
    has_active_threat: bool | None = None
    runtime_status: str = "NOT VERIFIED"


class MitreMatrixReport(BaseModel):
    framework_version: str = "v19.2"
    framework_version_basis: str = "APPROVED_BASELINE_NOT_CATALOGUE_VERIFICATION"
    scope: str = "REPOSITORY_CATALOGUE_AND_RULE_DECLARATIONS_ONLY"
    status: str = "SOURCE_ONLY"
    runtime_status: str = "NOT VERIFIED"
    mapping_validation_status: str = "NOT VERIFIED"
    tactics: list[TacticInfo]
    unassigned_techniques: list[TechniqueInfo] = Field(default_factory=list)
    total_tactics: int
    total_techniques: int
    rule_declared_techniques: int
    covered_tactics: int | None = None
    active_techniques: int | None = None
    active_threat_techniques: int | None = None
    total_detections: int | None = None
    coverage_percentage: float | None = None
    generated_at: str


TACTIC_DEFINITIONS: list[dict[str, Any]] = [{'id': 'TA0043', 'name': 'Reconnaissance', 'name_ko': '정찰', 'order': 1},
 {'id': 'TA0042', 'name': 'Resource Development', 'name_ko': '자원 개발', 'order': 2},
 {'id': 'TA0001', 'name': 'Initial Access', 'name_ko': '최초 침투', 'order': 3},
 {'id': 'TA0002', 'name': 'Execution', 'name_ko': '실행', 'order': 4},
 {'id': 'TA0003', 'name': 'Persistence', 'name_ko': '지속성 유지', 'order': 5},
 {'id': 'TA0004', 'name': 'Privilege Escalation', 'name_ko': '권한 상승', 'order': 6},
 {'id': 'TA0005', 'name': 'Defense Evasion', 'name_ko': '방어 우회', 'order': 7},
 {'id': 'TA0006', 'name': 'Credential Access', 'name_ko': '자격증명 탈취', 'order': 8},
 {'id': 'TA0007', 'name': 'Discovery', 'name_ko': '내부 탐색', 'order': 9},
 {'id': 'TA0008', 'name': 'Lateral Movement', 'name_ko': '횡적 이동', 'order': 10},
 {'id': 'TA0009', 'name': 'Collection', 'name_ko': '정보 수집', 'order': 11},
 {'id': 'TA0011', 'name': 'Command and Control', 'name_ko': 'C2 제어', 'order': 12},
 {'id': 'TA0010', 'name': 'Exfiltration', 'name_ko': '데이터 유출', 'order': 13},
 {'id': 'TA0040', 'name': 'Impact', 'name_ko': '서비스 타격', 'order': 14}]

TECHNIQUE_DEFINITIONS: list[dict[str, Any]] = [{'id': 'T1595',
  'name': 'Active Scanning',
  'name_ko': '능동 스캔',
  'tactic_id': 'TA0043',
  'tactic_name': 'Reconnaissance'},
 {'id': 'T1592',
  'name': 'Gather Victim Host Information',
  'name_ko': '피해 호스트 정보 수집',
  'tactic_id': 'TA0043',
  'tactic_name': 'Reconnaissance'},
 {'id': 'T1590',
  'name': 'Gather Victim Network Information',
  'name_ko': '피해 네트워크 정보 수집',
  'tactic_id': 'TA0043',
  'tactic_name': 'Reconnaissance'},
 {'id': 'T1587',
  'name': 'Develop Capabilities',
  'name_ko': '공격 도구 및 페이로드 제작',
  'tactic_id': 'TA0042',
  'tactic_name': 'Resource Development'},
 {'id': 'T1588',
  'name': 'Obtain Capabilities',
  'name_ko': '공격 도구 및 취약점 정보 확보',
  'tactic_id': 'TA0042',
  'tactic_name': 'Resource Development'},
 {'id': 'T1190',
  'name': 'Exploit Public-Facing Application',
  'name_ko': '외부 공개 애플리케이션 취약점 공격',
  'tactic_id': 'TA0001',
  'tactic_name': 'Initial Access'},
 {'id': 'T1566',
  'name': 'Phishing',
  'name_ko': '피싱',
  'tactic_id': 'TA0001',
  'tactic_name': 'Initial Access'},
 {'id': 'T1078',
  'name': 'Valid Accounts',
  'name_ko': '유효한 계정 도용',
  'tactic_id': 'TA0001',
  'tactic_name': 'Initial Access'},
 {'id': 'T1059',
  'name': 'Command and Scripting Interpreter',
  'name_ko': '명령어 및 스크립트 인터프리터 실행',
  'tactic_id': 'TA0002',
  'tactic_name': 'Execution'},
 {'id': 'T1203',
  'name': 'Exploitation for Client Execution',
  'name_ko': '클라이언트 실행을 위한 취약점 공격',
  'tactic_id': 'TA0002',
  'tactic_name': 'Execution'},
 {'id': 'T1505',
  'name': 'Server Software Component',
  'name_ko': '서버 소프트웨어 구성요소(웹셸) 변조',
  'tactic_id': 'TA0003',
  'tactic_name': 'Persistence'},
 {'id': 'T1053',
  'name': 'Scheduled Task/Job (Cron)',
  'name_ko': '스케줄 작업/크론 등록',
  'tactic_id': 'TA0003',
  'tactic_name': 'Persistence'},
 {'id': 'T1068',
  'name': 'Exploitation for Privilege Escalation',
  'name_ko': '권한 상승을 위한 취약점 공격',
  'tactic_id': 'TA0004',
  'tactic_name': 'Privilege Escalation'},
 {'id': 'T1548',
  'name': 'Abuse Elevation Control Mechanism (sudo)',
  'name_ko': '권한 상승 제어 메커니즘 악용',
  'tactic_id': 'TA0004',
  'tactic_name': 'Privilege Escalation'},
 {'id': 'T1070',
  'name': 'Indicator Removal on Host',
  'name_ko': '호스트 침해 흔적(로그) 삭제',
  'tactic_id': 'TA0005',
  'tactic_name': 'Defense Evasion'},
 {'id': 'T1027',
  'name': 'Obfuscated Files or Information',
  'name_ko': '난독화된 파일 또는 스크립트 페이로드',
  'tactic_id': 'TA0005',
  'tactic_name': 'Defense Evasion'},
 {'id': 'T1110.001',
  'name': 'Password Guessing (Brute Force)',
  'name_ko': '비밀번호 사전 대입 공격',
  'tactic_id': 'TA0006',
  'tactic_name': 'Credential Access'},
 {'id': 'T1552',
  'name': 'Unsecured Credentials',
  'name_ko': '비보호된 평문 자격증명 탐색',
  'tactic_id': 'TA0006',
  'tactic_name': 'Credential Access'},
 {'id': 'T1046',
  'name': 'Network Service Discovery',
  'name_ko': '네트워크 서비스 및 포트 검색',
  'tactic_id': 'TA0007',
  'tactic_name': 'Discovery'},
 {'id': 'T1082',
  'name': 'System Information Discovery',
  'name_ko': '시스템 정보 검색 (uname/os-release)',
  'tactic_id': 'TA0007',
  'tactic_name': 'Discovery'},
 {'id': 'T1021.004',
  'name': 'Remote Services: SSH',
  'name_ko': '원격 서비스 경유 횡적 이동(SSH)',
  'tactic_id': 'TA0008',
  'tactic_name': 'Lateral Movement'},
 {'id': 'T1005',
  'name': 'Data from Local System',
  'name_ko': '로컬 시스템 데이터 수집',
  'tactic_id': 'TA0009',
  'tactic_name': 'Collection'},
 {'id': 'T1571',
  'name': 'Non-Standard Port (Reverse Shell C2)',
  'name_ko': '비표준 포트 역방향 셸 C2 연결',
  'tactic_id': 'TA0011',
  'tactic_name': 'Command and Control'},
 {'id': 'T1071',
  'name': 'Application Layer Protocol (HTTP C2)',
  'name_ko': '애플리케이션 계층 프로토콜(HTTP C2) 활용',
  'tactic_id': 'TA0011',
  'tactic_name': 'Command and Control'},
 {'id': 'T1041',
  'name': 'Exfiltration Over C2 Channel',
  'name_ko': 'C2 채널을 통한 기밀 데이터 유출',
  'tactic_id': 'TA0010',
  'tactic_name': 'Exfiltration'},
 {'id': 'T1498.001',
  'name': 'Direct Network Denial of Service (SYN Flood)',
  'name_ko': '직접 네트워크 서비스 거부(SYN 플러드)',
  'tactic_id': 'TA0040',
  'tactic_name': 'Impact'},
 {'id': 'T1486',
  'name': 'Data Encrypted for Impact',
  'name_ko': '데이터 암호화를 통한 가용성 침해',
  'tactic_id': 'TA0040',
  'tactic_name': 'Impact'}]

class MitreMatrixEngine:
    """Read repository declarations on every call; do not consult event telemetry."""

    def _techniques(self) -> dict[str, TechniqueInfo]:
        from dashboard.rules_manager import get_repository_detection_rules

        tactic_names = {row["id"]: row["name_ko"] for row in TACTIC_DEFINITIONS}
        techniques = {
            row["id"]: TechniqueInfo(**row, tactic_name_ko=tactic_names[row["tactic_id"]])
            for row in TECHNIQUE_DEFINITIONS
        }
        for rule in get_repository_detection_rules():
            if rule.get("mitre_mapping_status") != "RULE_DECLARED":
                continue
            declared = rule.get("mitre_ids")
            if not isinstance(declared, list):
                declared = [rule.get("mitre_id")]
            for technique_id in dict.fromkeys(item for item in declared if isinstance(item, str)):
                if re.fullmatch(r"T[0-9]{4}(?:\.[0-9]{3})?", technique_id) is None:
                    continue
                if technique_id not in techniques:
                    techniques[technique_id] = TechniqueInfo(
                        id=technique_id, name="Rule-declared technique; catalogue entry unavailable",
                    )
                tech = techniques[technique_id]
                reference = {key: rule.get(key) for key in
                             ("engine", "id", "gid", "sid", "rev", "file", "line")}
                if reference not in tech.rule_references:
                    tech.rule_references.append(reference)
                # Engine identity is retained in references; SID alone is not unique.
                sid = rule.get("sid")
                if type(sid) is int and sid not in tech.mapped_sids:
                    tech.mapped_sids.append(sid)
                tech.rule_declaration_status = "RULE_DECLARED"
        return techniques

    def get_matrix_report(self) -> MitreMatrixReport:
        techniques = self._techniques()
        tactics = [TacticInfo(**row, techniques=[
            tech for tech in techniques.values() if tech.tactic_id == row["id"]
        ]) for row in sorted(TACTIC_DEFINITIONS, key=lambda item: item["order"])]
        return MitreMatrixReport(
            tactics=tactics,
            unassigned_techniques=[tech for tech in techniques.values() if tech.tactic_id is None],
            total_tactics=len(tactics), total_techniques=len(techniques),
            rule_declared_techniques=sum(bool(tech.rule_references) for tech in techniques.values()),
            generated_at=datetime.now(timezone.utc).isoformat(),
        )

    def get_technique(self, technique_id: str) -> TechniqueInfo | None:
        return self._techniques().get(technique_id)

    def update_technique_hit(
        self, technique_id: str, count_delta: int = 1, severity: str | None = None,
    ) -> None:
        # No caller can turn a declaration into a measured runtime observation.
        raise EvidenceUnavailable("ATTACK_RUNTIME_COVERAGE")


mitre_matrix_engine = MitreMatrixEngine()
