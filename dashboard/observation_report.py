"""A safe appendix over one retained work's explicitly scoped intelligence."""
from analyzer.investigation import _md


def append_observation_intelligence(markdown, intelligence):
    lines = [markdown.rstrip(), "", "## 보존 관측 인텔리전스", "",
             "접수 당시 원천 미검토 자료의 조사 참고입니다. 자산 후보·과거 사건·공개 목록을 현재 침해 판정으로 사용하지 않습니다.",
             "맥락 SHA-256: " + _md(intelligence["context_sha256"]), ""]
    for asset in intelligence["assets"]:
        lines.extend(["### 자산 연결 후보 · " + _md(asset["label"]),
                      "- 연결 기준: " + _md(asset["match_basis"]),
                      "- 자료 출처: " + _md(asset["origin"]),
                      "- CVE: " + _md(", ".join(asset["cves"]) or "선택 자산 자료에서 제공되지 않음 · 안전 판정 아님"),
                      "- 현재 신원·영향: 미확인", ""])
    if not intelligence["assets"]:
        lines.extend(["명시적으로 연결된 자산 후보를 확인하지 못했습니다.", ""])
    lines.extend(["### 관련 보존 사례", ""])
    for case in intelligence["related_cases"]:
        lines.append("- " + _md(case["case_id"] + " · " + case["title"] + " · " + case["observed_at"]) +
                     " · 과거 참고이며 현재 행위·영향의 증거가 아님")
    lines.extend(["", "### 미확인 사항", ""])
    lines.extend("- " + _md(row["text"]) for row in intelligence["unknowns"])
    lines.extend(["", "### 다음 조사 질문", ""])
    lines.extend("- " + _md(row["text"]) + " / " + _md(", ".join(row["reference_ids"])) for row in intelligence["next_questions"])
    lines.extend(["", "### 참고 근거", ""])
    lines.extend("- " + _md(row["id"] + " · " + row["kind"] + " · " + row["label"] + " · " + row["hash_scope"]) +
                 " · SHA-256 " + row["sha256"] for row in intelligence["references"])
    return "\n".join(lines) + "\n"
