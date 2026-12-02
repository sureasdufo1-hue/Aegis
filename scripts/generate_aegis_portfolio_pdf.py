#!/usr/bin/env python3
"""Generate Aegis SOC Portfolio PDF matching the 1440x810 16:9 Swiss-editorial layout."""
from __future__ import annotations

import base64
import html
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ARTIFACT_DIR = Path(r"C:\Users\user\.gemini\antigravity-cli\brain\91138c2c-bd63-4726-8f50-7ff051743a8d")
OUT_DIR = ROOT / "docs" / "portfolio"
OUT_HTML = OUT_DIR / "Aegis_SOC_portfolio_build.html"
OUT_PDF = OUT_DIR / "Aegis_SOC_보안관제_실운영_포트폴리오_김범희.pdf"
CHROME = Path(r"C:\Program Files\Google\Chrome\Application\chrome.exe")

CHAPTERS = [
    ("01", "개요"),
    ("02", "문제·솔루션"),
    ("03", "요구사항"),
    ("04", "설계"),
    ("05", "구축"),
    ("06", "검증·보완"),
    ("07", "회고"),
]


def img_data_uri(path: Path) -> str:
    if not path.exists():
        return ""
    mime = "image/jpeg" if path.suffix.lower() in (".jpg", ".jpeg") else "image/png"
    b64 = base64.b64encode(path.read_bytes()).decode("ascii")
    return f"data:{mime};base64,{b64}"


def header_html(num: str, eyebrow: str, title: str, right_label: str, active_ch: int) -> str:
    segs = []
    for i in range(1, 8):
        cls = "seg active" if i == active_ch else "seg"
        segs.append(f'<span class="{cls}"></span>')
    dot_pct = max(3, min(97, int((active_ch / 7) * 90 + 3))) if active_ch > 0 else 3
    return f"""
    <header class="top-bar">
      <div class="top-left">
        <div class="ch-num">{html.escape(num)}</div>
        <div class="ch-titles">
          <div class="eyebrow">{html.escape(eyebrow)}</div>
          <h1>{html.escape(title)}</h1>
        </div>
      </div>
      <div class="top-right">
        <div class="right-label">{html.escape(right_label)}</div>
        <div class="prog-segs">{''.join(segs)}</div>
      </div>
      <div class="accent-line"><span class="lime-dot" style="left:{dot_pct}%"></span></div>
    </header>"""


def footer_html(page_no: int, dark: bool = False) -> str:
    cls = "page-footer is-dark" if dark else "page-footer"
    return f"""
    <footer class="{cls}">
      <span>Aegis SOC 보안 관제 · 클라우드 실운영 플랫폼 / 김범희</span>
      <strong>{page_no:02d}</strong>
    </footer>"""


def divider_slide(ch_num: str, ch_name: str, question: str, bullets: list[str], page_no: int, divider_uri: str) -> str:
    active_idx = int(ch_num)
    nav_items = []
    for idx, (c, label) in enumerate(CHAPTERS, start=1):
        cls = "bnav-item active" if idx == active_idx else "bnav-item"
        nav_items.append(f'<div class="{cls}"><span class="bnav-bar"></span><span>{c} {label}</span></div>')
    bullet_html = "".join(f'<li><span class="sq"></span>{html.escape(b)}</li>' for b in bullets)
    return f"""
    <section class="slide divider-slide">
      {header_html(ch_num, ch_name, ch_name, f"{ch_name} / {ch_num}·07", active_idx)}
      <div class="divider-body">
        <div class="divider-left">
          <div class="div-kicker">이 장에서 살펴볼 내용</div>
          <h2 class="div-question">{question}</h2>
          <ul class="div-bullets">{bullet_html}</ul>
        </div>
        <div class="divider-right">
          <img src="{divider_uri}" alt="SOC Architecture Visual" />
        </div>
      </div>
      <div class="bottom-nav">
        <div class="bnav-grid">{''.join(nav_items)}</div>
        {footer_html(page_no, dark=True)}
      </div>
    </section>"""


def table_slide(
    ch_num: str,
    ch_name: str,
    title: str,
    lead: str,
    section_label: str,
    headers: list[str],
    rows: list[list[str]],
    footnote: str,
    page_no: int,
    col_widths: list[str] | None = None,
) -> str:
    active_idx = int(ch_num)
    ths = []
    for i, h in enumerate(headers):
        w = f' style="width:{col_widths[i]}"' if col_widths and i < len(col_widths) else ""
        ths.append(f"<th{w}>{html.escape(h)}</th>")
    trs = []
    for r in rows:
        tds = []
        for idx, cell in enumerate(r):
            cls = ' class="col-key"' if idx == 0 else ""
            tds.append(f"<td{cls}>{cell}</td>")
        trs.append(f"<tr>{''.join(tds)}</tr>")
    return f"""
    <section class="slide content-slide">
      {header_html(ch_num, ch_name, title, f"{ch_name} / {ch_num}·07", active_idx)}
      <main class="slide-main">
        <p class="lead">{html.escape(lead)}</p>
        <div class="sec-label">{html.escape(section_label)}</div>
        <table class="std-table">
          <thead><tr>{''.join(ths)}</tr></thead>
          <tbody>{''.join(trs)}</tbody>
        </table>
        <div class="footnote">{html.escape(footnote)}</div>
      </main>
      {footer_html(page_no)}
    </section>"""


def evidence_slide(
    ch_num: str,
    sub_eyebrow: str,
    title: str,
    lead: str,
    req_tag: str,
    left_badges: list[str],
    left_label: str,
    left_blocks_html: str,
    right_label: str,
    right_head_left: str,
    right_head_right: str,
    right_rows: list[tuple[str, str]],
    footnote: str,
    page_no: int,
) -> str:
    active_idx = int(ch_num)
    badges_html = "".join(f'<span class="pill-num">{b}</span>' for b in left_badges)
    r_rows = "".join(
        f'<tr><td class="kv-k">{html.escape(k)}</td><td class="kv-v">{v}</td></tr>'
        for k, v in right_rows
    )
    return f"""
    <section class="slide content-slide">
      {header_html(ch_num, sub_eyebrow, title, f"구축 과정 / {ch_num}·07", active_idx)}
      <main class="slide-main">
        <p class="lead">{html.escape(lead)}</p>
        <div class="req-tag">{html.escape(req_tag)}</div>
        <div class="ev-grid">
          <div class="ev-left">
            <div class="ev-subhead">{badges_html}<span>{html.escape(left_label)}</span></div>
            <div class="ev-boxes">{left_blocks_html}</div>
          </div>
          <div class="ev-connector">
            <span class="conn-dot blue"></span><span class="conn-line"></span><span class="conn-dot lime"></span>
          </div>
          <div class="ev-right">
            <div class="ev-subhead">{badges_html}<span>{html.escape(right_label)}</span></div>
            <table class="kv-table">
              <thead><tr><th>{html.escape(right_head_left)}</th><th>{html.escape(right_head_right)}</th></tr></thead>
              <tbody>{r_rows}</tbody>
            </table>
          </div>
        </div>
        <div class="footnote">{html.escape(footnote)}</div>
      </main>
      {footer_html(page_no)}
    </section>"""


def build_html() -> str:
    hero_uri = img_data_uri(ARTIFACT_DIR / "hero_dark_soc_1795998549655.jpg")
    divider_uri = img_data_uri(ARTIFACT_DIR / "divider_light_soc_1795998551394.jpg")
    m_dir = ROOT / "docs" / "images" / "midnight_screens" / "crops"
    live1 = img_data_uri(m_dir / "crop_overview.jpg")
    live2 = img_data_uri(m_dir / "crop_deception_top.jpg")
    live3 = img_data_uri(m_dir / "crop_alerts.jpg")
    live4 = img_data_uri(m_dir / "crop_assets.jpg")
    live5 = img_data_uri(ROOT / "docs" / "images" / "console_screens" / "11_firewall_terminal_drawer.png")
    live6 = img_data_uri(m_dir / "crop_investigation.jpg")
    live7 = img_data_uri(m_dir / "crop_deception_ti.jpg")
    live8 = img_data_uri(m_dir / "crop_evidence.jpg")
    ctem1 = img_data_uri(m_dir / "crop_ctem.jpg")
    ctem2 = img_data_uri(m_dir / "crop_sec_for_ai.jpg")

    slides: list[str] = []

    # 01. Cover
    slides.append(f"""
    <section class="slide cover-slide">
      {header_html("P", "SECURITY OPERATIONS & CLOUD DEFENSE PORTFOLIO", "Aegis SOC 보안 관제 · 클라우드 실운영 플랫폼", "김범희 / 전면 구축", 0)}
      <div class="cover-body">
        <div class="cover-left">
          <div class="cover-kicker">실측 로그 · 자율 기만 차단 · 클라우드 실운영 통합 구축</div>
          <div class="cover-big">AEGIS<br/>SOC</div>
          <div class="cover-tagline">탐지는 실시간으로.<br/>차단은 결정론적으로.</div>
          <div class="cover-sub">Dual-IDS · Wazuh SIEM · Azure 실운영 · 커널 EDL · AI 보안</div>
          <div class="cover-meta">
            <strong>김범희 / 전면 구축</strong>
            <span>전체 목차 →</span>
          </div>
        </div>
        <div class="cover-right">
          <img src="{hero_uri}" alt="Aegis SOC Hero Visual" />
        </div>
      </div>
      {footer_html(1, dark=True)}
    </section>""")

    # 02. Table of Contents
    slides.append(f"""
    <section class="slide content-slide">
      {header_html("00", "프로젝트 안내", "전체 목차", "전체 목차 / 07개 장", 0)}
      <main class="slide-main">
        <p class="lead">문제정의에서 요구사항, 3단 경계 설계, 실운영 구축과 Red/Blue 검증까지</p>
        <div class="toc-grid">
          <div class="toc-col">
            <div class="toc-head">프로젝트 흐름</div>
            <div class="toc-row"><span class="toc-n">01</span><span class="toc-t">프로젝트 개요</span><span class="toc-p">03</span></div>
            <div class="toc-row"><span class="toc-n">02</span><span class="toc-t">문제정의와 솔루션</span><span class="toc-p">05</span></div>
            <div class="toc-row"><span class="toc-n">03</span><span class="toc-t">요구사항 분석</span><span class="toc-p">08</span></div>
            <div class="toc-row"><span class="toc-n">04</span><span class="toc-t">구축 설계</span><span class="toc-p">10</span></div>
            <div class="toc-row is-bold"><span class="toc-n blue">05</span><span class="toc-t">구축 과정</span><span class="toc-p">13</span></div>
            <div class="toc-row"><span class="toc-n">06</span><span class="toc-t">통합 검증과 보완</span><span class="toc-p">24</span></div>
            <div class="toc-row"><span class="toc-n">07</span><span class="toc-t">구축 범위와 회고</span><span class="toc-p">27</span></div>
          </div>
          <div class="toc-col toc-right-col">
            <div class="toc-head blue">05 구축 과정 · 실운영 · 기만 · AI 보안 상세</div>
            <div class="toc-row"><span class="toc-n blue">5.1</span><span class="toc-t">Azure Highpass 풀스택 실운영 배포 (HTTPS · 7종 컨테이너)</span><span class="toc-p">14</span></div>
            <div class="toc-row"><span class="toc-n blue">5.2</span><span class="toc-t">Azure 격리 허니팟 · SQLite TI (GeoIP/ASN) 영구 수집</span><span class="toc-p">15</span></div>
            <div class="toc-row"><span class="toc-n blue">5.3</span><span class="toc-t">허니팟 → Highpass 커널 EDL (table inet aegis_edl) 자동 차단</span><span class="toc-p">16</span></div>
            <div class="toc-row"><span class="toc-n blue">5.4</span><span class="toc-t">암호화 SSH 역방향 터널 · Wazuh SIEM (100160~100165) 통합</span><span class="toc-p">17</span></div>
            <div class="toc-row"><span class="toc-n blue">5.5</span><span class="toc-t">무중단 CIS Ubuntu 24.04 보안 하드닝 (SCA 50% → 75%)</span><span class="toc-p">18</span></div>
            <div class="toc-row"><span class="toc-n blue">5.6</span><span class="toc-t">4대 축 통합 관제 콘솔 · 방화벽 CLI 터미널 · CTEM · AI 보안</span><span class="toc-p">19</span></div>
          </div>
        </div>
      </main>
      {footer_html(2)}
    </section>""")

    # 03. Ch01 Divider
    slides.append(divider_slide(
        "01", "프로젝트 개요",
        "무엇을 만들고,<br/>어디까지 구축했을까?",
        ["프로젝트 목적과 운영 시나리오", "전면 구축 범위 (로컬 4VM + Azure 2VM + SIEM)", "실측 기반 구축·검증 원칙 (No Unverified Claims)"],
        3, divider_uri,
    ))

    # 04. Ch01 Scope Table
    slides.append(table_slide(
        "01", "프로젝트 개요", "프로젝트 목적과 담당 범위",
        "로컬 4VM 관제 랩과 실제 인터넷 운영 서버(Highpass)·격리 허니팟을 하나의 SOC로 연결한 구축 범위입니다.",
        "프로젝트 범위",
        ["항목", "프로젝트 내용", "구축에서 보여줄 실측 결과"],
        [
            ["운영 상황", "실제 인터넷 공개 의료정보 교류 플랫폼(Highpass) 운영 및 24시간 실시간 위협 관제", "공개 서비스(HTTPS)·격리 허니팟·사설 관제망 3단 경계"],
            ["담당 범위", "김범희 / 전면 구축 (네트워크·클라우드·IDS·SIEM·자율 차단·AI 보안·관제 UI)", "Dual-IDS·Wazuh 4.14.7·ELK 8.19·Azure 2VM·FastAPI 콘솔"],
            ["구축 원칙", "실시간 차단은 결정론적 Fast-Path, AI 분석은 비동기 Slow-Path로 분리", "47.83ms 커널 TTL 차단 및 오프라인 Fallback 보장"],
            ["검증 방식", "실제 인터넷 스캐너 포착, Red/Blue 리허설, 6단계 자가 보안 감사(CTEM)", "Wazuh 100161/100162 탐지·nftables DROP·CIS 50%→75%"],
            ["운영 자동화", "원클릭 통합 런처(aegis_ops.ps1)·SSRF 차단 Webhook 알림·Azure 비용 보호", "4대 파이프라인 일괄 제어 및 매일 02:00 KST 자동 중지"],
        ],
        "모든 지표와 화면은 합성 예시가 아닌 2026-11~12 실측 로그·커널 카운터·Wazuh DB 기준입니다.",
        4, ["18%", "44%", "38%"],
    ))

    # 05. Ch02 Divider
    slides.append(divider_slide(
        "02", "문제정의와 솔루션",
        "실제 인터넷 위협을<br/>어떻게 선제 차단하고 관제할까?",
        ["기존 랩·단일 관제의 한계와 보호 과제", "3단 분리 아키텍처 (운영 · 허니팟 · 사설 SOC)", "Fast-Path 결정론적 차단과 Slow-Path AI 브리핑"],
        5, divider_uri,
    ))

    # 06. Ch02 Protection Challenges
    slides.append(table_slide(
        "02", "문제정의와 솔루션", "실운영 웹 서비스와 SOC 관제의 보호 과제",
        "외부에 공개된 웹 서비스와 사설 관제 인프라를 연결할 때 발생하는 4가지 핵심 위험을 정의합니다.",
        "보호 과제",
        ["문제 구조", "발생할 수 있는 문제", "Aegis SOC 대응 방향"],
        [
            ["관제 콘솔과<br/>서비스망 혼재", "SOC 대시보드·SIEM을 인터넷에 직접 노출하면<br/>관제 인프라 자체가 1순위 공격 표적이 됨", "Highpass 웹만 HTTPS 공개(443)<br/>SOC 콘솔은 127.0.0.1 유지 · 역방향 터널 수집"],
            ["탐지 후 수동 대응<br/>지연 및 오차단 위험", "스캐너·봇 공격에 수동 대응하면 지연이 발생하고,<br/>단순 자동 차단은 내부 관리망·정상 사용자를 오차단함", "Zero-FP 허니팟 선행 탐지 → 보호 자산 검증 후<br/>격리 테이블(table inet aegis_edl) 커널 자동 차단"],
            ["LLM 지연·환각 및<br/>AI 입출력 유출 위험", "로컬 LLM을 차단 경로에 직접 넣으면 수 초 지연 발생,<br/>프롬프트·RAG를 통한 민감정보·Secret 유출 가능", "Fast-Path(결정론적) / Slow-Path(비동기 AI) 분리<br/>TLS DLP · RAG 사전 ACL · Prompt Canary · HITL 2-Key"],
            ["탐지 전용 관제와<br/>호스트 취약점 방치", "경보만 쌓이고 운영 서버의 OS 설정(CIS)이나<br/>SOC 자체 코드 취약점이 방치되는 사각지대 발생", "Wazuh SCA 기반 무중단 CIS 하드닝(50%→75%) 및<br/>CTEM 자가 보안 감사(run-1→run-2) 3/3 패치"],
        ],
        "실제 Azure 배포 및 자가 보안 감사(security-audit) 과정에서 실측된 위험을 기준으로 설계했습니다.",
        6, ["20%", "40%", "40%"],
    ))

    # 07. Ch02 3-Tier Architecture Diagram
    slides.append(f"""
    <section class="slide content-slide">
      {header_html("02", "문제정의와 솔루션", "3단 분리 보안 경계와 자율 선제 방어 흐름", "문제정의와 솔루션 / 02·07", 2)}
      <main class="slide-main">
        <p class="lead">공개 서비스(Highpass), 격리 기만 센서(Honeypot), 사설 관제망(SOC)을 물리·논리적으로 분리하고 단방향으로 연결합니다.</p>
        <div class="sec-label">외부 인터넷 · 클라우드 공개 구역 · 사설 SOC 관제망 경계</div>
        <div class="arch-3col">
          <div class="arch-box">
            <div class="arch-title">외부 인터넷</div>
            <div class="arch-badge red">UNTRUSTED · SCANNER / USER</div>
            <p class="arch-desc">실제 인터넷 사용자 및 자동화 스캐너·봇 유입<br/>(독일·미국·싱가포르 등 실측 공격자 포착)</p>
            <div class="arch-kv"><span>HTTPS 443</span><span>SSH 22 · HTTP 80 · Ollama 11434</span></div>
          </div>
          <div class="arch-arrow">→<span>HTTPS / 탐침</span></div>
          <div class="arch-box is-blue">
            <div class="arch-title">Azure 공개 구역 (2개 리소스 그룹 완전 분리)</div>
            <div class="arch-subbox">
              <strong>① Highpass 운영 서버 (rg-highpass-prod-jp)</strong>
              <span>20.222.125.133 · aegis-highpass-soc.japaneast.cloudapp.azure.com</span>
              <span>Caddy HTTPS(TLS D-89) · API · PostgreSQL · Orthanc mTLS · OHIF</span>
              <span class="tag-green">커널 방화벽 table inet aegis_edl (8개 공격자 IP 무인 차단)</span>
            </div>
            <div class="arch-subbox is-amber">
              <strong>② Azure 격리 허니팟 (rg-aegis-honeypot-jp)</strong>
              <span>20.78.202.196 · Outbound Internet DENY (NSG Prio 400)</span>
              <span>Cowrie SSH/Telnet · Nginx/MCP/Ollama 미끼 (225+ 이벤트 누적)</span>
            </div>
          </div>
          <div class="arch-arrow">→<span>역방향 터널<br/>30초 Pull</span></div>
          <div class="arch-box is-dark">
            <div class="arch-title">사설 SOC 관제망 (Management Plane)</div>
            <div class="arch-badge green">PRIVATE · 127.0.0.1 / 10.77.10.10</div>
            <p class="arch-desc">• <strong>Wazuh 4.14.7 SIEM:</strong> 암호화 SSH 역방향 터널(1514/1515)로 prod-highpass-01(ID 003 Active) 실시간 경보·CIS SCA 수신</p>
            <p class="arch-desc">• <strong>SQLite TI · EDL 엔진:</strong> GeoIP/ASN 매핑 후 Highpass 커널에 원자적 푸시(nft -c 검증)</p>
            <p class="arch-desc">• <strong>Aegis 4대 축 콘솔(8878):</strong> SOC Dashboard · Deception · AI for Sec · Sec for AI</p>
          </div>
        </div>
        <div class="footnote">관제 콘솔과 SIEM은 인터넷에 직접 노출하지 않으며, 모든 관리 SSH는 포트 22222 · 운영자 IP(112.76.111.121/32)로만 제한합니다.</div>
      </main>
      {footer_html(7)}
    </section>""")

    # 08. Ch03 Divider
    slides.append(divider_slide(
        "03", "요구사항 분석",
        "무엇을 탐지하고,<br/>어떤 기준으로 검증할까?",
        ["인프라·관제·기만·AI 보안 요구사항 분류", "요구사항 ID와 실측 완료 판단 기준 연결", "오탐 통제와 Fail-Closed 보안 경계 기준"],
        8, divider_uri,
    ))

    # 09. Ch03 Requirements Summary
    slides.append(table_slide(
        "03", "요구사항 분석", "요구사항 분류와 실측 완료 기준",
        "프로젝트 전체 요구사항을 6개 도메인으로 분류하고 각 항목의 완료 판단 근거를 연결합니다.",
        "분류와 판단 기준",
        ["요구 묶음", "구축 요구사항 ID 및 범위", "완료를 판단할 실측 근거", "본문 쪽"],
        [
            ["클라우드 실운영<br/>(PROD)", "PROD-01~04: Highpass 풀스택 HTTPS 배포 · OIDC 인증 · SRE/TLS 계측 · 오탐(FP) 튜닝", "HTTP 200 (UP/DB UP) · 7/7 Healthy · TLS D-89 · 운영자 노이즈 111건 분리", "14쪽"],
            ["기만 · TI · EDL<br/>(DEC / EDL)", "DEC-01~04: 격리 허니팟(Outbound DENY) · SQLite TI(GeoIP/ASN) · nftables EDL 자동 차단", "225+ 이벤트 · 8개 외부 공격자 무인 차단 · 커널 DROP_PKTS=2 실측", "15–16쪽"],
            ["SIEM · 역방향 터널<br/>(SIEM)", "SIEM-01~03: 암호화 SSH 역방향 터널(1514/1515) · Wazuh Agent 등록 · 커스텀 룰 100160~100165", "agent_control Active(ID 003) · 100161/100162 실시간 탐지", "17쪽"],
            ["호스트 보안 강화<br/>(HARD)", "HARD-01~03: 무중단 CIS Ubuntu 24.04 하드닝(SSH·sysctl·auditd·pwquality·AIDE)", "Wazuh SCA 50% → 75% (+84 Pass) · 서비스 무중단 확인", "18쪽"],
            ["통합 콘솔 · AI 보안<br/>(UI / AI / CTEM)", "UI-01~05 · AI-01~03: 4대 축 실시간 연동 · 방화벽 CLI 터미널·인라인 차단 · Prompt Canary/DLP/HITL · CTEM 감사", "전 탭 15초 갱신 · 커널 CLI/원클릭 실차단 · 카나리 403 · CTEM 3/3 패치", "19–23쪽"],
            ["무인 운영 · 비용<br/>(OPS)", "OPS-01~03: 4대 파이프라인 원클릭 런처 · SSRF 차단 Webhook 알림 · Azure 자동 중지", "aegis_ops.ps1 status UP · 쿨다운 알림 테스트 · 02:00 KST 스케줄", "25쪽"],
        ],
        "모든 요구사항 ID는 구축 과정(5장)과 통합 검증(6장)의 실측 명령·화면 근거와 1:1로 연결됩니다.",
        9, ["16%", "38%", "36%", "10%"],
    ))

    # 10. Ch04 Divider
    slides.append(divider_slide(
        "04", "구축 설계",
        "클라우드·로컬 자산과 통신 경로를<br/>어떻게 배치할까?",
        ["Azure 2VM · 로컬 4VM · SIEM 통합 배치도", "IP · 포트 · NSG · 방화벽 허용/차단 정책", "단방향 Pull · 암호화 역방향 터널 통신 경로"],
        10, divider_uri,
    ))

    # 11. Ch04 Topology Slide (matching Page 20 of reference PDF!)
    slides.append(f"""
    <section class="slide content-slide">
      {header_html("04", "구축 설계", "시스템 배치와 통합 통신 경로", "구축 설계 / 04·07", 4)}
      <main class="slide-main">
        <p class="lead">Azure 공개 운영 서버·격리 허니팟과 로컬 사설 SOC(Wazuh SIEM · 4VM Lab · 4대 축 콘솔)의 전체 연결 구조입니다.</p>
        <div class="topo-wrap">
          <div class="topo-row">
            <div class="t-node t-ext">
              <div class="t-head">외부 인터넷</div>
              <div class="t-body"><strong>Public Users &amp; Scanners</strong><br/>HTTPS 443 → Highpass<br/>22/80/11434 → Honeypot</div>
            </div>
            <div class="t-link">──────▶</div>
            <div class="t-node t-prod">
              <div class="t-head">Azure · prod-highpass-01 (20.222.125.133)</div>
              <div class="t-body"><strong>rg-highpass-prod-jp · Standard_B2ls_v2 (4GB)</strong><br/>Caddy HTTPS(Let's Encrypt) · Control API · PostgreSQL 16<br/>Orthanc DICOM(SPIFFE mTLS) · OHIF Viewer · <strong>table inet aegis_edl</strong></div>
            </div>
            <div class="t-link">◀─ EDL ─▶</div>
            <div class="t-node t-trap">
              <div class="t-head">Azure · vm-aegis-honeypot (20.78.202.196)</div>
              <div class="t-body"><strong>rg-aegis-honeypot-jp · Outbound DENY</strong><br/>Cowrie SSH/Telnet (22/2222/2223)<br/>Nginx Gingerbread · /mcp · Ollama (:11434)</div>
            </div>
          </div>
          <div class="topo-vlink">▲ 암호화 SSH 역방향 터널 (10.77.10.10:1514–1515) &nbsp;&nbsp;|&nbsp;&nbsp; ▼ 30초 단방향 SSH Pull (Port 22222 · 운영자 IP 한정)</div>
          <div class="topo-row">
            <div class="t-node t-siem">
              <div class="t-head">로컬 SIEM · soc-wazuh-manager</div>
              <div class="t-body"><strong>10.77.10.10:1514–1515 / Indexer 9200</strong><br/>Wazuh 4.14.7 · Agent ID 003 Active<br/>Rules 100160~100165 · CIS SCA 75%</div>
            </div>
            <div class="t-link">──────▶</div>
            <div class="t-node t-console">
              <div class="t-head">Aegis SOC Console (127.0.0.1:8878)</div>
              <div class="t-body"><strong>4대 축 통합 관제 · SQLite TI · EDL 동기화</strong><br/>SOC Dashboard · Deception SOC · AI for Sec · Sec for AI<br/>aegis_ops.ps1 · Webhook Alerter (Discord/Telegram)</div>
            </div>
            <div class="t-link">◀──────▶</div>
            <div class="t-node t-lab">
              <div class="t-head">로컬 4VM 스테이징 랩 (VMware)</div>
              <div class="t-body"><strong>soc-attacker (.20.20) → soc-gateway (.10.1)</strong><br/>soc-victim (.30.20) · soc-sensor (.10.20)<br/>Suricata 8.0.6 · Snort 3 · ELK 8.19.20</div>
            </div>
          </div>
        </div>
        <div class="footnote">상단 Azure 2개 VM은 리소스 그룹·NSG·SSH 키가 완전 분리되어 있으며, 하단 사설 SOC는 외부 포트 개방 없이 역방향 터널·Pull로만 연동됩니다.</div>
      </main>
      {footer_html(11)}
    </section>""")

    # 12. Ch04 IP/Port/Policy Table
    slides.append(table_slide(
        "04", "구축 설계", "IP · 포트 · NSG 및 허용·차단 경계 설계",
        "자산별 네트워크 주소, 허용 포트, 접근 제한 주체, 방어 통제 기준을 정리합니다.",
        "주소와 보안 경계 기준",
        ["대상 자산", "주소 · 포트", "허용 주체", "차단 · 보호 정책"],
        [
            ["prod-highpass-01<br/>(Azure 운영 웹)", "20.222.125.133<br/>TCP 80·443 / SSH 22222", "80·443: Internet (HTTPS)<br/>22222: 112.76.111.121/32", "포트 22 NSG 삭제 · DB/Orthanc internal 격리<br/>커널 table inet aegis_edl 선제 DROP"],
            ["vm-aegis-honeypot<br/>(Azure 허니팟)", "20.78.202.196<br/>22·80·2222·2223·11434", "미끼 포트: Internet<br/>22222: 112.76.111.121/32", "NSG Prio 400 Outbound Internet 전면 DENY<br/>(2차 공격 경유지 악용 원천 차단)"],
            ["soc-wazuh-manager<br/>(로컬 SIEM)", "10.77.10.10:1514–1515<br/>Dashboard 443 / API 55000", "내부 관리망(10.77.10.0/24)<br/>암호화 SSH 역방향 터널", "인터넷 직접 개방 금지 · 루프백 터널링<br/>Wazuh 4.14.7 정적/커스텀 룰 적용"],
            ["Aegis SOC Console<br/>(관제 대시보드)", "127.0.0.1:8878<br/>(Loopback Only)", "로컬 분석가 호스트 전용", "TrustedHostMiddleware · Strict CSP<br/>WS Origin 검증 · /docs 비활성화"],
            ["보호 자산 화이트리스트<br/>(protected_assets.py)", "10.77.10.0/24 · 127.0.0.0/8<br/>::1/128 · 8.8.8.8 · 1.1.1.1", "자동 차단 제외 대상", "canonical ipaddress CIDR/IPv6 포함 검사<br/>(자동 대응 Self-DoS 원천 방지)"],
        ],
        "모든 운영 SSH 키·시크릿·웹훅 설정은 runtime/ (Git 미추적)에만 저장하며 저장소에 포함하지 않습니다.",
        12, ["20%", "23%", "24%", "33%"],
    ))

    # 13. Ch05 Divider
    slides.append(divider_slide(
        "05", "구축 과정",
        "요구사항을 실제 설정과 코드로<br/>어떻게 구현했을까?",
        ["5.1~5.2 Azure Highpass 풀스택 배포 · 격리 허니팟 · SQLite TI", "5.3~5.5 커널 EDL 무인 차단 · Wazuh 역방향 터널 · CIS 75% 하드닝", "5.6 4대 축 통합 관제 콘솔 · CTEM · AI 보안 게이트웨이"],
        13, divider_uri,
    ))

    # 14. 5.1 Highpass Prod Full-Stack
    slides.append(evidence_slide(
        "05", "구축 과정 / 5.1 Highpass 풀스택 실운영 배포",
        "PROD-01·02 구축: Azure Highpass HTTPS 풀스택",
        "Azure japaneast 분리 리소스 그룹에 7개 컨테이너 풀스택과 Let's Encrypt 자동 HTTPS를 배포합니다.",
        "관련 요구사항 PROD-01 · PROD-02 · PROD-03",
        ["01", "02"], "컨테이너 7종 Healthy · HTTPS 응답 확인",
        """<div class="ev-box"><pre class="term">$ docker compose -f docker-compose.yml -f docker-compose.prod.yml ps
NAME                      SERVICE                  STATUS                    PORTS
highpass-caddy-edge       caddy-edge               Up (healthy)              0.0.0.0:80->80, 443->443
hipass-control-api        hipass-control-api       Up (healthy)              3000/tcp (Distroless)
hipass-postgres           postgres                 Up (healthy)              5432/tcp (db_net internal)
hospital-a-orthanc        hospital-a-orthanc       Up (healthy)              8042/tcp (dicom_private)
hospital-a-orthanc-mtls   hospital-a-orthanc-mtls  Up (healthy)              8443/tcp (SPIFFE mTLS)
hospital-b-viewer         hospital-b-viewer        Up (healthy)              8080/tcp (/viewer/*)
hipass-edge               hipass-edge              Up (healthy)              127.0.0.1:3000, 3443</pre></div>
        <div class="ev-box"><pre class="term">$ curl -s https://aegis-highpass-soc.japaneast.cloudapp.azure.com/api/health
{"status": "UP", "database": "UP"}   # HTTP 200 · Latency 256.0ms · TLS D-89</pre></div>""",
        "구축 내용과 보안 기준", "설정 항목", "적용 값 · 기준",
        [
            ("VM · FQDN", "rg-highpass-prod-jp / Standard_B2ls_v2 (4GB)<br/>aegis-highpass-soc.japaneast.cloudapp.azure.com"),
            ("인증 · 시크릿", "NODE_ENV=production · AUTH_MODE=OIDC<br/>랜덤 32B+ 시크릿 · 내부 SPIFFE mTLS CA 생성"),
            ("엣지 · 로깅", "Caddy 2 Let's Encrypt HTTPS · HSTS · -Server<br/>내부 토큰 헤더 제거 · edge_access.json (0644)"),
            ("설정의 의미", "DB·DICOM은 내부 전용 네트워크로 격리하고<br/>외부 진입점은 Caddy HTTPS(443)로 단일화합니다."),
            ("설정 목적", "실제 인터넷 트래픽과 웹 공격을 안전하게 수용해<br/>실전 SOC 관제 및 SRE 운영 데이터를 확보합니다."),
        ],
        "실측 확인: 7/7 컨테이너 Healthy · HTTP 200 (UP/DB UP) · 운영자 IP(112.76.111.121) 오탐 111건 분리 적용",
        14,
    ))

    # 15. 5.2 Azure Honeypot + SQLite TI
    slides.append(evidence_slide(
        "05", "구축 과정 / 5.2 Azure 격리 허니팟 · SQLite TI",
        "DEC-01·02 구축: 격리 허니팟 & GeoIP/ASN TI DB",
        "Outbound 인터넷이 전면 차단된 Azure 허니팟에서 실제 공격자를 수집해 SQLite TI에 영구 적재합니다.",
        "관련 요구사항 DEC-01 · DEC-02",
        ["01", "02"], "SQLite TI 실측 API · 국가/ASN 매핑",
        """<div class="ev-box"><pre class="term"># Azure NSG (nsg-vm-aegis-honeypot · 20.78.202.196)
Inbound  100  AllowHoneypotTraps  Internet -> 22, 80, 2222, 2223, 11434
Inbound  105  AllowAdminSSH       112.76.111.121/32 -> 22222
Outbound 400  DenyOutboundInternet VirtualNetwork -> Internet [DENY]</pre></div>
        <div class="ev-box"><pre class="term"># GET http://127.0.0.1:8878/api/console/honeypot-ti (실측 응답)
totals        : 225+ events (Cowrie SSH 26 · Web/MCP/Ollama 199), 5+ unique IPs
top_countries : DE (200) · KR (22) · US (2) · SG (1)
top_attackers :
  85.155.14.61   [DE] SolidCore Hosting LTD   196 hits -> EDL 자동 승격
  88.214.26.48   [DE] Layer7 Networks GmbH      4 hits
  198.235.24.93  [US] Palo Alto Networks, Inc   2 hits</pre></div>""",
        "구축 내용과 설계 기준", "설정 항목", "적용 값 · 기준",
        [
            ("미끼 센서", "aegis-cowrie (SSH/Telnet 22·2222·2223)<br/>aegis-web-decoy (Gingerbread · /mcp · Ollama 11434)"),
            ("영구 TI DB", "analyzer/honeypot_ti_store.py (SQLite WAL)<br/>SHA-256 이벤트 중복 제거 · ip-api GeoIP/ASN 캐시"),
            ("수집 방식", "30초 주기 단방향 읽기 전용 SSH Pull<br/>(scripts/pull_cloud_honeypot.py)"),
            ("설정의 의미", "허니팟이 침해되더라도 Outbound DENY로<br/>2차 공격 경유지 악용을 원천 차단합니다."),
            ("설정 목적", "실제 인터넷 공격자의 IP·ASN·페이로드를<br/>운영 서버 방어용 EDL 피드로 자동 전환합니다."),
        ],
        "단위·API 테스트: pytest tests/test_honeypot_ti_store.py 23 passed / 사설·루프백 대역 GeoIP 제외",
        15,
    ))

    # 16. 5.3 Kernel EDL Auto-Sync
    slides.append(evidence_slide(
        "05", "구축 과정 / 5.3 커널 방화벽 EDL 자동 선제 차단",
        "EDL-01·02 구축: table inet aegis_edl 무인 차단",
        "허니팟에서 확정된 외부 공격자 IP를 Highpass 운영 서버의 격리 커널 테이블에 원자적으로 푸시합니다.",
        "관련 요구사항 EDL-01 · EDL-02 · DEC-03",
        ["01", "02"], "Highpass 실제 커널 nftables 적용 화면",
        """<div class="ev-box"><pre class="term">$ sudo -n /usr/sbin/nft list table inet aegis_edl
table inet aegis_edl {
    set blocked_v4 {
        type ipv4_addr; flags interval; auto-merge
        elements = { 35.206.141.5, 35.210.141.155, 80.94.92.179,
                     85.155.14.61, 92.118.39.77, 129.126.204.123,
                     195.178.110.227, 216.180.246.202 }
    }
    chain input {
        type filter hook input priority filter - 10; policy accept;
        ip saddr @blocked_v4 log prefix "AEGIS-EDL-IN-DROP: "
          counter packets 2 bytes 120 drop
    }
}</pre></div>
        <div class="ev-box"><pre class="term"># EDL 동기화 엔진 검증 (scripts/sync_edl_gateway.py --apply)
mode: "applied" | Validated (nft -c -f -) -> Atomic Apply (nft -f -)
HIGHPASS_EDL_BLOCKED=8 | DROP_PKTS=2 | Protected Assets Skipped: Safe</pre></div>""",
        "구축 내용과 안전 가드", "설정 항목", "적용 값 · 기준",
        [
            ("격리 테이블", "table inet aegis_edl (priority -10)<br/>기존 table inet filter 정책을 건드리지 않고 독립 갱신"),
            ("사전 검증", "원격 sudo -n /usr/sbin/nft -c -f - 문법 검사 통과 후<br/>원자적 적용(nft -f -) · 오프라인 시 로컬 큐 보존"),
            ("보호 가드", "is_protected_asset() CIDR/IPv6 정규화 필터<br/>(10.77.10.0/24 · 127.0.0.1 · 8.8.8.8 차단 불가)"),
            ("설정의 의미", "허니팟 탐지 결과가 30초 내 Highpass 커널 방화벽에<br/>자동 반영되어 실서비스 침투 전 선제 차단합니다."),
            ("설정 목적", "무인 선제 방어와 운영자 Self-DoS 방지를 동시에<br/>보장하는 실전형 자동 대응 파이프라인입니다."),
        ],
        "테스트: tests/test_edl_firewall_sync.py 포함 21 passed / 실시간 8개 외부 공격자 IP 무인 차단 확인",
        16,
    ))

    # 17. 5.4 Encrypted Reverse Tunnel + Wazuh SIEM
    slides.append(evidence_slide(
        "05", "구축 과정 / 5.4 암호화 역방향 터널 · Wazuh SIEM",
        "SIEM-01·02 구축: prod-highpass-01 실시간 통합",
        "외부 포트 개방 없이 암호화 SSH 역방향 터널로 Azure 운영 서버를 로컬 Wazuh Manager에 직결합니다.",
        "관련 요구사항 SIEM-01 · SIEM-02 · SIEM-03",
        ["01", "02"], "Wazuh Agent 활성 등록 · 실시간 경보 수신",
        """<div class="ev-box"><pre class="term">$ docker exec soc-wazuh-manager /var/ossec/bin/agent_control -l
Wazuh agent_control. List of available agents:
   ID: 000, Name: soc-wazuh-manager (server), IP: 127.0.0.1, Active/Local
   ID: 001, Name: soc-sensor, IP: any, Disconnected
   ID: 002, Name: soc-victim, IP: any, Disconnected
   ID: 003, Name: prod-highpass-01, IP: any, Active</pre></div>
        <div class="ev-box"><pre class="term"># /var/ossec/logs/alerts/alerts.json (실시간 수신 로그)
2026-12-02T05:26:56Z | Rule 100161 (Lv8)  | Sensitive path probe -> /.env
2026-12-02T05:26:58Z | Rule 100161 (Lv8)  | Sensitive path probe -> /wp-login.php
2026-12-02T05:27:04Z | Rule 100162 (Lv12) | Web injection/traversal -> /%2e%2e/etc/passwd
2026-12-02T03:01:57Z | Rule 19003  (Lv5)  | SCA: CIS Ubuntu Linux 24.04 LTS Benchmark</pre></div>""",
        "구축 내용과 룰 설계", "설정 항목", "적용 값 · 기준",
        [
            ("역방향 터널", "scripts/run_highpass_wazuh_tunnel.py<br/>-R 127.0.0.1:1514/1515 → 10.77.10.10:1514/1515"),
            ("에이전트 설정", "Wazuh Agent 4.14.7-1 (prod-highpass-01)<br/>/opt/highpass/logs/edge_access.json (json 포맷)"),
            ("커스텀 룰셋", "wazuh/rules/highpass_prod_rules.xml (100160~100165)<br/>민감경로(T1595.003)·인젝션(T1190)·4xx폭주·5xx·EDL"),
            ("설정의 의미", "가정/사설망의 로컬 Wazuh Manager에 포트를 열지 않고<br/>클라우드 운영 서버의 HIDS·웹·SCA 로그를 통합합니다."),
            ("설정 목적", "로컬 랩(soc-victim)과 동일한 SIEM 룰·인덱스 체계로<br/>실제 클라우드 운영 서버를 단일 관제합니다."),
        ],
        "Wazuh 4.14.7 정적 예약 필드(status) 충돌을 <match>\"status\":4</match>로 교정해 무오류 기동 검증 완료",
        17,
    ))

    # 18. 5.5 CIS Hardening
    slides.append(evidence_slide(
        "05", "구축 과정 / 5.5 무중단 CIS Ubuntu 24.04 하드닝",
        "HARD-01·02 구축: Wazuh SCA 50% → 75% (+84 Pass)",
        "Wazuh SCA(Rule 19003)가 탐지한 호스트 기준선 미충족 항목을 무중단 스크립트로 경화하고 재스캔합니다.",
        "관련 요구사항 HARD-01 · HARD-02 · HARD-03",
        ["01", "02"], "Wazuh DB(003.db) Before/After 실측 비교",
        """<div class="ev-box"><pre class="term"># Before Hardening (soc-wazuh-manager /var/ossec/queue/db/003.db)
('cis_ubuntu24-04', pass=120, fail=117, invalid=42, score=50%)

# Apply Safe Hardening (infrastructure/hardening/cis_ubuntu24_highpass.sh)
[1/12] auditd · libpam-pwquality · apparmor-utils · aide 설치
[2/12] 미사용 커널 모듈(udf/cramfs/dccp/sctp 등) 차단 (overlay 보존)
[3/12] sysctl 네트워크 강화 (rp_filter=1, syncookies=1 / ip_forward=1 보존)
[6/12] SSH 하드닝 (AllowUsers hpadmin, PasswordAuth no, sshd -t 검증)
[10-11/12] pwquality(minlen=14) · faillock · auditd 50-cis.rules (-e 2) · AIDE

# After Hardening (Zero Downtime · Highpass HTTPS 200 UP 유지)
('cis_ubuntu24-04', pass=204, fail=67, invalid=8, score=75%)</pre></div>""",
        "하드닝 결과와 운영 예외", "확인 항목", "실측 결과 · 기준",
        [
            ("점수 향상", "<strong>50% → 75% (+25%p)</strong><br/>Pass 120 → 204 (+84) · Fail 117 → 67 (-50)"),
            ("무중단 검증", "하드닝 전·후 Highpass HTTPS 200 (UP/DB UP)<br/>SSH 22222·역방향 터널·7/7 컨테이너 정상 유지"),
            ("의도적 예외", "Azure 단일 디스크 파티션(~24건), Docker ip_forward=1,<br/>SSH 역방향 터널 AllowTcpForwarding은 문서화 후 유지"),
            ("설정의 의미", "탐지에 그치지 않고 실제 운영 호스트의 공격 표면을<br/>수치화된 기준선(CIS Benchmark)으로 직접 축소합니다."),
            ("설정 목적", "클라우드·Docker 가용성을 깨뜨리지 않는 실무형<br/>보안 강화 절차(IaC 스크립트)를 확보합니다."),
        ],
        "스크립트 경로: infrastructure/hardening/cis_ubuntu24_highpass.sh (재실행 가능한 Idempotent 구성)",
        18,
    ))

    # 19. 5.6 Live Console 1 (Overview + Deception Watchlist)
    slides.append(evidence_slide(
        "05", "구축 과정 / 5.6 4대 축 통합 관제 콘솔 (1/5)",
        "UI-01·02 구현: SOC Dashboard & Deception SOC",
        "Midnight War Room 다크 테마로 전술 대시보드(위험도·시간대별 흐름)와 Deception Watchlist·AI 브리핑을 시각화합니다.",
        "관련 요구사항 UI-01 · UI-02 · PROD-03 · EDL-02",
        ["01", "02"], "라이브 화면 캡처 (SOC Dashboard · Deception SOC)",
        f"""<div class="ev-box img-box is-dark"><img src="{live1}" alt="Live SOC Dashboard Midnight" /></div>
        <div class="ev-box img-box is-dark"><img src="{live2}" alt="Live Deception SOC Midnight" /></div>""",
        "화면 구성과 실시간 연동", "화면 영역", "표시 데이터 · 갱신 주기",
        [
            ("01 SOC Dashboard", "사전 예방 요약(미끼·카나리·차단 이력) + 위험도 도넛(60건) + KST 분 단위 시간대별 흐름 그래프"),
            ("02 Deception SOC", "Malicious IP Watchlist(24h/영구차단/CLI 글래스 필) · Slow-Path 비동기 AI 사건 브리핑 실시간 연동"),
            ("실측 관측", "실제 외부 공격자 80.94.92.179 등 49건 활성 차단 · 누적 선제 차단 100건 · AI 브리핑 50건 실측"),
            ("갱신 · 보안", "15초 자동 갱신 · zero innerHTML(DOM textContent)<br/>Strict CSP · Midnight/Daylight 테마 동시 지원"),
            ("구현 목적", "운영자 노이즈를 제거한 실제 외부 공격과 선제 차단<br/>현황을 단일 관제 콘솔에서 직관적으로 판단합니다."),
        ],
        "2026-12-02 15:59 KST 127.0.0.1:8878 Midnight War Room 실제 라이브 캡처",
        19,
    ))

    # 20. 5.6 Live Console 2 (Alerts + Integrated Assets)
    slides.append(evidence_slide(
        "05", "구축 과정 / 5.6 4대 축 통합 관제 콘솔 (2/5)",
        "UI-03 구현: 경보·사건 & 자산·통합 결과",
        "공개 자산 교차 상관분석 사건(#alerts)과 Azure Highpass·허니팟·로컬 SIEM 3대 자산 통제 매트릭스(#assets)를 연결합니다.",
        "관련 요구사항 UI-03 · SIEM-03 · PROD-03",
        ["01", "02"], "라이브 화면 캡처 (경보·사건 · 자산·통합 결과)",
        f"""<div class="ev-box img-box is-dark"><img src="{live3}" alt="Live Public Alerts Midnight" /></div>
        <div class="ev-box img-box is-dark"><img src="{live4}" alt="Live Integrated Assets Midnight" /></div>""",
        "화면 구성과 자산 연계", "화면 영역", "표시 데이터 · 기능",
        [
            ("01 경보 · 사건", "Highpass Prod + Azure Honeypot 실시간 경보 20건 · 자동 상관분석 사건 3건(EDL 선제 차단 3/3 완료)"),
            ("인라인 즉시 대응", "사건 카드 및 경보 행마다 [24h]·[영구차단]·[>_ CLI] 버튼 배치 → 클릭 즉시 커널 방화벽 적용"),
            ("02 자산 · 통합", "prod-highpass-01(HTTP 200 · 146.5ms · 7/7 · TLS D-89) · vm-aegis-honeypot · soc-wazuh-manager 통합"),
            ("수집 로그 연계", "Highpass 웹·SSH 감사·허니팟·Wazuh Manager 로그를 출처 필터/검색으로 즉시 드릴다운"),
            ("구현 목적", "탐지 경보가 어떤 운영 자산과 방어 통제에 연결되는지<br/>실시간 상관관계로 즉시 파악합니다."),
        ],
        "2026-12-02 15:59 KST 127.0.0.1:8878 Midnight War Room 실제 라이브 캡처",
        20,
    ))

    # 21. 5.6 Firewall CLI Terminal Drawer & Investigation Workbench
    slides.append(evidence_slide(
        "05", "구축 과정 / 5.6 4대 축 통합 관제 콘솔 (3/5)",
        "UI-05 구현: 전 탭 공용 방화벽 CLI 터미널 & 조사 작업대",
        "OS 셸 없이 리눅스 iptables/nftables 문법으로 영구·임시 차단을 수행하는 전 탭 공용 하단 터미널과 조사 작업대를 구현합니다.",
        "관련 요구사항 UI-05 · EDL-01 · EDL-02",
        ["01", "02"], "라이브 화면 캡처 (하단 방화벽 터미널 · 조사 작업대)",
        f"""<div class="ev-box img-box is-dark crop-bottom"><img src="{live5}" alt="Firewall Terminal Drawer Open" /></div>
        <div class="ev-box img-box is-dark"><img src="{live6}" alt="Investigation Workbench Midnight" /></div>""",
        "보안 설계와 실측 검증", "구현 항목", "적용 구조 · 실측 결과",
        [
            ("01 화이트리스트 파서", "OS 셸 미사용(CWE-78 원천 차단 · `; && | $()` 즉시 거절)<br/>iptables -A/-D/-L · nft list · ban/unban 지원"),
            ("영구·임시 원장 병합", "manual_firewall_policy.json → table inet aegis_edl<br/>manual_perm_v4 분리 병합 (30초 EDL 동기화에도 유지)"),
            ("Self-DoS 가드레일", "운영자 IP(112.76.111.121)·내부망·127.0.0.1·Highpass/허니팟·<br/>/23 이상 광역 CIDR 차단 강제 거절 + 감사 로그 적재"),
            ("02 조사 작업대", "공격자 80.94.92.179(NL · Techoff SRV · 2,153회) 원본 타임라인<br/>+ 인라인 글래스 필로 실제 영구 차단(MANUAL_PERM) 검증"),
            ("구현 목적", "분석가가 모든 탭에서 Ctrl+` 또는 버튼 한 번으로<br/>안전하게 실제 운영 커널 방화벽을 제어합니다."),
        ],
        "단위·E2E 테스트: test_firewall_cli.py + test_edl_firewall_sync.py 19 passed · 실서버 applied 검증",
        21,
    ))

    # 22. 5.6 SQLite TI / EDL + Live Verification Ledger
    slides.append(evidence_slide(
        "05", "구축 과정 / 5.6 4대 축 통합 관제 콘솔 (4/5)",
        "UI-04 구현: SQLite TI · 커널 EDL & 실시간 실증 원장",
        "장기 누적 위협 인텔리전스(국가·ASN·상위 표적·실제 nftables 룰셋)와 EV-LIVE-01~05 실시간 실증 원장을 제공합니다.",
        "관련 요구사항 UI-04 · DEC-02 · EDL-02",
        ["01", "02"], "라이브 화면 캡처 (SQLite TI · 커널 EDL · 실증 기록)",
        f"""<div class="ev-box img-box is-dark"><img src="{live7}" alt="SQLite TI and Live EDL" /></div>
        <div class="ev-box img-box is-dark"><img src="{live8}" alt="Live Verification Ledger Midnight" /></div>""",
        "인텔리전스와 실증 원장", "화면 영역", "실측 데이터 · 증적 기준",
        [
            ("01 SQLite TI", "누적 5,622건 · 57개 외부 공격자 IP 영구 적재<br/>국가별(NL 2,122 · US 1,598 · AD 1,524 · DE 208) 시각화"),
            ("실시간 커널 EDL", "table inet aegis_edl LIVE APPLIED · SHA-256 해시 검증<br/>자동 차단 + 수동 영구 차단(12개 IP) 실시간 미리보기"),
            ("02 EV-LIVE 원장", "EV-LIVE-01(Highpass 200·7/7) · 02(EDL SHA-256) · 03(TI)<br/>04(Wazuh Active·CIS 75%) · 05(교차 사건) 5/5 VERIFIED"),
            ("증적 내보내기", "실증 원장 JSON 원클릭 내려받기 및 보존 증적(Historical)<br/>분리 표기로 감사·보고서 제출 신뢰성 확보"),
            ("구현 목적", "단발성 화면이 아닌 무결성 해시와 실시간 DB 수치로<br/>방어 효과를 객관적으로 증명합니다."),
        ],
        "2026-12-02 15:59 KST 127.0.0.1:8878 Midnight War Room 실제 라이브 캡처",
        22,
    ))

    # 23. 5.6 CTEM + Sec for AI (Midnight!)
    slides.append(evidence_slide(
        "05", "구축 과정 / 5.6 AI for Sec (CTEM) · Sec for AI (5/5)",
        "AI-01·02·03 구현: 자가 보안 감사 & AI 보안 게이트웨이",
        "SOC 시스템 자체의 6단계 보안 감사(run-1→run-2)와 LLM 입출력 DLP·Prompt Canary·HITL 2-Key를 통합합니다.",
        "관련 요구사항 AI-01 · AI-02 · AI-03",
        ["01", "02"], "라이브 화면 캡처 (AI for Sec CTEM · Sec for AI)",
        f"""<div class="ev-box img-box is-dark"><img src="{ctem1}" alt="CTEM Security Intelligence Midnight" /></div>
        <div class="ev-box img-box is-dark"><img src="{ctem2}" alt="Sec for AI Midnight" /></div>""",
        "구현 내용과 실측 수치", "보안 통제", "실측 검증 결과",
        [
            ("01 CTEM 자가 감사", "run-1 발견 리드 3건 전원 패치(run-2 해소)<br/>8/8 커버리지 100% · 오탐 1건 독립 검증 기각(rejected)"),
            ("TLS 1.3 DLP", "/v1/prompt/inspect 지연 36.68~41.98ms (&lt;50ms)<br/>PII 마스킹(200) · Secret 20종 즉시 차단(403)"),
            ("Prompt Canary", "원문·Base64·URL·Hex 다중 디코딩 유출 탐지<br/>Base64 유출 시도 403 차단 (원문 유출 0건)"),
            ("RAG ACL · HITL", "JWT 기반 비인가 문서 로드 전 차단<br/>자가 승인 403 · Nonce 재사용 409 (Fail-Closed)"),
            ("02 Sec for AI", "Highpass 엣지 토큰 스트리핑 · Azure /mcp·Ollama<br/>미끼 탐침 · EDL 보호 자산 가드레일 실시간 통합"),
        ],
        "회귀 테스트: test_security_audit_remediations.py · test_security_audit_console.py 전원 통과",
        23,
    ))

    # 24. Ch06 Divider
    slides.append(divider_slide(
        "06", "통합 검증과 보완",
        "구축한 방어 체계는 실제 공격에서<br/>어떻게 동작했고 무엇을 보완했을까?",
        ["Red/Blue 라이브 방어 리허설 실측 결과", "운영·감사 중 발견한 핵심 트러블슈팅 4건", "무인 운영 런처·Webhook 알림·Azure 비용 보호"],
        24, divider_uri,
    ))

    # 25. Ch06 Integrated Verification Results Table
    slides.append(table_slide(
        "06", "통합 검증과 보완", "Red/Blue 라이브 방어 리허설 및 운영 자동화 검증",
        "실제 인터넷 운영 서버(Highpass)와 로컬 SIEM·콘솔을 대상으로 수행한 전 구간 실측 검증 결과입니다.",
        "통합 검증 결과 요약",
        ["검증 항목", "수행한 시험 · 검증 경로", "실측 결과 (Evidence)", "판정"],
        [
            ["L7 웹 탐침·인젝션<br/>(Wazuh 100161·100162)", "https://aegis-highpass-soc.../.env, /wp-login.php,<br/>/%2e%2e/etc/passwd → 역방향 터널 → soc-wazuh-manager", "2초 내 Rule 100161(Lv8, T1595.003) 2건,<br/>Rule 100162(Lv12, T1190) 1건 실시간 적재", "<strong>PASS</strong>"],
            ["커널 EDL · CLI 실차단<br/>(table inet aegis_edl)", "허니팟 자동 동기화 + 하단 방화벽 터미널(iptables -A/-D)<br/>+ 127.0.0.99 임시 삽입 커널 드롭 검증", "외부 공격자 자동·수동 영구 차단(MANUAL_PERM)<br/>curl 타임아웃 · counter packets 2 bytes 120 drop", "<strong>PASS</strong>"],
            ["무중단 CIS 하드닝<br/>(Wazuh SCA 003.db)", "cis_ubuntu24_highpass.sh 실행 후 wazuh-agent 재시작<br/>→ 279개 CIS 항목 재평가 & HTTPS 무중단 확인", "CIS 점수 50% → 75% (+25%p, Pass 120→204)<br/>Highpass HTTP 200 (UP/DB UP) 무중단 유지", "<strong>PASS</strong>"],
            ["CTEM 자가 보안 감사<br/>(run-1 → run-2)", "보호 자산 CIDR/IPv6 우회, WebSocket CSWSH,<br/>TrustedHost 누락 패치 후 회귀 테스트 90건 수행", "리드 3/3 전원 해소 · 오탐 1건 독립 기각<br/>커버리지 원장 8/8 (100% covered)", "<strong>PASS</strong>"],
            ["무인 운영 · 알림 · 비용<br/>(OPS-01~03)", "aegis_ops.ps1 status/test-alert · live_alerter 테스트<br/>Azure VM auto-shutdown 17:00 UTC 적용", "10 passed · 8878/Highpass UP · 알림 감사 기록<br/>2대 VM 매일 02:00 KST 자동 중지 Enabled", "<strong>PASS</strong>"],
        ],
        "상세 리허설 증적 문서: docs/06-operations/RED_BLUE_LIVE_REHEARSAL_2026-12-02.md",
        25, ["20%", "35%", "37%", "8%"],
    ))

    # 26. Ch06 Troubleshooting & Remediation Table
    slides.append(table_slide(
        "06", "통합 검증과 보완", "구축·운영 중 발견한 문제와 구조적 보완",
        "실제 환경에서 마주친 4가지 핵심 기술 이슈의 원인을 진단하고 코드·인프라 수준에서 근본 해결했습니다.",
        "핵심 트러블슈팅 및 보완 내역",
        ["발견된 문제", "원인 분석", "보완 조치 및 검증 결과"],
        [
            ["보호 자산 화이트리스트<br/>CIDR·IPv6 우회 결함", "CTEM 자가 감사(run-1)에서 문자열 일치 검사만 수행해<br/>/32·/24 CIDR 및 비정규 IPv6(0::1)가 우회됨을 발견", "ipaddress canonical 객체·네트워크 포함(overlaps)<br/>검사로 전면 교체(commit 255ef4a) · 90 passed"],
            ["Wazuh 4.14.7 커스텀 룰<br/>정적 필드(status) 충돌", "highpass_prod_rules.xml 배포 시 wazuh-analysisd가<br/>'Field status is static' 오류로 기동 실패", "100163·100164를 &lt;match&gt;\"status\":4/5&lt;/match&gt;로 교정<br/>→ analysisd 무오류 기동 및 100161/100162 실탐지"],
            ["Ubuntu 24.04 ssh.socket<br/>포트 이전 및 Docker DNS", "systemd socket 활성화로 포트 22222 이전 시 연결 거부,<br/>컨테이너 빌드 시 Alpine DNS(EAI_AGAIN) 오류 발생", "sshd.service 직접 바인딩(22222) 전환 및 --network=host<br/>빌드로 해결 → 7/7 컨테이너 Healthy 무오류 배포"],
            ["운영자 IP 노이즈 및<br/>Self-DoS 방어 보강", "Highpass 초기 점검 시 운영자 IP 4xx 111건 노이즈 혼입 및<br/>수동 차단 CLI에서 운영자 IP 자가 차단 위험 식별", "operator_ips 분리 필터 + load_runtime_protected_ips()<br/>Self-DoS 가드 적용 → 노이즈 제거 및 자가 차단 원천 방지"],
        ],
        "모든 보완 사항은 단위·회귀 테스트와 라이브 환경 재검증을 거쳐 GitHub main 브랜치에 반영했습니다.",
        26, ["22%", "38%", "40%"],
    ))

    # 27. Ch07 Divider
    slides.append(divider_slide(
        "07", "구축 범위와 회고",
        "무엇을 구축했고,<br/>어떤 실전 역량을 얻었을까?",
        ["전면 구축 범위 요약 (로컬 랩 → 클라우드 실운영)", "설계·운영·감사 과정에서 체득한 4가지 핵심 역량", "향후 확장 방향 (Zero Trust 외부 접속 · 다중 센서)"],
        27, divider_uri,
    ))

    # 28. Ch07 Retrospective Table
    slides.append(table_slide(
        "07", "구축 범위와 회고", "전면 구축을 통해 익힌 설계와 실운영 검증",
        "격리 4VM 관제 랩에서 출발해 실제 인터넷 운영 서버 방어·하드닝·자가 보안 감사까지 전면 구축하며 얻은 경험입니다.",
        "구축과 실운영 과정에서 얻은 네 가지 경험",
        ["주요 경험", "수행한 내용", "구축을 통해 배운 점"],
        [
            ["서비스망·관제망의<br/>철저한 경계 분리", "공개 웹(Highpass), 격리 허니팟(Outbound DENY),<br/>사설 SOC(역방향 터널·루프백)를 3단으로 분리 설계했습니다.", "관제 도구가 인터넷에 노출되면 오히려 공격 표면이 되므로,<br/>역방향 터널과 단방향 Pull이 실무형 보안 경계임을 체감했습니다."],
            ["결정론적 자동 방어와<br/>AI 분석의 역할 분리", "Fast-Path(47.83ms·커널 EDL·제한적 CLI)와 Slow-Path AI 브리핑을<br/>분리하고 보호 자산 화이트리스트를 강제했습니다.", "AI는 지연과 환각이 있으므로 실시간 차단은 결정론적 엔진이 맡고,<br/>AI는 조사 요약·브리핑에 집중시키는 구조가 안전합니다."],
            ["탐지에서 하드닝·<br/>자가 감사까지 완주", "Wazuh SCA(50%→75%) 무중단 하드닝과 CTEM 6단계<br/>자가 감사(리드 3/3 패치·오탐 1건 기각)를 완주했습니다.", "경보를 띄우는 것보다 실제 취약점을 수치로 개선하고,<br/>오탐을 부풀리지 않는 증거 기반 검증이 Blue Team의 핵심입니다."],
            ["지속 가능한 운영<br/>자동화와 비용 통제", "4대 파이프라인 원클릭 런처(aegis_ops.ps1), SSRF 차단<br/>Webhook 알림, Azure 02:00 KST 자동 중지를 구축했습니다.", "보안 시스템은 한 번 띄우고 끝나는 것이 아니라 재부팅 복구,<br/>오탐 튜닝, 비용 보호까지 갖춰야 실제 운영이 가능합니다."],
        ],
        "저장소: https://github.com/sureasdufo1-hue/Aegis · 운영 대상: https://aegis-highpass-soc.japaneast.cloudapp.azure.com",
        28, ["20%", "40%", "40%"],
    ))

    css = """
    @page { size: 1440px 810px; margin: 0; }
    * { box-sizing: border-box; }
    html, body {
      margin: 0; padding: 0;
      font-family: "Malgun Gothic", "Apple SD Gothic Neo", "Segoe UI", sans-serif;
      color: #111827; background: #fff;
      word-break: keep-all; overflow-wrap: break-word;
      -webkit-print-color-adjust: exact; print-color-adjust: exact;
    }
    .slide {
      width: 1440px; height: 810px; position: relative; overflow: hidden;
      page-break-after: always; display: flex; flex-direction: column;
      background: #ffffff;
    }
    .slide:last-child { page-break-after: auto; }

    /* Top Header */
    .top-bar {
      height: 112px; background: #1e232b; color: #ffffff;
      padding: 0 54px; display: flex; align-items: center; justify-content: space-between;
      position: relative; flex-shrink: 0;
    }
    .top-left { display: flex; align-items: center; gap: 28px; }
    .ch-num { font-size: 56px; font-weight: 800; color: #cbd5e1; line-height: 1; letter-spacing: -1px; }
    .ch-titles .eyebrow { font-size: 13px; color: #94a3b8; letter-spacing: 0.4px; margin-bottom: 4px; }
    .ch-titles h1 { margin: 0; font-size: 32px; font-weight: 800; letter-spacing: -0.6px; color: #ffffff; }
    .top-right { text-align: right; }
    .right-label { font-size: 14px; font-weight: 600; color: #cbd5e1; margin-bottom: 10px; }
    .prog-segs { display: flex; gap: 6px; justify-content: flex-end; }
    .prog-segs .seg { width: 26px; height: 4px; background: #475569; border-radius: 1px; }
    .prog-segs .seg.active { background: #3b82f6; }
    .accent-line { position: absolute; left: 0; right: 0; bottom: 0; height: 3px; background: #2563eb; }
    .lime-dot { position: absolute; top: -2px; width: 7px; height: 7px; border-radius: 50%; background: #a3e635; }

    /* Footer */
    .page-footer {
      height: 46px; padding: 0 54px; border-top: 1px solid #e5e7eb;
      display: flex; align-items: center; justify-content: space-between;
      font-size: 13px; color: #64748b; flex-shrink: 0; background: #ffffff;
    }
    .page-footer strong { font-size: 16px; color: #0f172a; }
    .page-footer.is-dark { background: #181c22; border-top-color: #2d3440; color: #94a3b8; }
    .page-footer.is-dark strong { color: #f8fafc; }

    /* Cover */
    .cover-slide { background: #141619; }
    .cover-body { flex: 1; display: grid; grid-template-columns: 540px 1fr; overflow: hidden; }
    .cover-left {
      padding: 46px 54px 36px; display: flex; flex-direction: column; justify-content: space-between;
      background: #141619; color: #f8fafc;
    }
    .cover-kicker { font-size: 15px; color: #94a3b8; }
    .cover-big { font-size: 92px; font-weight: 900; line-height: 0.96; letter-spacing: -2px; color: #ffffff; margin: 16px 0; }
    .cover-tagline { font-size: 26px; font-weight: 700; line-height: 1.45; color: #f1f5f9; }
    .cover-sub { font-size: 15px; color: #94a3b8; margin-top: 10px; }
    .cover-meta { display: flex; flex-direction: column; gap: 8px; padding-top: 22px; border-top: 1px solid #2a303a; }
    .cover-meta strong { font-size: 18px; color: #ffffff; }
    .cover-meta span { font-size: 14px; color: #94a3b8; }
    .cover-right { position: relative; overflow: hidden; background: #0f1115; }
    .cover-right img { width: 100%; height: 100%; object-fit: cover; display: block; }

    /* Divider */
    .divider-slide { background: #f2f1ed; }
    .divider-body { flex: 1; display: grid; grid-template-columns: 560px 1fr; align-items: center; overflow: hidden; }
    .divider-left { padding: 48px 54px; }
    .div-kicker { font-size: 15px; color: #64748b; margin-bottom: 24px; }
    .div-question { font-size: 38px; font-weight: 800; line-height: 1.32; color: #111827; margin: 0 0 38px; letter-spacing: -0.8px; }
    .div-bullets { list-style: none; padding: 0; margin: 0; display: grid; gap: 16px; }
    .div-bullets li { font-size: 18px; color: #1f2937; display: flex; align-items: center; gap: 12px; font-weight: 500; }
    .div-bullets .sq { width: 7px; height: 7px; background: #2563eb; display: inline-block; flex-shrink: 0; }
    .divider-right { height: 100%; overflow: hidden; display: flex; align-items: center; justify-content: center; }
    .divider-right img { width: 100%; height: 100%; object-fit: cover; display: block; }
    .bottom-nav { background: #181c22; flex-shrink: 0; }
    .bnav-grid { display: grid; grid-template-columns: repeat(7, 1fr); gap: 16px; padding: 14px 54px 8px; }
    .bnav-item { font-size: 13px; color: #94a3b8; display: flex; flex-direction: column; gap: 8px; }
    .bnav-item .bnav-bar { height: 2px; background: #475569; }
    .bnav-item.active { color: #ffffff; font-weight: 700; }
    .bnav-item.active .bnav-bar { background: #a3e635; height: 3px; }

    /* Content Main */
    .slide-main { flex: 1; padding: 26px 54px 18px; display: flex; flex-direction: column; }
    .lead { margin: 0 0 18px; font-size: 17px; color: #334155; }
    .sec-label { font-size: 16px; font-weight: 800; color: #0f172a; margin-bottom: 10px; }
    .footnote { margin-top: auto; padding-top: 12px; font-size: 13px; color: #64748b; }

    /* TOC */
    .toc-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 56px; margin-top: 10px; }
    .toc-right-col { border-left: 1px solid #e2e8f0; padding-left: 44px; }
    .toc-head { font-size: 17px; font-weight: 800; color: #0f172a; padding-bottom: 12px; border-bottom: 2px solid #cbd5e1; margin-bottom: 6px; }
    .toc-head.blue { color: #1d4ed8; border-bottom-color: #3b82f6; }
    .toc-row { display: grid; grid-template-columns: 52px 1fr 48px; align-items: center; padding: 15px 4px; border-bottom: 1px solid #e5e7eb; font-size: 18px; }
    .toc-row.is-bold .toc-t { font-weight: 800; }
    .toc-n { font-weight: 700; color: #64748b; }
    .toc-n.blue { color: #2563eb; }
    .toc-p { text-align: right; color: #64748b; font-variant-numeric: tabular-nums; }

    /* Standard Table */
    .std-table { width: 100%; border-collapse: collapse; font-size: 15px; border: 1px solid #cbd5e1; }
    .std-table th { background: #f8fafc; color: #0f172a; font-weight: 800; text-align: left; padding: 13px 16px; border-bottom: 1px solid #cbd5e1; }
    .std-table td { padding: 14px 16px; border-bottom: 1px solid #e2e8f0; vertical-align: top; line-height: 1.5; color: #1e293b; }
    .std-table td.col-key { font-weight: 800; color: #0f172a; }

    /* 3-Col Architecture */
    .arch-3col { display: grid; grid-template-columns: 270px 76px 1fr 84px 370px; align-items: stretch; gap: 0; margin-top: 10px; flex: 1; max-height: 460px; }
    .arch-box { border: 1px solid #cbd5e1; border-radius: 6px; padding: 18px; background: #f8fafc; display: flex; flex-direction: column; gap: 10px; }
    .arch-box.is-blue { border-color: #3b82f6; background: #f0f7ff; }
    .arch-box.is-dark { background: #1e232b; border-color: #1e232b; color: #f8fafc; }
    .arch-title { font-size: 17px; font-weight: 800; }
    .arch-badge { display: inline-block; font-size: 11px; font-weight: 800; padding: 4px 8px; border-radius: 4px; width: fit-content; }
    .arch-badge.red { background: #fee2e2; color: #b91c1c; }
    .arch-badge.green { background: #dcfce7; color: #166534; }
    .arch-desc { margin: 0; font-size: 13.5px; line-height: 1.55; }
    .arch-kv { margin-top: auto; display: flex; flex-direction: column; gap: 4px; font-size: 12px; color: #475569; font-family: Consolas, monospace; }
    .arch-subbox { background: #ffffff; border: 1px solid #bfdbfe; border-radius: 5px; padding: 12px 14px; display: flex; flex-direction: column; gap: 5px; font-size: 13px; color: #1e293b; }
    .arch-subbox.is-amber { border-color: #fcd34d; background: #fffbeb; }
    .tag-green { display: inline-block; margin-top: 4px; padding: 3px 8px; background: #dcfce7; color: #166534; border-radius: 4px; font-size: 12px; font-weight: 700; width: fit-content; }
    .arch-arrow { display: flex; flex-direction: column; align-items: center; justify-content: center; color: #2563eb; font-size: 22px; font-weight: 800; text-align: center; }
    .arch-arrow span { font-size: 11px; color: #475569; font-weight: 600; margin-top: 4px; line-height: 1.3; }

    /* Topology Page 11 */
    .topo-wrap { display: flex; flex-direction: column; gap: 14px; margin-top: 8px; }
    .topo-row { display: grid; grid-template-columns: 1fr 78px 1.25fr 78px 1fr; align-items: stretch; }
    .t-node { border: 1px solid #cbd5e1; border-radius: 6px; overflow: hidden; background: #ffffff; }
    .t-head { padding: 9px 14px; font-size: 14px; font-weight: 800; color: #ffffff; background: #334155; }
    .t-prod .t-head { background: #1d4ed8; }
    .t-trap .t-head { background: #b45309; }
    .t-siem .t-head { background: #0f766e; }
    .t-console .t-head { background: #1e232b; }
    .t-body { padding: 12px 14px; font-size: 13px; line-height: 1.55; color: #1e293b; }
    .t-link { display: flex; align-items: center; justify-content: center; color: #2563eb; font-weight: 800; font-size: 12px; }
    .topo-vlink { text-align: center; padding: 8px; background: #eff6ff; border: 1px dashed #3b82f6; border-radius: 5px; color: #1d4ed8; font-size: 13px; font-weight: 700; }

    /* Signature 2-Column Evidence Slide */
    .req-tag { font-size: 13px; color: #64748b; margin: -10px 0 12px; }
    .ev-grid { display: grid; grid-template-columns: 1fr 34px 485px; align-items: start; flex: 1; }
    .ev-subhead { display: flex; align-items: center; gap: 8px; font-size: 15px; font-weight: 800; color: #0f172a; margin-bottom: 10px; }
    .pill-num { display: inline-flex; align-items: center; justify-content: center; width: 24px; height: 22px; background: #1e232b; color: #ffffff; font-size: 12px; font-weight: 800; border-radius: 2px; }
    .ev-boxes { display: flex; flex-direction: column; gap: 12px; }
    .ev-box { border: 1.5px solid #3b82f6; background: #ffffff; padding: 8px; }
    .ev-box.img-box { padding: 4px; background: #f8fafc; }
    .ev-box.img-box.is-dark { background: #0b1120; }
    .ev-box.img-box img { width: 100%; height: 222px; object-fit: cover; object-position: top; display: block; }
    .ev-box.img-box.crop-bottom img { object-position: bottom; }
    .term {
      margin: 0; padding: 12px 14px; background: #1f0a1d; color: #f8fafc;
      font-family: Consolas, "Courier New", monospace; font-size: 12.2px; line-height: 1.52;
      white-space: pre-wrap; overflow: hidden;
    }
    .ev-connector { display: flex; align-items: center; justify-content: center; margin-top: 90px; }
    .conn-dot { width: 7px; height: 7px; border-radius: 50%; display: inline-block; }
    .conn-dot.blue { background: #2563eb; }
    .conn-dot.lime { background: #a3e635; }
    .conn-line { flex: 1; height: 2px; background: #3b82f6; }
    .kv-table { width: 100%; border-collapse: collapse; font-size: 13.5px; border: 1.5px solid #3b82f6; }
    .kv-table th { background: #1e232b; color: #ffffff; text-align: left; padding: 10px 13px; font-weight: 700; }
    .kv-table td { padding: 10px 13px; border-bottom: 1px solid #e2e8f0; vertical-align: top; line-height: 1.48; }
    .kv-table td.kv-k { width: 110px; font-weight: 800; color: #0f172a; background: #f8fafc; }
    .kv-table td.kv-v { color: #1e293b; }
    """

    return f"""<!DOCTYPE html>
<html lang="ko">
<head>
<meta charset="utf-8" />
<title>Aegis SOC 보안 관제 · 클라우드 실운영 포트폴리오 / 김범희</title>
<style>{css}</style>
</head>
<body>
{''.join(slides)}
</body>
</html>"""


def main() -> int:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    OUT_HTML.write_text(build_html(), encoding="utf-8")
    cmd = [
        str(CHROME),
        "--headless=new",
        "--disable-gpu",
        "--no-pdf-header-footer",
        f"--print-to-pdf={OUT_PDF}",
        OUT_HTML.as_uri(),
    ]
    res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False, timeout=90)
    if res.returncode != 0 or not OUT_PDF.exists():
        print("PDF_BUILD_FAILED", res.returncode, res.stderr.decode("utf-8", errors="ignore"))
        return 1
    print(f"PDF_BUILT_OK: {OUT_PDF} ({OUT_PDF.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
