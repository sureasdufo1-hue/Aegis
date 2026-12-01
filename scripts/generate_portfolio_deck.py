#!/usr/bin/env python3
"""Generate executive 10-slide Aegis SOC Portfolio Pitch Deck (.pptx).

Uses real verified metrics, 4 Retina screenshots from docs/images/, and
structured dark/light sandwich styling (16:9 widescreen, Malgun Gothic).
"""
from __future__ import annotations

from pathlib import Path
from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import PP_ALIGN
from pptx.util import Inches, Pt

ROOT = Path(__file__).resolve().parents[1]
IMG_DIR = ROOT / "docs" / "images"
OUT_PATH = ROOT / "docs" / "portfolio" / "Aegis_SOC_Portfolio_Deck.pptx"

# Palette: Deep Slate Navy (dark slides) + Crisp Off-White (content) + Cobalt & Emerald accents
NAVY = RGBColor(0x0F, 0x17, 0x2A)
NAVY_CARD = RGBColor(0x1E, 0x29, 0x3B)
BG_LIGHT = RGBColor(0xF8, 0xFA, 0xFC)
WHITE = RGBColor(0xFF, 0xFF, 0xFF)
TEXT_DARK = RGBColor(0x0F, 0x17, 0x2A)
TEXT_MUTED = RGBColor(0x47, 0x55, 0x69)
TEXT_LIGHT = RGBColor(0xE2, 0xE8, 0xF0)
BORDER = RGBColor(0xCB, 0xD5, 0xE1)
COBALT = RGBColor(0x25, 0x63, 0xEB)
COBALT_SOFT = RGBColor(0xEF, 0xF6, 0xFF)
EMERALD = RGBColor(0x15, 0x80, 0x3D)
EMERALD_SOFT = RGBColor(0xDC, 0xFC, 0xE7)
AMBER = RGBColor(0xB4, 0x53, 0x09)
FONT = "Malgun Gothic"


def set_bg(slide, color: RGBColor) -> None:
    bg = slide.background
    fill = bg.fill
    fill.solid()
    fill.fore_color.rgb = color


def add_box(slide, x, y, w, h, *, fill=WHITE, border=BORDER, radius=True):
    shape_type = MSO_SHAPE.ROUNDED_RECTANGLE if radius else MSO_SHAPE.RECTANGLE
    shp = slide.shapes.add_shape(shape_type, Inches(x), Inches(y), Inches(w), Inches(h))
    if radius:
        shp.adjustments[0] = 0.06
    shp.fill.solid()
    shp.fill.fore_color.rgb = fill
    if border is not None:
        shp.line.color.rgb = border
        shp.line.width = Pt(1)
    else:
        shp.line.fill.background()
    return shp


def add_text(slide, x, y, w, h, text, *, size=14, bold=False, color=TEXT_DARK, align=PP_ALIGN.LEFT):
    tb = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    tf = tb.text_frame
    tf.word_wrap = True
    tf.margin_left = tf.margin_right = tf.margin_top = tf.margin_bottom = Pt(2)
    p = tf.paragraphs[0]
    p.alignment = align
    run = p.add_run()
    run.text = text
    run.font.name = FONT
    run.font.size = Pt(size)
    run.font.bold = bold
    run.font.color.rgb = color
    return tb


def add_bullets(slide, x, y, w, h, items: list[tuple[str, str]], *, size=13, color=TEXT_DARK):
    tb = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    tf = tb.text_frame
    tf.word_wrap = True
    tf.margin_left = tf.margin_right = tf.margin_top = tf.margin_bottom = Pt(2)
    for idx, (head, body) in enumerate(items):
        p = tf.paragraphs[0] if idx == 0 else tf.add_paragraph()
        p.space_after = Pt(8)
        r1 = p.add_run()
        r1.text = f"▪ {head}: " if head else "▪ "
        r1.font.name = FONT
        r1.font.size = Pt(size)
        r1.font.bold = True
        r1.font.color.rgb = COBALT if color == TEXT_DARK else WHITE
        r2 = p.add_run()
        r2.text = body
        r2.font.name = FONT
        r2.font.size = Pt(size)
        r2.font.color.rgb = color
    return tb


def add_header(slide, section: str, title: str, page_num: int) -> None:
    set_bg(slide, BG_LIGHT)
    add_text(slide, 0.7, 0.38, 8.0, 0.3, section, size=11, bold=True, color=COBALT)
    add_text(slide, 0.7, 0.66, 11.5, 0.55, title, size=24, bold=True, color=TEXT_DARK)
    add_text(slide, 0.7, 7.05, 8.0, 0.3, "Aegis SOC Detection & Monitoring Lab · Portfolio Presentation", size=9, color=TEXT_MUTED)
    add_text(slide, 11.8, 7.05, 0.8, 0.3, f"{page_num} / 10", size=9, bold=True, color=TEXT_MUTED, align=PP_ALIGN.RIGHT)


def add_notes(slide, text: str) -> None:
    slide.notes_slide.notes_text_frame.text = text


def build_deck() -> Path:
    prs = Presentation()
    prs.slide_width = Inches(13.333)
    prs.slide_height = Inches(7.5)
    blank = prs.slide_layouts[6]

    # Slide 1: Cover (Dark Navy)
    s1 = prs.slides.add_slide(blank)
    set_bg(s1, NAVY)
    add_text(s1, 0.9, 1.1, 10.0, 0.4, "END-TO-END SECURITY OPERATIONS & CTEM PLATFORM", size=12, bold=True, color=RGBColor(0x60, 0xA5, 0xFA))
    add_text(s1, 0.9, 1.65, 11.5, 1.3, "Aegis SOC Detection &\nMonitoring Lab", size=44, bold=True, color=WHITE)
    add_text(
        s1, 0.9, 3.3, 10.5, 0.9,
        "4VM 실측 네트워크 · Dual-IDS(Suricata 8 / Snort 3) · Wazuh 4.14.7 · ELK 8.19.20\n"
        "자율 기만 방어(Fast/Slow-Path) · AI 보안 게이트웨이(DLP · Canary · HITL) · CTEM 자가 보안 감사",
        size=16, color=TEXT_LIGHT,
    )
    kpis = [
        ("47.83 ms", "Fast-Path 기만 차단"),
        ("0 건", "AI 카나리아 원문 유출"),
        ("100%", "CTEM 감사 커버리지 (8/8)"),
        ("320+", "자동화 회귀 테스트"),
    ]
    for i, (val, lbl) in enumerate(kpis):
        x = 0.9 + i * 2.95
        add_box(s1, x, 4.75, 2.7, 1.35, fill=NAVY_CARD, border=RGBColor(0x33, 0x41, 0x55))
        add_text(s1, x + 0.2, 4.95, 2.3, 0.55, val, size=26, bold=True, color=WHITE)
        add_text(s1, x + 0.2, 5.55, 2.3, 0.35, lbl, size=12, color=RGBColor(0x94, 0xA3, 0xB8))
    add_text(s1, 0.9, 6.75, 11.0, 0.35, "2026.12 · MITRE ATT&CK 19.2 · Qwen2.5 7B (Ollama 0.33.3)", size=11, color=RGBColor(0x94, 0xA3, 0xB8))
    add_notes(s1, "4VM 실측 환경에서 탐지부터 자율 차단, AI 보안 게이트웨이, 자가 보안 감사까지 직접 구현·검증한 Aegis SOC 포트폴리오입니다.")

    # Slide 2: Problem & Design Principles
    s2 = prs.slides.add_slide(blank)
    add_header(s2, "01 · 배경 및 설계 철학", "기존 개인 SOC 랩의 한계를 넘어 '증거 기반 자율 방어'로", 2)
    cols = [
        ("기존 랩의 3가지 한계", [
            ("합성 데모 중심", "실제 패킷·로그 없이 가짜 수치로 대시보드만 구성"),
            ("AI 환각·지연 리스크", "로컬 LLM을 차단 경로에 직결해 오차단·지연 유발"),
            ("자가 보안 검증 부재", "관제 시스템 자체의 취약점·권한 경계 검증 누락"),
        ]),
        ("Aegis SOC 3대 설계 원칙", [
            ("No Unverified Claims", "SHA-256 원문·PCAP·Wazuh ID 근거 없으면 NOT VERIFIED 정직 표기"),
            ("Deterministic First, AI Second", "차단은 Fast-Path(ms 결정론), 분석은 Slow-Path(비동기 AI)로 완전 분리"),
            ("Fail-Closed & Self-Audit", "보호 자산 화이트리스트, SafeWriteBoundary, 6단계 자가 감사(CTEM) 내재화"),
        ]),
    ]
    for i, (title, items) in enumerate(cols):
        x = 0.7 + i * 6.05
        add_box(s2, x, 1.5, 5.85, 5.1, fill=WHITE, border=BORDER)
        add_text(s2, x + 0.3, 1.75, 5.2, 0.45, title, size=17, bold=True, color=COBALT if i == 1 else TEXT_DARK)
        add_bullets(s2, x + 0.3, 2.35, 5.25, 4.0, items, size=13)
    add_notes(s2, "합성 데모가 아닌 실측 근거 원칙, Fast/Slow-Path 분리, 그리고 관제 시스템 자체에 대한 6단계 보안 감사 철학을 설명합니다.")

    # Slide 3: Architecture
    s3 = prs.slides.add_slide(blank)
    add_header(s3, "02 · 전체 아키텍처", "4VM 격리망 · Dual-IDS · SIEM/ELK · 자율 방어 · CTEM 통합 파이프라인", 3)
    layers = [
        ("1. 4VM 격리 네트워크", "soc-attacker (10.77.20.20)\n→ soc-gateway (nftables)\n→ soc-victim (10.77.30.20)\n   Web + Decoy + TCP 3000\n→ soc-sensor (Suricata 8 / Snort 3)"),
        ("2. 수집 · SIEM · ELK", "Wazuh 4.14.7 Manager\n+ Indexer (TLS 1.3)\n→ Logstash 8.19.20\n→ Elasticsearch 8.19.20\n→ Kibana 자동 갱신"),
        ("3. 자율 방어 · AI 게이트웨이", "Fast-Path (47.83ms)\n  nftables 커널 TTL 차단\nSlow-Path Async Worker\n  Qwen2.5 7B + Fallback\nAI Gateway (DLP·Canary·HITL)"),
        ("4. 관제 콘솔 · CTEM", "VisionOS Sky Glass UI\n(127.0.0.1:8878)\nSafeWriteBoundary\nTrustedHostMiddleware\nsecurity-audit 3-State 보고서"),
    ]
    for i, (head, desc) in enumerate(layers):
        x = 0.7 + i * 3.03
        add_box(s3, x, 1.65, 2.83, 3.6, fill=WHITE, border=COBALT if i >= 2 else BORDER)
        add_text(s3, x + 0.2, 1.85, 2.45, 0.45, head, size=14, bold=True, color=COBALT)
        add_text(s3, x + 0.2, 2.4, 2.45, 2.65, desc, size=12, color=TEXT_DARK)
    add_box(s3, 0.7, 5.55, 11.93, 1.15, fill=COBALT_SOFT, border=RGBColor(0xBF, 0xDB, 0xFE))
    add_text(
        s3, 1.0, 5.75, 11.3, 0.75,
        "핵심 차별점: 모든 탐지·차단·AI 브리핑·자가 감사 결과가 단일 루프백 콘솔(127.0.0.1:8878)에서 SHA-256 원문 근거와 함께 추적됩니다.",
        size=13, bold=True, color=TEXT_DARK,
    )
    add_notes(s3, "4계층 파이프라인 전체 흐름과 각 컴포넌트 간 격리 및 연동 구조를 설명합니다.")

    # Slide 4: Deception & Fast/Slow-Path
    s4 = prs.slides.add_slide(blank)
    add_header(s4, "03 · 자율 기만 방어 (Track A)", "Zero-FP 기만 함정 → 47.83ms Fast-Path 차단 + Slow-Path 비동기 AI 브리핑", 4)
    add_box(s4, 0.7, 1.5, 5.75, 5.15, fill=WHITE, border=BORDER)
    add_text(s4, 1.0, 1.75, 5.1, 0.4, "기만 센서 & 탐지 규칙 (4VM 실측)", size=16, bold=True, color=COBALT)
    add_bullets(s4, 1.0, 2.25, 5.15, 4.1, [
        ("웹 미끼 (Gingerbread)", "/backup/.env.prod, /api/v1/internal-keys 접근 시 SID 9031001–9031004 / Wazuh 100140–100142"),
        ("비웹 미끼 (TCP 3000 Honey-Port)", "가짜 SSH 배너 소켓 데몬 접근 즉시 SID 9031005 / Wazuh 100143 확정"),
        ("안전 경계 (Bounded Auto-Defense)", "일반 IDS 경보는 2인 승인(HITL) 유지, Zero-FP 기만 경보만 격리 테이블(inet aegis_deception)에 커널 TTL 차단"),
        ("자동 자가 복구", "15초 TTL 만료 후 커널 자동 해제 및 200 OK 복구 실측 완료"),
    ], size=12.5)
    add_box(s4, 6.75, 1.5, 5.88, 2.4, fill=EMERALD_SOFT, border=RGBColor(0x86, 0xEF, 0xAC))
    add_text(s4, 7.05, 1.72, 5.3, 0.4, "Fast-Path 실측 성과 (EV-HONEYPORT-DUALPATH)", size=15, bold=True, color=EMERALD)
    add_text(s4, 7.05, 2.22, 5.3, 1.45, "• 100143 감지 → nftables 차단 완료: 47.83 ms\n• 100142 차단 시 공격자 패킷 3개 드롭 확인\n• 보호 자산 화이트리스트(10.77.10.0/24, victim .30.20) 강제 제외", size=12.5, color=TEXT_DARK)
    add_box(s4, 6.75, 4.15, 5.88, 2.5, fill=WHITE, border=BORDER)
    add_text(s4, 7.05, 4.38, 5.3, 0.4, "Slow-Path 비동기 AI 브리핑", size=15, bold=True, color=COBALT)
    add_text(s4, 7.05, 4.88, 5.3, 1.6, "• Fast-Path 반환 후 백그라운드 큐(queue.Queue)에서 비동기 실행\n• MITRE ATT&CK 19.2(T1552.001, T1078, T1046) 자동 매핑\n• Ollama 오프라인 시 결정론적 Fallback 요약 생성 → 가용성 100%", size=12.5, color=TEXT_DARK)
    add_notes(s4, "오탐 없는 기만 경보만 밀리초 단위 자동 차단하고 AI 분석은 비동기로 분리한 실측 결과를 설명합니다.")

    # Slide 5: AI Security Gateway & Prompt Canary
    s5 = prs.slides.add_slide(blank)
    add_header(s5, "04 · AI 보안 게이트웨이 (Track B)", "TLS 1.3 <50ms DLP · 사전 RAG ACL · Base64 카나리아 차단 · HITL 2-Key", 5)
    cards = [
        ("DLP & Secret 차단", "36.68 ~ 41.98 ms", "PII 200 MASK 마스킹,\nSecret 403 DLP_SECRET_BLOCKED,\n원문 메모리만 AES-GCM 일회성 복원"),
        ("JWT → RAG 사전 ACL", "유출 0 건", "HS256 엄격 8-클레임 검증 후\n허용된 tenant/role 문서만 로드,\n비인가 문서는 인덱싱·스코어링 원천 차단"),
        ("AI Prompt Canary", "403 차단 (유출 0건)", "요청별 고유 카나리아 주입,\nNFKC·URL·Base64·Hex 다중 디코딩 검사로\n인코딩 우회 유출도 출력 직전 403 차단"),
        ("HITL Dual-Control", "자가승인 403 / 재사용 409", "요청자·승인자 분리 HMAC-SHA256 서명,\n일회성 Nonce + 15분 만료,\n인증 실패 시 Fail-Closed 거부"),
    ]
    for i, (t, stat, desc) in enumerate(cards):
        col = i % 2
        row = i // 2
        x = 0.7 + col * 6.05
        y = 1.55 + row * 2.65
        add_box(s5, x, y, 5.85, 2.4, fill=WHITE, border=BORDER)
        add_text(s5, x + 0.28, y + 0.22, 3.2, 0.38, t, size=15, bold=True, color=TEXT_DARK)
        add_text(s5, x + 3.4, y + 0.22, 2.2, 0.38, stat, size=14, bold=True, color=COBALT, align=PP_ALIGN.RIGHT)
        add_text(s5, x + 0.28, y + 0.78, 5.3, 1.4, desc, size=12.5, color=TEXT_MUTED)
    add_notes(s5, "AI 보안 게이트웨이의 4대 핵심 통제(DLP, RAG ACL, Prompt Canary, HITL 2-Key)와 E2E 실측 수치를 설명합니다.")

    # Slide 6: CTEM Self-Audit (security-audit run-1 -> run-2)
    s6 = prs.slides.add_slide(blank)
    add_header(s6, "05 · CTEM 자가 보안 감사", "Cloudflare security-audit 6단계 정식 감사: run-1 발견 → 패치 → run-2 100% 해소", 6)
    rows = [
        ("Fingerprint", "발견 내용 (run-1)", "조치 및 회귀 검증 (run-2)"),
        ("policy/protected-assets-cidr-ipv6-bypass", "CIDR(/32, /24, /128) 및 비정규 IPv6(0::1)가 보호 자산 화이트리스트 우회", "정규화 ipaddress 객체·포함 검사 적용 + 11개 회귀 테스트 (해소)"),
        ("dashboard/websocket-cswsh-unbounded-channels", "WebSocket Origin 미검증(CSWSH) 및 임의 채널 키 메모리 누적", "핸드셰이크 전 Origin/Host/고정 채널 화이트리스트 검증 (해소)"),
        ("dashboard/missing-trusted-host-and-read-guard", "TrustedHostMiddleware 누락 및 /docs · /openapi.json 노출", "TrustedHostMiddleware 적용 + OpenAPI 비활성화 (해소)"),
        ("dashboard/printable-html-report-unescaped-no-csp", "템플릿 HTML 이스케이프 누락 후보", "독립 검증으로 도달 불가(503) 확인 → 오탐 기각(REJECTED) + CSP 보강"),
    ]
    tbl_shape = s6.shapes.add_table(len(rows), 3, Inches(0.7), Inches(1.55), Inches(11.93), Inches(4.5))
    tbl = tbl_shape.table
    tbl.columns[0].width = Inches(3.8)
    tbl.columns[1].width = Inches(4.13)
    tbl.columns[2].width = Inches(4.0)
    for r_idx, row in enumerate(rows):
        for c_idx, val in enumerate(row):
            cell = tbl.cell(r_idx, c_idx)
            cell.fill.solid()
            cell.fill.fore_color.rgb = NAVY if r_idx == 0 else (WHITE if r_idx % 2 == 1 else BG_LIGHT)
            p = cell.text_frame.paragraphs[0]
            run = p.add_run()
            run.text = val
            run.font.name = FONT
            run.font.size = Pt(11 if r_idx > 0 else 12)
            run.font.bold = (r_idx == 0 or c_idx == 0)
            run.font.color.rgb = WHITE if r_idx == 0 else TEXT_DARK
    add_text(s6, 0.7, 6.25, 11.9, 0.5, "결과: 8/8 커버리지 유닛 100% covered · 3건 전원 패치(commit 255ef4a) · 90개 회귀 테스트 통과 · 대시보드 CTEM 허브 실시간 연동", size=12.5, bold=True, color=EMERALD)
    add_notes(s6, "직접 만든 SOC 코드에 6단계 정식 보안 감사를 적용해 진짜 취약점 3건을 고치고 오탐 1건은 독립 검증으로 기각한 과정을 강조합니다.")

    # Slide 7: Live UI Showcase 1 (Dashboard)
    s7 = prs.slides.add_slide(blank)
    add_header(s7, "06 · 관제 화면 실증 (1/2)", "VisionOS Sky Glass 통합 관제 대시보드", 7)
    img1 = IMG_DIR / "01_soc_dashboard_overview.png"
    if img1.exists():
        s7.shapes.add_picture(str(img1), Inches(0.7), Inches(1.45), width=Inches(8.5))
    add_box(s7, 9.4, 1.45, 3.23, 5.25, fill=WHITE, border=BORDER)
    add_text(s7, 9.65, 1.7, 2.75, 0.4, "화면 핵심 특징", size=15, bold=True, color=COBALT)
    add_bullets(s7, 9.65, 2.2, 2.75, 4.3, [
        ("직관적 한국어 UX", "AI 문체를 배제하고 관제 담당자가 즉시 판단 가능한 표현으로 통일"),
        ("기만 · 카나리아 허브", "웹 미끼 3곳, TCP 3000 포트, AI 카나리아 유출 0건 상태를 한눈에 표시"),
        ("보안 프론트엔드", "innerHTML / eval 0건, 엄격한 CONSOLE_CSP 헤더 적용"),
    ], size=12)
    add_notes(s7, "실제 localhost:8878에서 캡처한 VisionOS Sky Glass 대시보드 화면입니다.")

    # Slide 8: Live UI Showcase 2 (CTEM Intelligence & 3-State Report)
    s8 = prs.slides.add_slide(blank)
    add_header(s8, "07 · 관제 화면 실증 (2/2)", "보안 인텔리전스(CTEM) 메인 허브 & 3-State 공식 HTML 보고서", 8)
    img2 = IMG_DIR / "02_ctem_security_intelligence.png"
    img3 = IMG_DIR / "03_security_audit_3state_report.png"
    if img2.exists():
        s8.shapes.add_picture(str(img2), Inches(0.7), Inches(1.5), width=Inches(6.4))
    if img3.exists():
        s8.shapes.add_picture(str(img3), Inches(7.35), Inches(1.5), width=Inches(5.28))
    add_text(s8, 0.7, 6.45, 11.9, 0.4, "좌: 인텔리전스 탭의 run-1→run-2 회차 비교 및 커버리지 원장   |   우: 원클릭 발행되는 3-State 공식 HTML 보고서 (전 필드 html.escape + CSP)", size=11.5, color=TEXT_MUTED)
    add_notes(s8, "보안 인텔리전스 탭 최상단에 통합된 CTEM 자가 보안 감사 허브와 공식 3-State HTML 보고서 화면입니다.")

    # Slide 9: Troubleshooting Highlights
    s9 = prs.slides.add_slide(blank)
    add_header(s9, "08 · 핵심 트러블슈팅 4선", "실제 운영·감사 과정에서 부딪힌 문제와 엔지니어링 해결", 9)
    trbs = [
        ("01. 로컬 LLM 7B 지연·환각 한계", "차단 경로에서 LLM을 제거하고 Fast-Path(47.83ms 결정론적 nftables)와 Slow-Path(비동기 AI + Fallback)로 아키텍처 분리"),
        ("02. Wazuh JSON 동적 필드 상관 오류", "<same_source_ip /> 태그 미작동 원인을 분석해 <same_field>src_ip</same_field>로 교정 후 4VM 실측 통과"),
        ("03. 보호 자산 화이트리스트 우회 발견", "자가 감사 run-1에서 /32·IPv6 우회 결함을 찾아 정규화 객체 검사로 패치하고, XSS 오탐은 독립 검증으로 기각"),
        ("04. 수집 로그 409 락 충돌 해소", "프론트엔드 위젯 중복 호출로 발생한 COLLECTION_LOG_READ_BUSY(409)를 단일 상태 동기화 구조로 해결"),
    ]
    for i, (t, body) in enumerate(trbs):
        col = i % 2
        row = i // 2
        x = 0.7 + col * 6.05
        y = 1.55 + row * 2.6
        add_box(s9, x, y, 5.85, 2.35, fill=WHITE, border=BORDER)
        add_text(s9, x + 0.28, y + 0.22, 5.3, 0.42, t, size=15, bold=True, color=COBALT)
        add_text(s9, x + 0.28, y + 0.78, 5.3, 1.35, body, size=12.5, color=TEXT_DARK)
    add_notes(s9, "면접에서 가장 깊이 질문받는 실전 트러블슈팅 4가지 사례입니다.")

    # Slide 10: Closing (Dark Navy)
    s10 = prs.slides.add_slide(blank)
    set_bg(s10, NAVY)
    add_text(s10, 0.9, 1.4, 11.0, 0.4, "SUMMARY & DEMO", size=12, bold=True, color=RGBColor(0x60, 0xA5, 0xFA))
    add_text(s10, 0.9, 1.95, 11.5, 1.1, "탐지에서 자율 차단, AI 보안, 자가 감사까지\n증거로 증명하는 보안 엔지니어링", size=34, bold=True, color=WHITE)
    add_box(s10, 0.9, 3.65, 11.5, 1.85, fill=NAVY_CARD, border=RGBColor(0x33, 0x41, 0x55))
    add_text(
        s10, 1.2, 3.9, 10.9, 1.4,
        "원클릭 로컬 데모 실행 (VM/Docker 불필요)\n"
        "  $ pip install -r requirements.txt\n"
        "  $ python scripts/run_demo_console.py   →   http://127.0.0.1:8878/",
        size=15, color=TEXT_LIGHT,
    )
    add_text(s10, 0.9, 6.2, 11.5, 0.5, "GitHub: Suricata-Snort-SOC-Lab  ·  Tests: 320+ pytest  ·  Audit: security-audit run-1 → run-2 (100% covered)", size=12, color=RGBColor(0x94, 0xA3, 0xB8))
    add_notes(s10, "감사합니다. 원클릭 데모 명령으로 바로 시연 가능합니다.")

    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    prs.save(str(OUT_PATH))
    return OUT_PATH


if __name__ == "__main__":
    p = build_deck()
    print("Generated PPTX:", p, "bytes=", p.stat().st_size)
