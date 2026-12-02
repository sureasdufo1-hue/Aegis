# Aegis Cloud Honeypot Sensor Pack (Cowrie + Gingerbread Web Decoy)

집 네트워크(홈 공유기)를 외부에 절대 노출하지 않고, **물리적으로 100% 격리된 클라우드 소형 VPS**(Oracle Free Tier, AWS Lightsail, Vultr 등)에서 실제 야생(In-the-Wild) 공격자 IP·계정·명령어를 수집해 로컬 Aegis SOC의 **진저브레드 Watchlist & 방화벽 EDL 피드**로 단방향(Pull) 연동하기 위한 배포 팩입니다.

## 1. VPS 배포 절차 (Ubuntu 22.04 / 24.04)

1. **관리용 SSH 포트 분리 (필수):** 실제 VPS 관리용 SSH를 `22222` 등으로 옮기고 키 인증만 허용합니다.
2. **방화벽 아웃바운드 차단 적용:** 허니팟이 봇넷 경유지로 악용되지 않도록 `ufw_honeypot_lockdown.sh`로 아웃바운드를 기본 거부합니다.
   ```bash
   sudo ADMIN_IP="<내-공인-IP>" ADMIN_SSH_PORT="22222" bash ufw_honeypot_lockdown.sh
   ```
3. **허니팟 컨테이너 기동:**
   ```bash
   mkdir -p logs/cowrie logs/nginx downloads/cowrie
   docker compose up -d
   ```
   *(선택) 포트 22 유입을 Cowrie(2222)로 리다이렉트하려면 `nft`/`iptables` PREROUTING 1줄만 추가합니다.*

## 2. 로컬 Aegis SOC 단방향 수집(Pull) 연동

로컬 호스트에서 **읽기 전용 SSH 계정**으로 VPS의 `cowrie.json` 마지막 구간만 단방향으로 읽어와 위협 점수화 → 보호/사설 IP 제외 → `runtime/deception_watchlist.json` 및 `/api/console/deception-feed.txt` EDL 피드에 자동 반영합니다.

```bash
# 로컬 테스트 (샘플 cowrie.json 파일)
python scripts/pull_cloud_honeypot.py --source-file path/to/cowrie.json --once

# 클라우드 VPS 단방향 Pull 연동 (읽기 전용)
python scripts/pull_cloud_honeypot.py --ssh-vps readonly@<VPS_IP> --ssh-port 22222 --remote-path /opt/aegis-honeypot/logs/cowrie/cowrie.json --once
```
