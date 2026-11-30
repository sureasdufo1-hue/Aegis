"""Explicit, bounded Docker reads for collection visibility, never alert admission.

Only a trusted local launcher selects the Docker executable. Every read invokes
the same fixed commands, returns selected metadata, and keeps failures distinct
from an empty source. No cache, background refresh, mutation, or model is used.
"""
from __future__ import annotations

import json
import re
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path

from analyzer.ai.context import WITHHELD_TEXT, bounded_analysis_text
from dashboard.auth_observations import build_authentication_observations
from dashboard.service_observations import build_service_observations

SCOPE = "LOCAL_WAZUH_COLLECTION_LOGS_ONLY"
CONTAINERS = ("soc-wazuh-manager", "soc-wazuh-indexer", "soc-wazuh-dashboard")
IMAGES = dict(zip(CONTAINERS, (f"wazuh/wazuh-{name}:4.14.7" for name in ("manager", "indexer", "dashboard"))))
MAX_STDOUT_BYTES = 128 * 1024
_RAW_DUMP = re.compile(r'''\b(?:full_log|event\.original|payload|packet)\b["']?\s*[:=]|\{\s*["'][^"'\r\n]{1,80}["']\s*:''', re.IGNORECASE)
INSPECT_FORMAT = "|".join("{{json " + field + "}}" for field in (
    ".Name", ".Config.Image", ".State.Running", ".State.Status", ".State.StartedAt"))

# Runs only inside the fixed Manager container. Source paths and output fields
# are constants; no caller input is interpolated into this program.
TAIL_PROGRAM = r'''
import hashlib,json,os,re,stat
sources=[];rows=[];services=[];auths=[];auth_ok=True
AUTH_RULES={"5710":(5,"FAILURE",r"(?i)(?:illegal|invalid) user"),
            "5712":(10,"FAILURE",r"(?i)(?:illegal|invalid) user"),
            "5715":(3,"SUCCESS",r"^Accepted|authenticated\.$"),
            "5716":(5,"FAILURE",r"^Failed|^error: PAM: Authentication"),
            "5720":(10,"FAILURE",r"^Failed|^error: PAM: Authentication"),
            "5760":(5,"FAILURE",r"Failed password|Failed keyboard|authentication error"),
            "5763":(10,"FAILURE",r"Failed password|Failed keyboard|authentication error")}
def user_reference(username):
    if not isinstance(username,str) or not 0<len(username)<=256 or any(ord(c)<32 for c in username):return None
    identity={"source_scope":"MANAGER_SSH_AUTH_METADATA_ONLY","manager_name":"soc-wazuh-manager",
              "agent_id":"002","agent_name":"soc-victim","location":"/var/log/auth.log","decoder":"sshd","username":username}
    return "user-sha256:"+hashlib.sha256(json.dumps(identity,ensure_ascii=False,sort_keys=True,separators=(",",":")).encode()).hexdigest()
def authentication_metadata(value,manager,agent,decoder,data,native_id):
    level,outcome,pattern=AUTH_RULES[value["rule"]["id"]]
    if native_id is None or type(value["rule"].get("level")) is not int or value["rule"]["level"]!=level:raise ValueError()
    original=value.get("full_log")
    if not isinstance(original,str) or not 0<len(original)<=65536:raise ValueError()
    parsed=re.fullmatch(r"[^\r\n]*?\bsshd(?:\[[0-9]+\])?:[ \t]+([^\r\n]*)",original)
    predecoder=value.get("predecoder") or {}
    message=parsed[1] if parsed else original if isinstance(predecoder,dict) and predecoder.get("program_name")=="sshd" and "\n" not in original and "\r" not in original else None
    if message is None or re.search(pattern,message) is None:raise ValueError()
    selected={"manager_name":manager["name"],"manager_alert_id":native_id,"agent_id":agent["id"],"agent_name":agent["name"],
              "agent_ip":agent.get("ip"),"location":"/var/log/auth.log","decoder":decoder["name"],"rule_id":value["rule"]["id"],
              "native_level":level,"auth_outcome":outcome,"user_ref":user_reference(data.get("dstuser")),
              "src_ip":data.get("srcip"),"src_port":data.get("srcport"),"manager_timestamp":value.get("timestamp")}
    for key in ("agent_ip","src_ip"):
        item=selected[key]
        if item is not None and (not isinstance(item,str) or not re.fullmatch(r"[0-9.]{7,15}",item)):raise ValueError()
    port=selected["src_port"]
    if port is not None and (not (type(port) is int or isinstance(port,str) and re.fullmatch(r"[0-9]{1,5}",port)) or not 0<=int(port)<=65535):raise ValueError()
    stamp=selected["manager_timestamp"]
    if not isinstance(stamp,str) or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?(?:Z|[+-][0-9]{2}:?[0-9]{2})",stamp):raise ValueError()
    return selected
def bounded_alert_lines(lines):
    # Keep the latest 20 with at most three recent, fixed-source auth
    # correlations reserved from the same 64KiB. A burst of child/duplicate
    # records must not hide its native correlation from investigation intake.
    correlations=[]
    for index,line in enumerate(lines):
        try:
            value=json.loads(line)
            if (isinstance(value,dict) and value.get("manager",{}).get("name")=="soc-wazuh-manager" and
                value.get("agent",{}).get("id")=="002" and value.get("agent",{}).get("name")=="soc-victim" and
                value.get("location")=="/var/log/auth.log" and value.get("decoder",{}).get("name")=="sshd" and
                value.get("rule",{}).get("id") in {"5712","5720","5763"} and
                type(value.get("rule",{}).get("level")) is int and value["rule"]["level"]==10):correlations.append(index)
        except (ValueError,TypeError,AttributeError,UnicodeError):pass
    reserved=set(correlations[-3:]);selected=set(range(max(0,len(lines)-20),len(lines)))
    for index in sorted(reserved-selected):
        selected.remove(min(selected-reserved));selected.add(index)
    return [lines[index] for index in sorted(selected)]
for channel,path in (("ALERT_METADATA","/var/ossec/logs/alerts/alerts.json"),
                     ("MANAGER_OPERATIONAL","/var/ossec/logs/ossec.log")):
    status="UNAVAILABLE";size=None;selected=[]
    try:
        flags=os.O_RDONLY|getattr(os,"O_NOFOLLOW",0)|getattr(os,"O_NONBLOCK",0)
        with os.fdopen(os.open(path,flags),"rb") as stream:
            info=os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode):raise ValueError()
            start=max(0,info.st_size-65536);stream.seek(start)
            raw=stream.read(min(65536,info.st_size-start));size=len(raw)
        if start:raw=raw.split(b"\n",1)[1] if b"\n" in raw else b""
        lines=raw.split(b"\n")
        if not raw.endswith(b"\n"):lines=lines[:-1]
        lines=[line for line in lines if line.strip()]
        lines=bounded_alert_lines(lines) if channel=="ALERT_METADATA" else lines[-20:]
        status="AVAILABLE" if lines or not size else "UNAVAILABLE"
        for ordinal,line in enumerate(lines):
            try:
                text=line.decode("utf-8","strict")
                if channel=="ALERT_METADATA":
                    value=json.loads(text)
                    if not isinstance(value,dict):raise ValueError()
                    agent=value.get("agent") or {};rule=value.get("rule") or {}
                    if not isinstance(agent,dict) or not isinstance(rule,dict):raise ValueError()
                    row={"timestamp_text":value.get("timestamp"),"agent_id":agent.get("id"),
                         "agent_name":agent.get("name"),"rule_id":rule.get("id"),
                         "rule_level":rule.get("level"),"component":None,"level":None,
                         "message":rule.get("description")}
                    native_id=value.get("id")
                    row["manager_alert_id"]=native_id if isinstance(native_id,str) and re.fullmatch(r"[0-9]{1,20}\.[0-9]{1,20}",native_id) else None
                    manager=value.get("manager") or {};decoder=value.get("decoder") or {}
                    data=value.get("data") or {}
                    if (isinstance(manager,dict) and isinstance(decoder,dict) and isinstance(data,dict) and
                        manager.get("name")=="soc-wazuh-manager" and agent.get("id")=="002" and
                        agent.get("name")=="soc-victim" and value.get("location") in ("/var/log/auth.log","journald") and decoder.get("name")=="sshd"):
                        # Even a rule description may interpolate an account. Keep
                        # canonical sshd rows metadata-only; never export names.
                        row.update(message=None,message_withheld=True)
                        if value.get("location")=="/var/log/auth.log" and rule.get("id") in AUTH_RULES:
                            try:auths.append(authentication_metadata(value,manager,agent,decoder,data,row["manager_alert_id"]))
                            except (ValueError,TypeError,UnicodeError):auth_ok=False
                    if (isinstance(manager,dict) and isinstance(decoder,dict) and isinstance(data,dict) and
                        manager.get("name")=="soc-wazuh-manager" and agent.get("id")=="002" and
                        agent.get("name")=="soc-victim" and value.get("location")=="journald" and
                        decoder.get("name")=="soc-lab-python-http" and rule.get("id")=="100130"):
                        service={"manager_name":manager["name"],"manager_alert_id":row["manager_alert_id"],
                            "agent_id":agent["id"],"agent_name":agent["name"],"agent_ip":agent.get("ip"),
                            "location":"journald","decoder":decoder["name"],"rule_id":"100130",
                            "native_level":rule.get("level"),"http_method":data.get("http_method"),
                            "http_status":data.get("http_status"),"src_ip":data.get("srcip"),
                            "manager_timestamp":value.get("timestamp")}
                        for key in ("agent_ip","src_ip"):
                            item=service[key]
                            if item is not None and (not isinstance(item,str) or not re.fullmatch(r"[0-9.]{7,15}",item)):raise ValueError()
                        if (service["manager_alert_id"] is None or type(service["native_level"]) is not int or
                            service["native_level"]!=3 or service["http_method"] not in ("GET","HEAD") or
                            not isinstance(service["http_status"],str) or not re.fullmatch(r"[1-5][0-9]{2}",service["http_status"]) or
                            not isinstance(service["manager_timestamp"],str) or not re.fullmatch(
                                r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?(?:Z|[+-][0-9]{2}:?[0-9]{2})",
                                service["manager_timestamp"])):raise ValueError()
                        services.append(service)
                else:
                    match=re.fullmatch(r"(\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2})\s+(.{1,128}?):\s+([A-Z]{1,32}):\s*(.*)",text)
                    row={"timestamp_text":match[1] if match else None,"agent_id":None,
                         "agent_name":None,"rule_id":None,"rule_level":None,
                         "component":match[2] if match else None,"level":match[3] if match else None,
                         "message":match[4] if match else text}
                # Oversize selected strings are suppressed rather than truncated.
                for key,limit in (("timestamp_text",128),("agent_id",8),("agent_name",128),
                                  ("rule_id",24),("component",128),("level",32),("message",2048)):
                    item=row[key]
                    if item is not None and (not isinstance(item,str) or len(item)>limit):
                        row[key]=None
                        if key=="message":row["message_withheld"]=True
                if type(row["rule_level"]) is not int or not 0<=row["rule_level"]<=16:row["rule_level"]=None
                row.update(id=hashlib.sha256(channel.encode()+b"\0"+str(ordinal).encode()+b"\0"+line).hexdigest(),channel=channel)
                selected.append(row)
            except (ValueError,TypeError,UnicodeError):status="UNAVAILABLE"
    except FileNotFoundError:status="ABSENT"
    except (OSError,ValueError):pass
    rows.extend(selected)
    sources.append({"channel":channel,"status":status,"bytes":size,"returned":len(selected)})
body=json.dumps({"sources":sources,"rows":rows,"service_observations":services,"authentication_observations":{"source_available":auth_ok,"rows":auths}},ensure_ascii=True,separators=(",",":"))
if len(body.encode("utf-8"))>131072:
    for row in rows:
        if row.get("message") is not None:row.update(message=None,message_withheld=True)
    body=json.dumps({"sources":sources,"rows":rows,"service_observations":services,"authentication_observations":{"source_available":auth_ok,"rows":auths}},ensure_ascii=True,separators=(",",":"))
print(body)
'''.strip()


def _now():
    return datetime.now(UTC)


def _iso(value):
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _safe(value, maximum):
    try:
        clean = bounded_analysis_text(value, max_chars=maximum)
    except (ValueError, UnicodeError):
        return None
    if clean == WITHHELD_TEXT or clean is not None and any(ord(char) < 32 for char in clean):
        return None
    return clean


def _timestamp(value, observed):
    if value is None:
        return None, "TIME_UNVERIFIED"
    try:
        parsed = datetime.fromisoformat(value)
        if parsed.tzinfo is None or parsed.utcoffset() is None:
            return None, "TIME_UNVERIFIED"
        utc = parsed.astimezone(UTC)
    except (ValueError, TypeError, OverflowError):
        return None, "TIME_UNVERIFIED"
    age = observed - utc
    if age < timedelta(0):
        return _iso(utc), "TIME_UNVERIFIED"
    return _iso(utc), "RECENT" if age <= timedelta(minutes=15) else "HISTORICAL"


class FixedDockerWazuhLogReader:
    """No HTTP-selected paths, commands, credentials, containers, or query window."""

    def __init__(self, docker_executable: Path):
        if (not isinstance(docker_executable, Path) or not docker_executable.is_absolute() or
                docker_executable.is_symlink() or not docker_executable.is_file()):
            raise ValueError("EXPLICIT_DOCKER_EXECUTABLE_REQUIRED")
        self._docker = docker_executable

    def _run(self, arguments):
        try:
            result = subprocess.run([str(self._docker), *arguments], stdin=subprocess.DEVNULL,
                                    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=4,
                                    shell=False, check=False,
                                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            if (result.returncode != 0 or type(result.stdout) is not bytes or
                    len(result.stdout) > MAX_STDOUT_BYTES):
                return None
            return result.stdout
        except (OSError, subprocess.SubprocessError):
            return None

    @staticmethod
    def _source(channel, raw, returned=0, status=None):
        return {"channel": channel, "status": status or ("AVAILABLE" if raw is not None else "UNAVAILABLE"),
                "bytes": len(raw) if raw is not None else None, "returned": returned}

    def read(self):
        observed = _now()
        components = [{"name": name, "image": None, "running": None,
                       "status": None, "started_at_utc": None} for name in CONTAINERS]
        sources, rows, agents, service_rows, auth_rows, auth_available = [], [], [], None, None, False
        limitations = [
            "고정된 로컬 Docker 수집 상태와 선택 로그 metadata만 조회합니다. 원문·payload·자격 정보는 공개하지 않습니다.",
            "각 로그의 마지막 최대64KiB에서 최대20행을 선택합니다. 경보는 최근 고정 인증 상관 최대3행을 우선 보존합니다. bytes는 읽기량이며 전체 로그 수가 아닙니다.",
            "RECENT는 관측 시각 전15분의 시간대가 있는 기록입니다. 시각 동기화와 현재 보안 사건 수신을 보증하지 않습니다.",
            "운영 로그의 시간대가 없는 시각은 원문 표시만 보존합니다. 과거 경보·수집 로그는 승인 경보 수나 PASS에 포함하지 않습니다.",
            "행 ID는 이번 표시 묶음의 중복 구분값이며 원천 이벤트 ID·원문 해시·PCAP record 또는 신뢰 근거 참조가 아닙니다.",
            "이 조회는 게스트 접속·VM 기동·등록·설정 변경·자동 새로고침·모델 호출을 수행하지 않습니다.",
        ]
        inspected = self._run(["inspect", "--format", INSPECT_FORMAT, *CONTAINERS])
        inspect_ok = False
        if inspected is not None:
            try:
                values = {}
                for line in inspected.decode("utf-8", "strict").splitlines():
                    name, image, running, status, started = [json.loads(part) for part in line.split("|")]
                    name = name.removeprefix("/")
                    if name not in CONTAINERS or name in values or type(running) is not bool:
                        raise ValueError()
                    image, status = _safe(image, 256), _safe(status, 64)
                    stamp, _ = _timestamp(_safe(started, 128), observed)
                    if image is None or status is None:
                        raise ValueError()
                    values[name] = {"name": name, "image": image, "running": running,
                                    "status": status, "started_at_utc": stamp}
                for index, name in enumerate(CONTAINERS):
                    if name in values:
                        components[index] = values[name]
                inspect_ok = len(values) == 3
            except (ValueError, TypeError, AttributeError, UnicodeError):
                pass
        sources.append(self._source("CONTAINER_STATE", inspected, sum(c["running"] is not None for c in components),
                                    "AVAILABLE" if inspect_ok else "UNAVAILABLE"))
        if any(item["image"] is not None and item["image"] != IMAGES[item["name"]] for item in components):
            limitations.append("수집된 컨테이너 이미지가 승인된4.14.7 태그와 다릅니다. 버전 변경 없이 표시하며 운영 기준선은 미확인입니다.")
            inspect_ok = False
        if any(item["running"] is False for item in components):
            limitations.append("실행되지 않은 컨테이너가 관측됐습니다. 로그 읽기 성공을 SIEM 정상 상태로 해석하지 않습니다.")
            inspect_ok = False

        tail = self._run(["exec", CONTAINERS[0], "/var/ossec/framework/python/bin/python3", "-c", TAIL_PROGRAM])
        try:
            value = json.loads(tail) if tail is not None else None
            if (type(value) is not dict or not {"sources", "rows"} <= set(value) <=
                    {"sources", "rows", "service_observations", "authentication_observations"} or
                    type(value["sources"]) is not list or len(value["sources"]) != 2 or
                    type(value["rows"]) is not list or len(value["rows"]) > 40):
                raise ValueError()
            admitted_sources = []
            for index, channel in enumerate(("ALERT_METADATA", "MANAGER_OPERATIONAL")):
                source = value["sources"][index]
                if (type(source) is not dict or set(source) != {"channel", "status", "bytes", "returned"} or
                        source["channel"] != channel or source["status"] not in {"AVAILABLE", "ABSENT", "UNAVAILABLE"} or
                        source["bytes"] is not None and (type(source["bytes"]) is not int or not 0 <= source["bytes"] <= 65536) or
                        type(source["returned"]) is not int or not 0 <= source["returned"] <= 20):
                    raise ValueError()
                admitted_sources.append(source)
            admitted_rows = []
            for row in value["rows"]:
                if (type(row) is not dict or row.get("channel") not in {"ALERT_METADATA", "MANAGER_OPERATIONAL"} or
                        type(row.get("id")) is not str or not re.fullmatch(r"[a-f0-9]{64}", row["id"])):
                    raise ValueError()
                text = _safe(row.get("timestamp_text"), 128)
                timestamp, time_scope = _timestamp(text, observed)
                message = _safe(row.get("message"), 2048)
                if row["channel"] == "MANAGER_OPERATIONAL" and message and _RAW_DUMP.search(message):
                    message = None
                if row["channel"] == "MANAGER_OPERATIONAL" and message and message.lstrip().startswith(("{", "[")):
                    try:
                        if type(json.loads(message)) in (dict, list):
                            message = None
                    except ValueError:
                        pass
                    except RecursionError:
                        message = None
                level = row.get("rule_level")
                admitted_rows.append({"id": row["id"], "channel": row["channel"], "timestamp_text": text,
                    "timestamp_utc": timestamp, "time_scope": time_scope,
                    **{key: _safe(row.get(key), maximum) for key, maximum in
                       (("agent_id", 8), ("agent_name", 128), ("rule_id", 24), ("component", 128), ("level", 32))},
                    "rule_level": level if type(level) is int and 0 <= level <= 16 else None,
                    "message": message, "message_withheld": bool(row.get("message_withheld")) or row.get("message") is not None and message is None,
                    "source_review": "NOT_VERIFIED", "counts_as_accepted_alert": False,
                    "manager_alert_id": row.get("manager_alert_id") if row["channel"] == "ALERT_METADATA" and
                    type(row.get("manager_alert_id")) is str and re.fullmatch(r"[0-9]{1,20}\.[0-9]{1,20}", row["manager_alert_id"]) else None})
            for source in admitted_sources:
                if source["returned"] != sum(row["channel"] == source["channel"] for row in admitted_rows):
                    raise ValueError()
            rows, sources = admitted_rows, [*sources, *admitted_sources]
            service_rows = value.get("service_observations")
            authentication = value.get("authentication_observations")
            if (type(authentication) is dict and set(authentication) == {"source_available", "rows"} and
                    authentication["source_available"] is True):
                auth_rows, auth_available = authentication["rows"], True
        except (ValueError, TypeError, KeyError, UnicodeError):
            sources.extend(self._source(channel, None) for channel in ("ALERT_METADATA", "MANAGER_OPERATIONAL"))

        controlled = self._run(["exec", CONTAINERS[0], "/var/ossec/bin/agent_control", "-l"])
        agent_ok = False
        if controlled is not None:
            try:
                for line in controlled.decode("utf-8", "strict").splitlines():
                    if "ID:" not in line:
                        continue
                    match = re.fullmatch(r"\s*ID:\s*(\d{1,8}),\s*Name:\s*(.{1,128}?),\s*IP:\s*[^,]{1,128},\s*(.{1,64}?)\s*", line)
                    if not match or len(agents) >= 128:
                        raise ValueError()
                    name, status = _safe(match[2], 128), _safe(match[3], 64)
                    if name is None or status is None:
                        raise ValueError()
                    agents.append({"id": match[1], "name": name, "status": status})
                agent_ok = bool(agents) and len({item["id"] for item in agents}) == len(agents)
            except (ValueError, UnicodeError):
                agents = []
        sources.append(self._source("AGENT_STATE", controlled, len(agents), "AVAILABLE" if agent_ok else "UNAVAILABLE"))
        completed = _now()
        for row in rows:
            row["timestamp_utc"], row["time_scope"] = _timestamp(row["timestamp_text"], completed)
        available = sum(source["status"] == "AVAILABLE" for source in sources)
        some_data = available or rows or agents or any(item["running"] is not None for item in components)
        status = "AVAILABLE" if available == 4 and inspect_ok else "PARTIAL" if some_data else "UNAVAILABLE"
        if status != "AVAILABLE":
            limitations.append("조회하지 못했거나 부재인 원천은 빈 로그0건으로 확정하지 않습니다. 표시된 행은 읽을 수 있었던 한정 자료입니다.")
        return {"schema_version": 1, "scope": SCOPE, "status": status,
                "observed_at_utc": _iso(completed), "expires_at_utc": _iso(completed + timedelta(seconds=60)),
                "components": components, "agents": agents, "rows": rows, "sources": sources,
                "limitations": limitations, "model_calls": 0, "actions_created": 0,
                "service_observations": build_service_observations(service_rows, observed_at=completed,
                    source_available=status == "AVAILABLE" and service_rows is not None),
                "authentication_observations": build_authentication_observations(auth_rows, observed_at=completed,
                    source_available=status == "AVAILABLE" and auth_available)}
