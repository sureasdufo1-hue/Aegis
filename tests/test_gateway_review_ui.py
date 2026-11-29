"""Synthetic DOM/fetch checks only; no browser, JWT authority, TLS or native model proof."""
import json
import re
import shutil
import subprocess
from html.parser import HTMLParser
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
STATIC = ROOT / "analyzer/ai/gateway/static"
NODE = shutil.which("node")
SYNTHETIC_JWT = "synthetic.header.signature"
SYNTHETIC_EMAIL = "fixture@example.invalid"
HARNESS = r"""
const fs=require('fs'),vm=require('vm');const input=JSON.parse(fs.readFileSync(0,'utf8'));
let now=Date.parse('2026-11-29T12:00:00Z'),timerId=0,pendingResolve=null,chatCalls=0,errorReads=0;
const timers=new Map(),nodes=new Map(),requests=[],windowEvents={},documentEvents={};
class FakeDate extends Date{static now(){return now;}}
function node(id){if(!nodes.has(id))nodes.set(id,{id,value:'',textContent:'',hidden:id==='plaintext-panel',disabled:false,dataset:{},events:{},
 set innerHTML(_value){throw Error('HTML_SINK_FORBIDDEN');},
 setAttribute(name,value){this[name]=value;},addEventListener(type,handler){(this.events[type]??=[]).push(handler);}});return nodes.get(id);}
const doc={hidden:false,getElementById:node,addEventListener(type,handler){(documentEvents[type]??=[]).push(handler);}};
Object.defineProperty(doc,'cookie',{get(){throw Error('COOKIE_FORBIDDEN');},set(){throw Error('COOKIE_FORBIDDEN');}});
const win={location:{protocol:input.protocol||'https:'},addEventListener(type,handler){(windowEvents[type]??=[]).push(handler);},
 setTimeout(fn,delay){const id=++timerId;timers.set(id,{fn,delay});return id;},clearTimeout(id){timers.delete(id);}};
const id='12345678-1234-4234-8234-123456789abc';
const descriptor={request_id:id,input_sha256:'a'.repeat(64),output_sha256:'b'.repeat(64),expires_at:new Date(now+45000).toISOString()};
function response(status,body){return {ok:status>=200&&status<300,status,async json(){if(status>=400){errorReads++;throw Error('PRIVATE_ERROR_BODY_READ');}return JSON.parse(JSON.stringify(body));}};}
function completed(){return response(200,{id,object:'chat.completion',model:'qwen2.5:7b-instruct-q4_K_M',model_executed:false,
 choices:[{index:0,message:{role:'assistant',content:'합성 이메일 [PII_EMAIL_1]의 근거를 확인하세요.'},finish_reason:'stop'}],
 inspection:{input_decision:'MASK',restoration_permitted:input.scenario!=='no-descriptor',restoration:input.scenario==='no-descriptor'?null:descriptor}});}
function restored(){return response(200,{request_id:input.scenario==='wrong-binding'?'87654321-4321-4321-8321-cba987654321':id,
 one_time:true,content:input.scenario==='markup'?'<img src=x onerror=untrusted()>':'합성 이메일 fixture@example.invalid'});}
async function fetch(url,options){
 requests.push({url,method:options.method,headers:{...options.headers},body:JSON.parse(options.body),credentials:options.credentials,
 cache:options.cache,redirect:options.redirect,referrerPolicy:options.referrerPolicy,keepalive:options.keepalive===true});
 if(url.endsWith('/restore/close')){if(input.scenario==='close-failure')throw Error('PRIVATE_CLOSE_ERROR');return response(200,{closed:true});}
 if(url.endsWith('/restore')){
  if(input.scenario==='late-restore')return new Promise(resolve=>{pendingResolve=()=>resolve(restored());});
  if(input.scenario==='restore-denied')return response(403,{content:'PRIVATE_SYNTHETIC_ERROR'});
  return restored();
 }
 chatCalls++;
 if(input.scenario==='analysis-denied')return response(403,{content:'PRIVATE_SYNTHETIC_ERROR'});
 if(input.scenario==='late-analysis'&&chatCalls===2)return new Promise(resolve=>{pendingResolve=()=>resolve(completed());});
 return completed();
}
const blocked=new Proxy({},{get(){throw Error('PERSISTENCE_FORBIDDEN');},set(){throw Error('PERSISTENCE_FORBIDDEN');}});
const context={window:win,document:doc,fetch,AbortController,Date:FakeDate,URL,encodeURIComponent,
 localStorage:blocked,sessionStorage:blocked,indexedDB:blocked,navigator:{sendBeacon(){throw Error('BEACON_FORBIDDEN');}},
 console:{log(){throw Error('CONSOLE_FORBIDDEN');},error(){throw Error('CONSOLE_FORBIDDEN');}}};
vm.runInNewContext(fs.readFileSync(process.argv[1],'utf8'),context);
async function trigger(id,type){for(const handler of node(id).events[type]||[])await handler({preventDefault(){},target:node(id)});}
async function connect(){node('access-token').value='synthetic.header.signature';await trigger('connection-form','submit');}
async function analyze(){node('question').value='이메일 fixture@example.invalid의 근거를 확인하세요.';await trigger('analysis-form','submit');}
(async()=>{try{
 const initialRequests=requests.length;
 await connect();const connectedRequests=requests.length,tokenCleared=node('access-token').value==='';
 if(input.scenario!=='connect-only')await analyze();
 const maskedBefore=node('masked-result').textContent;
 if(['restore','markup','restore-denied','wrong-binding','repeat','hide','disconnect-after-restore','expire-after-restore'].includes(input.scenario))await trigger('restore','click');
 const plaintextBefore=node('plaintext-result').textContent;
 if(input.scenario==='repeat')await trigger('restore','click');
 if(input.scenario==='hide')await trigger('hide-plaintext','click');
 if(['disconnect','disconnect-after-restore','close-failure'].includes(input.scenario))await trigger('disconnect','click');
 if(input.scenario==='new-analysis')await analyze();
 if(input.scenario==='pagehide')for(const handler of windowEvents.pagehide||[])handler({});
 if(input.scenario==='hidden'){doc.hidden=true;for(const handler of documentEvents.visibilitychange||[])handler({});}
 if(['expire','expire-after-restore'].includes(input.scenario)){now+=60000;for(const [key,timer]of [...timers]){if(timer.delay<=60000){timers.delete(key);timer.fn();}}}
 if(input.scenario==='late-restore'){
  const pending=trigger('restore','click');await Promise.resolve();await trigger('cancel','click');pendingResolve();await pending;
 }
 if(input.scenario==='late-analysis'){
  node('question').value='두 번째 합성 질의';const pending=trigger('analysis-form','submit');await Promise.resolve();await trigger('cancel','click');pendingResolve();await pending;
 }
 process.stdout.write(JSON.stringify({initialRequests,connectedRequests,tokenCleared,requests,errorReads,maskedBefore,plaintextBefore,
  masked:node('masked-result').textContent,plaintext:node('plaintext-result').textContent,plainHidden:node('plaintext-panel').hidden,
  token:node('access-token').value,question:node('question').value,notice:node('notice').textContent,
  connection:node('connection-state').textContent,model:node('model-state').textContent,
  restoration:node('restoration-state').textContent,analyzeDisabled:node('analyze').disabled,restoreDisabled:node('restore').disabled,
  connectDisabled:node('connect').disabled,tokenDisabled:node('access-token').disabled,questionDisabled:node('question').disabled,
  activeTimerDelays:[...timers.values()].map(timer=>timer.delay)}));
}catch(error){process.stdout.write(JSON.stringify({harness_failure:String(error.message)}));process.exitCode=1;}})();
"""


def run(scenario, *, protocol="https:"):
    if NODE is None:
        pytest.skip("Node.js is required for the synthetic UI event checks")
    result = subprocess.run([NODE, "-e", HARNESS, str(STATIC / "review.js")],
        input=json.dumps({"scenario": scenario, "protocol": protocol}), text=True,
        encoding="utf-8", capture_output=True, timeout=10, check=False)
    assert result.returncode == 0, result.stdout + result.stderr
    value = json.loads(result.stdout)
    assert "harness_failure" not in value, value
    return value


class Tags(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tags = []

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))


def test_static_page_uses_only_local_assets_and_no_native_form_token_or_prompt_serialization():
    html = (STATIC / "review.html").read_text(encoding="utf-8")
    tags = Tags()
    tags.feed(html)
    inputs = {a["id"]: a for tag, a in tags.tags if tag in {"input", "textarea"}}
    assert inputs["access-token"]["type"] == "password"
    assert inputs["access-token"]["autocomplete"] == "off"
    assert all("name" not in a for a in inputs.values())  # Script failure must not put secrets in a form URL/body.
    assert all(a.get("method") == "post" and a.get("action") == "/review" for t, a in tags.tags if t == "form")
    assert {a["src"] for t, a in tags.tags if t == "script"} == {"/static/review.js"}
    assert {a["href"] for t, a in tags.tags if t == "link"} == {"/static/review.css"}
    assert not any(key.startswith("on") for _, attrs in tags.tags for key in attrs)
    assert {a["for"] for t, a in tags.tags if t == "label"} >= {"access-token", "question"}
    assert "운영 조치 승인" in html
    source = (STATIC / "review.js").read_text(encoding="utf-8")
    assert not re.search(r"innerHTML|localStorage|sessionStorage|indexedDB|document\.cookie|console\.|sendBeacon|eval\(", source)
    assert "@import" not in (STATIC / "review.css").read_text(encoding="utf-8")


def test_connect_has_no_request_and_clears_password_field_without_claiming_authentication():
    value = run("connect-only")
    assert value["initialRequests"] == value["connectedRequests"] == 0
    assert value["tokenCleared"] and value["token"] == ""
    assert "서버 미확인" in value["connection"]
    assert not value["analyzeDisabled"]


def test_explicit_analysis_alone_sends_input_with_fixed_model_and_memory_authorization():
    value = run("analyze")
    assert value["initialRequests"] == value["connectedRequests"] == 0
    assert len(value["requests"]) == 1
    request = value["requests"][0]
    assert request["url"] == "/v1/chat/completions"
    assert request["headers"]["Authorization"] == "Bearer " + SYNTHETIC_JWT
    assert request["body"]["model"] == "qwen2.5:7b-instruct-q4_K_M" and request["body"]["stream"] is False
    assert SYNTHETIC_EMAIL in request["body"]["messages"][0]["content"]
    assert request["credentials"] == "omit" and request["cache"] == "no-store" and request["redirect"] == "error"
    assert value["question"] == value["plaintext"] == ""
    assert SYNTHETIC_EMAIL not in value["masked"] and "[PII_EMAIL_1]" in value["masked"]
    assert "서버 보고: 모델 실행 아니오 · 독립 검증 아님" == value["model"]


def test_restore_is_separate_hash_bound_one_time_text_only_and_preserves_masked_content():
    value = run("markup")
    assert len(value["requests"]) == 2
    request = value["requests"][1]
    assert request["url"].endswith("/restore")
    assert request["body"] == {"input_sha256": "a" * 64, "output_sha256": "b" * 64}
    assert value["plaintext"] == "<img src=x onerror=untrusted()>" and not value["plainHidden"]
    assert value["masked"] == value["maskedBefore"] and value["restoreDisabled"]
    repeated = run("repeat")
    assert len(repeated["requests"]) == 2 and repeated["plaintext"] == ""


def test_success_clears_restore_response_wait_timer_but_keeps_separate_plaintext_expiry():
    value = run("restore")
    assert SYNTHETIC_EMAIL in value["plaintext"] and not value["plainHidden"]
    # The synthetic descriptor has 45 seconds; the 30-second response wait is finished.
    assert value["activeTimerDelays"] == [45000]
    assert not value["analyzeDisabled"]


@pytest.mark.parametrize("scenario", ["restore-denied", "wrong-binding", "no-descriptor", "expire"])
def test_refusal_malformed_binding_or_expiry_never_displays_original(scenario):
    value = run(scenario)
    assert value["plaintext"] == "" and value["plainHidden"]
    assert value["masked"] == value["maskedBefore"]
    assert value["errorReads"] == 0 and "PRIVATE_SYNTHETIC" not in value["notice"]
    assert value["restoreDisabled"]


@pytest.mark.parametrize("scenario", ["hide", "expire-after-restore", "disconnect-after-restore"])
def test_hide_expiry_and_disconnect_clear_restored_dom_without_export_or_resubmission(scenario):
    value = run(scenario)
    assert SYNTHETIC_EMAIL in value["plaintextBefore"]
    assert value["plaintext"] == "" and value["plainHidden"]
    assert value["masked"] == value["maskedBefore"]
    assert not any(x["url"].endswith("/close") for x in value["requests"])


@pytest.mark.parametrize("scenario", ["disconnect", "pagehide", "hidden", "close-failure"])
def test_unused_descriptor_close_uses_header_hashes_and_cleanup_keeps_masked_result(scenario):
    value = run(scenario)
    closed = [x for x in value["requests"] if x["url"].endswith("/restore/close")]
    assert len(closed) == 1
    assert closed[0]["headers"]["Authorization"] == "Bearer " + SYNTHETIC_JWT
    assert closed[0]["body"] == {"input_sha256": "a" * 64, "output_sha256": "b" * 64}
    assert closed[0]["keepalive"] is (scenario in {"pagehide", "hidden"})
    assert SYNTHETIC_JWT not in closed[0]["url"] and SYNTHETIC_JWT not in json.dumps(closed[0]["body"])
    assert value["token"] == value["question"] == value["plaintext"] == ""
    assert value["analyzeDisabled"] and value["masked"] == value["maskedBefore"]
    assert "PRIVATE_CLOSE" not in value["notice"]


def test_new_analysis_closes_old_descriptor_before_request_without_reusing_raw_original():
    value = run("new-analysis")
    assert [x["url"].split("/")[-1] for x in value["requests"]] == ["completions", "close", "completions"]
    assert value["plaintext"] == "" and value["question"] == ""


@pytest.mark.parametrize("scenario", ["late-analysis", "late-restore"])
def test_cancelled_request_cannot_publish_late_sensitive_response(scenario):
    value = run(scenario)
    assert value["plaintext"] == "" and value["plainHidden"]
    assert value["masked"] == value["maskedBefore"]
    assert value["token"] == value["question"] == "" and value["analyzeDisabled"]
    assert "서버 실행 취소를 확인한 것은 아닙니다" in value["notice"]


def test_http_origin_never_sends_token_or_message():
    value = run("analyze", protocol="http:")
    assert value["requests"] == [] and value["token"] == value["question"] == ""
    assert value["connectDisabled"] and value["tokenDisabled"] and value["questionDisabled"]
    assert value["analyzeDisabled"] and value["restoreDisabled"] and "TLS" in value["notice"]


def test_analysis_failure_does_not_read_or_reflect_server_error_body():
    value = run("analysis-denied")
    assert len(value["requests"]) == 1 and value["errorReads"] == 0
    assert value["plaintext"] == value["masked"] == ""
    assert "PRIVATE_SYNTHETIC" not in value["notice"]
