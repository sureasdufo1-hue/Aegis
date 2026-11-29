"""Synthetic DOM/fetch and WebCrypto contracts, not JWT, TLS or human identity proof."""
import hashlib
import hmac
import json
import re
import runpy
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
BASE = runpy.run_path(str(ROOT / "tests/test_gateway_review_ui.py"))
NODE, STATIC, Tags = BASE["NODE"], BASE["STATIC"], BASE["Tags"]
pytestmark = pytest.mark.skipif(NODE is None, reason="Node.js required for synthetic UI checks")
REQUESTER = "requester.header.signature"
REVIEWER = "reviewer.header.signature"
TICKET = "12345678-1234-4234-8234-123456789abc"
NONCE = "c" * 64

HARNESS = r"""
const fs=require('fs'),vm=require('vm'),{webcrypto}=require('crypto'),{TextEncoder}=require('util');
const input=JSON.parse(fs.readFileSync(0,'utf8'));let now=Date.parse('2026-11-29T12:00:00Z'),timerId=0,pendingResolve=null,errorReads=0;
const timers=new Map(),nodes=new Map(),requests=[],windowEvents={},documentEvents={};
class FakeDate extends Date{static now(){return now;}}
class Node{constructor(id){this.id=id;this.value='';this._text='';this.children=[];this.hidden=['plaintext-panel','hitl-ticket-output'].includes(id);this.disabled=false;this.dataset={};this.events={};}
 set textContent(value){this._text=String(value);this.children=[];}get textContent(){return this._text+this.children.map(n=>n.textContent).join('');}
 set innerHTML(_value){throw Error('HTML_SINK_FORBIDDEN');}setAttribute(name,value){this[name]=value;}
 addEventListener(type,handler){(this.events[type]??=[]).push(handler);}append(...items){this.children.push(...items);}}
function node(id){if(!nodes.has(id))nodes.set(id,new Node(id));return nodes.get(id);}
const doc={hidden:false,getElementById:node,createElement:tag=>new Node(tag),addEventListener(type,handler){(documentEvents[type]??=[]).push(handler);}};
Object.defineProperty(doc,'cookie',{get(){throw Error('COOKIE_FORBIDDEN');},set(){throw Error('COOKIE_FORBIDDEN');}});
const win={location:{protocol:input.protocol||'https:'},addEventListener(type,handler){(windowEvents[type]??=[]).push(handler);},
 setTimeout(fn,delay){const id=++timerId;timers.set(id,{fn,delay,at:now+delay});return id;},clearTimeout(id){timers.delete(id);}};
const ticket='12345678-1234-4234-8234-123456789abc',nonce='c'.repeat(64),scope='JWT_BOUND_LOCAL_APPROVAL_ONLY';
const action={proposal_id:'PROP-SYNTHETIC-ONE',proposal_sha256:'a'.repeat(64),action_type:'BLOCK_IP',target:'10.77.20.20',direction:'INBOUND',duration_minutes:60,
 rule_syntax_preview:input.scenario==='markup'?'<img src=x onerror=untrusted()>':'synthetic read-only preview',rationale:'합성 제안 설명이며 실제 침해 증거가 아닙니다.',execution_mode:'DRY_RUN'};
const common={scope,token_expires_at:new Date(now+120000).toISOString(),real_actions_executed:0,automatic_actions_enabled:false,human_identity_proof:false};
const record={...common,ticket_id:ticket,proposal_sha256:action.proposal_sha256,policy_sha256:'b'.repeat(64),status:'PENDING',execution_mode:'DRY_RUN',
 created_at:new Date(now).toISOString(),expires_at:new Date(now+60000).toISOString(),nonce_consumed:false,action,model_executed:false};
function response(status,body){return{ok:status>=200&&status<300,status,async json(){if(status>=400)errorReads++;return JSON.parse(JSON.stringify(body));}};}
function maybeLate(kind,result){if(input.scenario==='late-'+kind)return new Promise(resolve=>{pendingResolve=()=>resolve(result);});return result;}
async function fetch(url,options){const body=options.body?JSON.parse(options.body):null;requests.push({url,method:options.method,headers:{...options.headers},body,
 credentials:options.credentials,cache:options.cache,redirect:options.redirect,referrerPolicy:options.referrerPolicy});
 if(url==='/v1/hitl/proposals'){
  if(input.scenario==='unconfigured')return response(503,{error:'AUTHENTICATED_APPROVAL_UNAVAILABLE',message:'PRIVATE_ERROR_BODY'});
  if(input.scenario==='denied')return response(403,{error:'AUTHENTICATED_APPROVAL_DENIED',message:'PRIVATE_ERROR_BODY'});
  if(input.scenario==='auth-expired')return response(403,{error:'GATEWAY_AUTHENTICATION_EXPIRED',message:'PRIVATE_ERROR_BODY'});
  return maybeLate('list',response(200,{...common,proposals:[action]}));}
 if(url==='/v1/hitl/requests')return maybeLate('create',response(200,{...record,nonce,nonce_issued_once:true}));
 if(url==='/v1/hitl/requests/'+ticket){let result={...record};
  if(input.scenario==='lookup-mismatch')result.policy_sha256='d'.repeat(64);
  if(input.scenario==='lookup-raw-nonce')result.nonce=nonce;
  if(input.scenario==='expired-ticket')result.expires_at=new Date(now-1).toISOString();
  return maybeLate('inspect',response(200,result));}
 if(url==='/v1/hitl/requests/'+ticket+'/review'){
  if(['same-subject','wrong-role','wrong-tenant'].includes(input.scenario))return response(403,{error:'AUTHENTICATED_APPROVAL_DENIED',message:'PRIVATE_ERROR_BODY'});
  let result={...record,status:body.decision==='APPROVE'?'APPROVED':'REJECTED',nonce_consumed:true};
  if(input.scenario==='review-mismatch')result.proposal_sha256='d'.repeat(64);
  if(input.scenario==='review-real-action')result.real_actions_executed=1;
  return maybeLate('review',response(200,result));}
 throw Error('UNEXPECTED_SYNTHETIC_NETWORK');}
const blocked=new Proxy({},{get(){throw Error('PERSISTENCE_FORBIDDEN');},set(){throw Error('PERSISTENCE_FORBIDDEN');}});
const context={window:win,document:doc,fetch,AbortController,Date:FakeDate,URL,encodeURIComponent,TextEncoder,atob:value=>Buffer.from(value,'base64').toString('binary'),
 crypto:input.scenario==='no-crypto'?undefined:webcrypto,localStorage:blocked,sessionStorage:blocked,indexedDB:blocked,
 navigator:{sendBeacon(){throw Error('BEACON_FORBIDDEN');}},console:{log(){throw Error('CONSOLE_FORBIDDEN');},error(){throw Error('CONSOLE_FORBIDDEN');}}};
vm.runInNewContext(fs.readFileSync(process.argv[1],'utf8'),context);
async function trigger(id,type){for(const handler of node(id).events[type]||[])await handler({preventDefault(){},target:node(id)});}
async function connect(value){node('access-token').value=value;await trigger('connection-form','submit');}
async function manual(){for(const[id,value]of Object.entries({'hitl-ticket-id':ticket,'hitl-review-nonce':nonce,'hitl-proposal-sha':action.proposal_sha256,'hitl-policy-sha':record.policy_sha256})){
 node(id).value=value;await trigger(id,'input');}}
function advance(ms){now+=ms;for(const[id,timer]of [...timers])if(timers.has(id)&&timer.at<=now){timers.delete(id);timer.fn();}}
function cleared(){return ['hitl-generated-nonce','hitl-ticket-id','hitl-review-nonce','hitl-proposal-sha','hitl-policy-sha'].every(id=>node(id).value==='')&&
 node('hitl-ticket-details').textContent===''&&node('hitl-review-details').textContent==='';}
(async()=>{try{
 const initialRequests=requests.length;node('masked-result').textContent='이전 가명 결과 [PII_EMAIL_1]';
 const requester=input.scenario==='client-expiry'?'synthetic.'+Buffer.from(JSON.stringify({exp:Math.floor(now/1000)+1})).toString('base64url')+'.signature':'requester.header.signature';
 await connect(requester);const connectedRequests=requests.length;
 let switchedCleared=null,readyBeforeReview=null,createdNonce=null;
 const early=['connect-only','http','client-expiry','unconfigured','denied','auth-expired','late-list'];
 if(!['connect-only','http','client-expiry'].includes(input.scenario)){
  const pending=trigger('hitl-list','click');if(input.scenario==='late-list'){await Promise.resolve();await trigger('disconnect','click');pendingResolve();}await pending;}
 if(!early.includes(input.scenario)){
  node('hitl-proposal').value=action.proposal_id;await trigger('hitl-proposal','change');
  const pending=trigger('hitl-request-form','submit');if(input.scenario==='late-create'){await Promise.resolve();await trigger('disconnect','click');pendingResolve();}await pending;
  createdNonce=node('hitl-generated-nonce').value;}
 const stopAfterCreate=['create','markup','clear','disconnect','pagehide','hidden','ticket-expiry','session-expiry','replace-without-disconnect','late-create'];
 if(!early.includes(input.scenario)&&!stopAfterCreate.includes(input.scenario)){
  await trigger('disconnect','click');switchedCleared=cleared();await connect(input.scenario==='same-subject'?'requester.header.signature':'reviewer.header.signature');await manual();
  if(input.scenario!=='missing-lookup'){
   const pending=trigger('hitl-inspect','click');if(input.scenario==='late-inspect'){await Promise.resolve();await trigger('disconnect','click');pendingResolve();}await pending;}
  readyBeforeReview=!node('hitl-approve').disabled;
  if(input.scenario==='input-change'){node('hitl-proposal-sha').value='d'.repeat(64);await trigger('hitl-proposal-sha','input');}
  if(input.scenario==='nonce-change'){node('hitl-review-nonce').value='d'.repeat(64);await trigger('hitl-review-nonce','input');}
  if(input.scenario==='late-review'){
   const pending=trigger('hitl-approve','click');while(!pendingResolve)await new Promise(resolve=>setImmediate(resolve));
   await trigger('disconnect','click');pendingResolve();await pending;
  }else if(!['inspect','late-inspect'].includes(input.scenario)){
   await trigger(input.scenario==='reject'?'hitl-reject':'hitl-approve','click');
   if(input.scenario==='repeat')await trigger('hitl-approve','click');}
 }
 if(input.scenario==='clear')await trigger('hitl-clear','click');
 if(input.scenario==='disconnect')await trigger('disconnect','click');
 if(input.scenario==='pagehide')for(const handler of windowEvents.pagehide||[])handler({});
 if(input.scenario==='hidden'){doc.hidden=true;for(const handler of documentEvents.visibilitychange||[])handler({});}
 if(input.scenario==='ticket-expiry')advance(60001);
 if(input.scenario==='session-expiry')advance(120001);
 if(input.scenario==='client-expiry'){await manual();advance(2000);}
 if(input.scenario==='replace-without-disconnect')await connect('reviewer.header.signature');
 process.stdout.write(JSON.stringify({initialRequests,connectedRequests,requests,errorReads,switchedCleared,readyBeforeReview,createdNonce,
  cleared:cleared(),nonce:node('hitl-generated-nonce').value,reviewNonce:node('hitl-review-nonce').value,ticketHidden:node('hitl-ticket-output').hidden,
  details:node('hitl-ticket-details').textContent,reviewDetails:node('hitl-review-details').textContent,result:node('hitl-review-result').textContent,
  notice:node('hitl-notice').textContent,connectionNotice:node('notice').textContent,connection:node('connection-state').textContent,
  token:node('access-token').value,masked:node('masked-result').textContent,plaintext:node('plaintext-result').textContent,
  approveDisabled:node('hitl-approve').disabled,rejectDisabled:node('hitl-reject').disabled,listDisabled:node('hitl-list').disabled,
  fieldsDisabled:['hitl-ticket-id','hitl-review-nonce','hitl-proposal-sha','hitl-policy-sha','hitl-generated-nonce'].every(id=>node(id).disabled),
  activeTimerDelays:[...timers.values()].map(timer=>timer.delay),htmlSinksUsed:false}));
}catch(error){process.stdout.write(JSON.stringify({harness_failure:String(error.message)}));process.exitCode=1;}})();
"""


def run(scenario, *, protocol="https:"):
    result = subprocess.run(
        [NODE, "-e", HARNESS, str(STATIC / "review.js")],
        input=json.dumps({"scenario": scenario, "protocol": protocol}), text=True,
        encoding="utf-8", capture_output=True, timeout=10, check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    value = json.loads(result.stdout)
    assert "harness_failure" not in value, value
    return value


def test_approval_fields_are_initially_disabled_unserialized_and_local_only():
    tags = Tags()
    tags.feed((STATIC / "review.html").read_text(encoding="utf-8"))
    inputs = {attrs["id"]: attrs for tag, attrs in tags.tags if tag == "input"}
    for key in ["hitl-ticket-id", "hitl-review-nonce", "hitl-proposal-sha", "hitl-policy-sha"]:
        assert "disabled" in inputs[key] and "name" not in inputs[key]
    assert inputs["hitl-review-nonce"]["type"] == inputs["hitl-generated-nonce"]["type"] == "password"
    assert "readonly" in inputs["hitl-generated-nonce"]
    assert not any(key.startswith("on") for _, attrs in tags.tags for key in attrs)
    source = (STATIC / "review.js").read_text(encoding="utf-8")
    assert not re.search(r"innerHTML|localStorage|sessionStorage|indexedDB|document\.cookie|console\.|sendBeacon|clipboard|eval\(", source)
    assert "signature" not in inputs and "role" not in inputs and "execution_mode" not in inputs


def test_connect_and_explicit_catalogue_create_do_not_run_analysis_or_auto_review():
    connected = run("connect-only")
    assert connected["initialRequests"] == connected["connectedRequests"] == 0
    value = run("create")
    assert [(row["method"], row["url"]) for row in value["requests"]] == [
        ("GET", "/v1/hitl/proposals"), ("POST", "/v1/hitl/requests"),
    ]
    assert value["requests"][1]["body"] == {"proposal_id": "PROP-SYNTHETIC-ONE"}
    assert value["nonce"] == NONCE and not value["ticketHidden"] and value["approveDisabled"]
    assert "10.77.20.20" in value["details"] and "실제 집행 0" in value["details"]
    assert value["masked"] == "이전 가명 결과 [PII_EMAIL_1]" and value["plaintext"] == ""
    assert 30000 not in value["activeTimerDelays"]


@pytest.mark.parametrize("scenario,decision,status", [("approve", "APPROVE", "승인"), ("reject", "REJECT", "거부")])
def test_review_uses_explicit_other_session_target_read_and_exact_webcrypto_mac(scenario, decision, status):
    value = run(scenario)
    assert value["switchedCleared"] is True and value["readyBeforeReview"] is True
    assert [(row["method"], row["url"]) for row in value["requests"]][-2:] == [
        ("GET", f"/v1/hitl/requests/{TICKET}"), ("POST", f"/v1/hitl/requests/{TICKET}/review"),
    ]
    request = value["requests"][-1]
    body = request["body"]
    assert set(body) == {"nonce", "proposal_sha256", "policy_sha256", "decision", "signature"}
    assert request["headers"]["Authorization"] == "Bearer " + REVIEWER
    message = json.dumps({"decision": decision, "nonce": NONCE, "policy_sha256": "b" * 64,
                          "proposal_sha256": "a" * 64, "ticket_id": TICKET}, separators=(",", ":"))
    assert body["signature"] == hmac.new(REVIEWER.encode(), message.encode(), hashlib.sha256).hexdigest()
    assert value["reviewNonce"] == "" and value["approveDisabled"] and value["rejectDisabled"]
    assert f"서버 보고: {status} 기록 · DRY_RUN · nonce 소비됨 · 실제 집행 0" == value["result"]
    assert "실제 사람 신원 보증·AI 채택·조치 집행이 아닙니다" in value["notice"]
    assert 30000 not in value["activeTimerDelays"]


@pytest.mark.parametrize("scenario", ["missing-lookup", "lookup-mismatch", "lookup-raw-nonce", "input-change", "nonce-change", "expired-ticket", "no-crypto"])
def test_review_requires_current_exact_inspected_target_nonce_lifetime_and_crypto(scenario):
    value = run(scenario)
    assert not any(row["url"].endswith("/review") for row in value["requests"])
    assert value["approveDisabled"] and value["rejectDisabled"]
    assert "서버 보고: 승인 기록" not in value["result"]
    assert value["masked"] == "이전 가명 결과 [PII_EMAIL_1]"


@pytest.mark.parametrize("scenario", ["same-subject", "wrong-role", "wrong-tenant", "review-mismatch", "review-real-action"])
def test_server_denials_or_mismatched_receipts_never_show_approval_or_execution_success(scenario):
    value = run(scenario)
    assert len([row for row in value["requests"] if row["url"].endswith("/review")]) == 1
    assert "서버 보고: 승인 기록" not in value["result"]
    assert value["reviewNonce"] == "" and value["approveDisabled"]
    assert "PRIVATE_ERROR_BODY" not in json.dumps({key: value[key] for key in ["notice", "result", "details", "reviewDetails"]})


@pytest.mark.parametrize("scenario", ["clear", "disconnect", "pagehide", "hidden", "ticket-expiry", "session-expiry"])
def test_explicit_clear_lifecycle_and_finite_ttl_discard_nonce_and_review_data(scenario):
    value = run(scenario)
    assert value["cleared"] and value["nonce"] == value["reviewNonce"] == "" and value["ticketHidden"]
    assert len(value["requests"]) == 2  # No cancellation/action endpoint, export, or automatic retry.
    assert value["masked"] == "이전 가명 결과 [PII_EMAIL_1]"
    if scenario in {"disconnect", "pagehide", "hidden", "session-expiry"}:
        assert value["connection"] == "토큰 미연결" and value["activeTimerDelays"] == []


@pytest.mark.parametrize("scenario", ["late-list", "late-create", "late-inspect", "late-review"])
def test_disconnect_generation_rejects_late_nonce_target_and_review_responses(scenario):
    value = run(scenario)
    assert value["cleared"] and value["connection"] == "토큰 미연결"
    assert "서버 보고: 승인 기록" not in value["result"] and value["activeTimerDelays"] == []


def test_repeat_review_is_not_automatically_retransmitted_and_token_change_requires_disconnect():
    value = run("repeat")
    assert len([row for row in value["requests"] if row["url"].endswith("/review")]) == 1
    unchanged = run("replace-without-disconnect")
    assert "먼저 연결을 명시적으로 해제" in unchanged["connectionNotice"]
    assert unchanged["nonce"] == NONCE and unchanged["token"] == "" and len(unchanged["requests"]) == 2


@pytest.mark.parametrize("scenario", ["unconfigured", "denied", "auth-expired"])
def test_fixed_unconfigured_denied_and_expired_messages_do_not_reflect_server_errors(scenario):
    value = run(scenario)
    assert len(value["requests"]) == 1 and value["approveDisabled"] and value["cleared"]
    assert "PRIVATE_ERROR_BODY" not in value["notice"] + value["connectionNotice"]
    if scenario == "auth-expired":
        assert value["connection"] == "토큰 미연결"


def test_proposal_markup_is_literal_and_http_never_sends_jwt_or_approval_metadata():
    value = run("markup")
    assert "<img src=x onerror=untrusted()>" in value["details"]
    assert value["htmlSinksUsed"] is False
    denied = run("http", protocol="http:")
    assert denied["requests"] == [] and denied["listDisabled"] and denied["fieldsDisabled"]
    assert denied["approveDisabled"] and denied["token"] == ""


def test_all_hitl_requests_use_same_origin_memory_authorization_without_storage_or_chat_dispatch():
    value = run("approve")
    for row in value["requests"]:
        assert row["url"].startswith("/v1/hitl/") and "?" not in row["url"]
        assert row["headers"]["Authorization"] in {"Bearer " + REQUESTER, "Bearer " + REVIEWER}
        assert row["credentials"] == "omit" and row["cache"] == "no-store"
        assert row["redirect"] == "error" and row["referrerPolicy"] == "no-referrer"
        assert REQUESTER not in str(row["body"]) and REVIEWER not in str(row["body"])


def test_unverified_exp_hint_only_shortens_browser_retention_without_authenticating_or_requesting():
    value = run("client-expiry")
    assert value["requests"] == [] and value["cleared"] and value["connection"] == "토큰 미연결"
    assert value["activeTimerDelays"] == [] and "사용 기한이 끝나" in value["connectionNotice"]
