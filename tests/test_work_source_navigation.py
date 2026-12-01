"""Constructed source-navigation admission, not a live asset or model test."""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

NODE = shutil.which("node")
SCRIPT = Path(__file__).resolve().parents[1] / "dashboard/static/console.js"
pytestmark = pytest.mark.skipif(NODE is None, reason="Node.js required for work source navigation")
HARNESS = r'''
const fs=require('fs'),vm=require('vm');
const input=JSON.parse(fs.readFileSync(0,'utf8')),calls=[];
const context={document:{getElementById:()=>({focus:()=>calls.push(['focus'])})},calls};
vm.createContext(context);
const source=fs.readFileSync(process.argv[1],'utf8').split('    document.addEventListener("click", event => {')[0];
vm.runInContext(source+`
 globalThis.test={state,openWorkspaceAsset};
 changeView=view=>{state.view=view;calls.push(['view',view]);};
 loadIntegratedAssets=async origin=>{state.assets.origin=origin;++state.assets.epoch;calls.push(['registry',origin]);};
 loadIntegratedAsset=async id=>{++state.assets.detailEpoch;state.assets.selected=id;
   state.assets.detail={asset:{id}};calls.push(['asset',id]);};
 renderIntegratedAssetDetail=()=>calls.push(['render']);
})();`,context);
(async()=>{
 const a=context.test;
 a.state.view='work';a.state.workspace.overview=null;
 a.state.work.detail={work:{context:input.context}};
 await a.openWorkspaceAsset('fixture-asset','measured',true);
 process.stdout.write(JSON.stringify({calls,view:a.state.view,aiOpen:a.state.assets.aiOpen}));
})();
'''


@pytest.mark.parametrize("kind,subject,origin,allowed", [
    ("asset", "fixture-asset", "measured", True),
    ("asset", "other-asset", "measured", False),
    ("asset", "fixture-asset", "unverified", False),
    ("case", "fixture-asset", "measured", False),
])
def test_direct_work_bookmark_uses_only_matching_registered_subject_before_asset_loader(kind, subject, origin, allowed):
    result = subprocess.run([NODE, "-e", HARNESS, str(SCRIPT)],
        input=json.dumps({"context": {"subject_type": kind, "subject_id": subject, "origin": origin}}),
        capture_output=True, text=True, encoding="utf-8", timeout=10, check=False)
    assert result.returncode == 0, result.stderr
    value = json.loads(result.stdout)
    if allowed:
        assert value["calls"][:3] == [["view", "assets"], ["registry", "measured"], ["asset", "fixture-asset"]]
        assert value["view"] == "assets" and value["aiOpen"] is True
    else:
        assert value["calls"] == [] and value["view"] == "work" and value["aiOpen"] is False
