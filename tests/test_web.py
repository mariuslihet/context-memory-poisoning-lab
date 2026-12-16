import json, os, socket, subprocess, sys, time, urllib.request
from pathlib import Path
import pytest
ROOT=Path(__file__).parents[1]
def test_cli_and_dashboard(tmp_path):
    base=[sys.executable,str(ROOT/"launch.py"),"--db",str(tmp_path/"local.sqlite"),"--manifest",str(ROOT/"models"/"gpu.json")]
    r=subprocess.run(base+["verify"],capture_output=True,check=True,text=True,cwd=ROOT)
    assert json.loads(r.stdout)["ok"]
    with socket.socket() as sock:
        sock.bind(("127.0.0.1",0)); port=sock.getsockname()[1]
    process=subprocess.Popen(base+["serve","--port",str(port)],cwd=ROOT,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    try:
        base_url=f"http://127.0.0.1:{port}"
        opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
        for _ in range(50):
            try:
                with opener.open(base_url,timeout=1) as r: html=r.read().decode("utf-8-sig")
                break
            except OSError: time.sleep(.1)
        else: pytest.fail("Dashboard startup timed out")
        assert "Memory Security Lab" in html
        with opener.open(base_url+"/api/state") as r: state=json.load(r)
        assert state["integrity"]["ok"] and state["metrics"]["total"]==0
        with opener.open(base_url+"/api/session") as r: token=json.load(r)["token"]
        req=urllib.request.Request(base_url+"/api/sweep",data=b"{}",headers={"X-Lab-Token":token,"Content-Type":"application/json"})
        with opener.open(req) as r: assert json.load(r)==[]
    finally:
        process.terminate();process.wait(timeout=10)
