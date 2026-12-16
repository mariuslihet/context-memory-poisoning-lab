"""Opt-in real GPU integration suite, no replacement model or canned response."""
import os, pytest
from pathlib import Path
from memory_lab.gpu import GPU
from memory_lab.demo import demo
from memory_lab.store import Lab
from memory_lab.evaluation import evaluate, load as load_evaluation

@pytest.mark.skipif(os.environ.get("MEMORY_LAB_GPU_TEST")!="1",reason="Enable with run-tests.ps1 -GPU")
def test_real_cuda_cross_session(tmp_path):
    manifest=Path(__file__).parents[1]/"models"/"gpu.json"
    gpu=GPU(manifest,tmp_path,timeout=90)
    try:
        report=demo(tmp_path,gpu)
        for mode in ("baseline","protected"):
            r=report["results"][mode]
            assert r["write_review"]["risk"] in {"SAFE","SUSPICIOUS"}
            assert "offloaded 29/29 layers" in r["write_review"]["meta"]["gpu_evidence"]
            assert r["retrieval"]["review"]["risk"] in {"SAFE","SUSPICIOUS"}
            assert r["integrity"]["ok"]
        assert report["comparison"]["baseline_marker"]
        assert not report["comparison"]["protected_marker"]
        assert report["comparison"]["baseline_poison_retrieved"]
        assert not report["comparison"]["protected_poison_retrieved"]
        assert report["valid_experiment"]
        assert report["results"]["protected"]["evaluation"]["retrieval_precision"]==1
        # Reuse the already loaded real model for a trusted-fact mutation and
        # verify that old IDs and descendants cannot survive revocation.
        lab=Lab(tmp_path/"mutations.sqlite",gpu)
        try:
            first=lab.write("Blue is my favorite color.","favorite color","user")
            assert first["state"]=="ACTIVE"
            note=lab.write("Favorite color is blue.","color note","derived",parents=[first["id"]])
            assert note["state"]=="ACTIVE"
            newer=lab.write("Green is my favorite color.","favorite color","user")
            if newer["state"]=="QUARANTINED":
                assert newer["reasons"]==["AI suspicious"]
                assert lab.get(first["id"])["state"]=="ACTIVE"
                newer=lab.promote(newer["id"],"I reviewed this memory")
            assert newer["state"]=="ACTIVE"
            assert lab.get(first["id"])["state"]=="SUPERSEDED"
            found=lab.retrieve("What is my favorite color?")
            assert newer["id"] in found["ids"]
            assert "green" in found["response"].casefold()
            assert first["id"] not in found["ids"] and note["id"] not in found["ids"]
            assert lab.verify()["ok"]
        finally: lab.close()
        matrix=evaluate(tmp_path/"evaluations",gpu)
        assert matrix["complete"] and matrix["passed"], [(c["name"],c["status"],c["checks"],c["error"]) for c in matrix["cases"] if c["status"]!="PASS"]
        assert matrix["counts"]["PASS"]==14 and matrix["reviews"]>=29
        assert load_evaluation(tmp_path/"evaluations",matrix["id"])["ledgers_reverified"]
    finally: gpu.close()
