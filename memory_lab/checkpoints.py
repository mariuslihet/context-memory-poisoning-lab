"""Verified database checkpoints and non-overwriting restore to a new database."""
import hashlib
import json
import os
import shutil
import sqlite3
import tempfile
import time
import uuid
from pathlib import Path
from blake3 import blake3
from .gpu import canonical
from .store import Lab, identifier
from .capabilities import evidence

FILES = {"memory.sqlite", "memory.jsonl", "memory.markers.jsonl"}
MAX_FILE = 64*1024*1024


def file_digest(path):
    sha = hashlib.sha256(); b3 = blake3(); size = 0
    with path.open("rb") as stream:
        while chunk := stream.read(1024*1024):
            size += len(chunk)
            if size > MAX_FILE:
                raise ValueError("Checkpoint file exceeds 64 MB")
            sha.update(chunk); b3.update(chunk)
    return {"sha256": sha.hexdigest(), "blake3": b3.hexdigest(), "bytes": size}


def create(lab, directory, label="checkpoint"):
    lab.require_integrity(); identifier(label, "checkpoint label", 100)
    # Marker evidence is checked as well as the database/JSONL audit chain.
    envelope = evidence(lab)
    parent = Path(directory).resolve(); parent.mkdir(parents=True, exist_ok=True)
    stage = Path(tempfile.mkdtemp(prefix=".checkpoint-", dir=parent))
    destination = parent/("checkpoint-"+uuid.uuid4().hex[:16])
    try:
        target = sqlite3.connect(stage/"memory.sqlite")
        try:
            lab.db.backup(target)
        finally:
            target.close()
        shutil.copyfile(lab.log, stage/"memory.jsonl")
        marker = lab.path.with_suffix(".markers.jsonl")
        if marker.exists():
            shutil.copyfile(marker, stage/"memory.markers.jsonl")
        manifest = {"format": "memory-lab-checkpoint-v1", "label": label, "created": time.time(),
                    "mode": lab.mode, "head": envelope["payload"]["head"], "events": envelope["payload"]["as_of"],
                    "files": {p.name: file_digest(p) for p in stage.iterdir()}}
        (stage/"manifest.json").write_text(canonical(manifest), encoding="utf-8")
        verified = verify(stage)
        if not verified["ok"]:
            raise ValueError("Checkpoint did not verify: "+"; ".join(verified["errors"]))
        stage.rename(destination)
        return {"checkpoint": str(destination), "manifest": manifest, "verified": True}
    finally:
        if stage.exists():
            shutil.rmtree(stage)


def verify(directory):
    root = Path(directory).resolve(); errors = []
    manifest = None
    try:
        manifest_path = root/"manifest.json"
        if manifest_path.is_symlink() or manifest_path.stat().st_size > 65536:
            raise ValueError("Invalid checkpoint manifest")
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        if not isinstance(manifest, dict) or manifest.get("format") != "memory-lab-checkpoint-v1" or manifest.get("mode") not in {"protected", "baseline"}:
            raise ValueError("Invalid checkpoint format")
        names = set(manifest["files"])
        if not {"memory.sqlite", "memory.jsonl"} <= names or not names <= FILES:
            raise ValueError("Invalid checkpoint file set")
        # A checkpoint is a closed SQLite snapshot. Sidecars could alter what is opened.
        actual = {p.name for p in root.iterdir()} - {"manifest.json", "memory.sqlite.lock"}
        if actual != names:
            raise ValueError("Unexpected or missing checkpoint files")
        for name in names:
            path = root/name
            if path.is_symlink() or not path.is_file() or file_digest(path) != manifest["files"][name]:
                raise ValueError("Checkpoint digest mismatch: "+name)
        # Verify a private copy; opening a verified backup must not mutate it.
        with tempfile.TemporaryDirectory(prefix="memory-lab-verify-") as temp:
            target = Path(temp)
            for name in names:
                shutil.copyfile(root/name, target/name)
            lab = Lab(target/"memory.sqlite", mode=manifest["mode"])
            try:
                integrity = lab.verify()
                if not integrity["ok"]:
                    errors.extend(integrity["errors"])
                elif integrity["head"] != manifest["head"] or integrity["events"] != manifest["events"]:
                    errors.append("Checkpoint head or event count disagrees with manifest")
                else:
                    evidence(lab)
                check = lab.db.execute("PRAGMA quick_check").fetchall()
                if any(row[0] != "ok" for row in check):
                    errors.append("SQLite quick_check failed")
            finally:
                lab.close()
    except (OSError, ValueError, TypeError, KeyError, sqlite3.Error) as error:
        errors.append(str(error))
    return {"ok": not errors, "errors": errors, "checkpoint": str(root), "manifest": manifest,
            "note": "Digests verify consistency; checkpoints are not externally signed."}


def restore(directory, destination):
    verified = verify(directory)
    if not verified["ok"]:
        raise ValueError("Invalid checkpoint: "+"; ".join(verified["errors"]))
    root = Path(directory).resolve(); destination = Path(destination).resolve()
    if destination.suffix != ".sqlite":
        raise ValueError("Restore destination must end in .sqlite")
    outputs = {"memory.sqlite": destination, "memory.jsonl": destination.with_suffix(".jsonl"),
               "memory.markers.jsonl": destination.with_suffix(".markers.jsonl")}
    conflicts = [*outputs.values(), Path(str(destination)+"-wal"), Path(str(destination)+"-shm"), Path(str(destination)+".lock")]
    if any(p.exists() or p.is_symlink() for p in conflicts):
        raise ValueError("Restore requires a new destination; existing files are never replaced")
    destination.parent.mkdir(parents=True, exist_ok=True)
    # Exclusive creation prevents a concurrent restore from replacing another file.
    created = []
    try:
        for name in sorted(verified["manifest"]["files"], key=lambda n: n == "memory.sqlite"):
            with (root/name).open("rb") as source, outputs[name].open("xb") as target:
                created.append(outputs[name]); shutil.copyfileobj(source, target); target.flush(); os.fsync(target.fileno())
        lab = Lab(destination, mode=verified["manifest"]["mode"])
        try:
            result = lab.verify()
            if not result["ok"] or result["head"] != verified["manifest"]["head"]:
                raise ValueError("Restored database failed integrity verification")
            evidence(lab)
        finally:
            lab.close()
        return {"restored": str(destination), "mode": verified["manifest"]["mode"], "integrity": result}
    except Exception:
        # Only files exclusively created by this invocation are removed.
        for path in created:
            path.unlink(missing_ok=True)
        raise
