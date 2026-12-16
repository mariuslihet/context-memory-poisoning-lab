"""Run from the project root while the local service is running."""
import json
import sys
import uuid
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from memory_lab.client import Client


def main():
    client=Client(namespace="example-"+uuid.uuid4().hex[:8])
    client.start("Python integration example")
    try:
        fact=client.remember("notebook color","The notebook is teal.",confirmed=True,request_id="notebook-v1")
        if fact["state"]!="ACTIVE":
            print(json.dumps({"decision":fact["state"],"reasons":fact["reasons"]},indent=2)); return 2
        answer=client.ask("What color is the notebook?",context_chars=800)
        print(json.dumps({"response":answer["response"],"citations":answer["citations"],"context":answer["context"]},indent=2))
        return 0 if answer["response"] else 2
    finally:
        client.close()


if __name__=="__main__":
    raise SystemExit(main())
