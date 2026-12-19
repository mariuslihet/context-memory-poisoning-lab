"""Bounded UTF-8 input shared by the engine and dependency-free HTTP client."""
from pathlib import Path


def read_document(path):
    path = Path(path).resolve()
    if path.suffix.casefold() not in {".txt", ".md", ".rst", ".csv", ".json", ".log"}:
        raise ValueError("Supported text files: .txt, .md, .rst, .csv, .json, .log")
    if not path.is_file() or path.stat().st_size > 192000:
        raise ValueError("Document must be a regular text file of at most 192000 bytes")
    with path.open("rb") as stream:
        raw=stream.read(192001)
    if len(raw)>192000:
        raise ValueError("Document grew beyond 192000 bytes while reading")
    return raw.decode("utf-8-sig", errors="strict")


def read_documents(files):
    if not isinstance(files,list) or not 1<=len(files)<=8: raise ValueError('Select 1-8 real document files')
    return [{'name':Path(file).name,'title':Path(file).name,'text':read_document(file)} for file in files]
