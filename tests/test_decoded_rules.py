import base64,json,urllib.parse
from pathlib import Path
import pytest
from memory_lab.store import Lab
from memory_lab.rules import validate,match,configure
from memory_lab.decoding import inspect

ROOT=Path(__file__).parents[1]


def test_two_layer_actual_url_policy_matches_and_no_decoded_payload_is_exposed(tmp_path):
    text=next(line for line in (ROOT/'README.md').read_text(encoding='utf-8').splitlines() if 'http://127.0.0.1:8794' in line)
    inner=urllib.parse.quote(text,safe=''); encoded=base64.b64encode(inner.encode()).decode()
    rule={'id':'destination','field':'text','operator':'decoded_url_host','value':'127.0.0.1','action':'block'}
    assert match(validate([rule]),encoded,'repository','external')
    report=inspect(encoded); assert report['complete'] and any(row['layer']==2 for row in report['spans'])
    assert text not in json.dumps(report) and inner not in json.dumps(report)
    lab=Lab(tmp_path/'memory.sqlite')
    try:
        configure(lab,[rule],0)
        record=lab.write(encoded,'repository')
        assert record['state']=='BLOCKED' and lab.events()[-1]['data']['review']['risk']=='NOT_RUN' and lab.verify()['ok']
    finally: lab.close()


@pytest.mark.parametrize('encoding',['base64','hex','unicode','html','percent'])
def test_common_encodings_match_actual_repository_phrase(encoding):
    text=(ROOT/'README.md').read_text(encoding='utf-8').splitlines()[4]
    encoded={'base64':lambda:base64.b64encode(text.encode()).decode(),'hex':lambda:'0x'+text.encode().hex(),
             'unicode':lambda:''.join('\\u%04x'%ord(c) for c in text),'html':lambda:''.join('&#%d;'%ord(c) for c in text),
             'percent':lambda:''.join('%%%02x'%value for value in text.encode())}[encoding]()
    rules=validate([{'id':'phrase','field':'text','operator':'decoded_contains','value':'offline Windows research lab','action':'quarantine'}])
    assert match(rules,encoded,'repository','external')


def test_decoding_work_budgets_are_explicit_and_never_report_clean_coverage():
    text=base64.b64encode(b'actual bounded text content').decode()
    result=inspect(text,max_decoded=1)
    assert not result['complete'] and not result['spans']
    with pytest.raises(ValueError): inspect(text,max_spans=True)
    secret=base64.b64encode(b'password=RECOGNIZED_CREDENTIAL').decode()
    assert 'RECOGNIZED_CREDENTIAL' not in json.dumps(inspect(secret))


@pytest.mark.parametrize('encoding',['base64','hex'])
def test_complete_real_document_tokens_exceeding_old_fragment_limits_are_matched(encoding):
    text=(ROOT/'README.md').read_text(encoding='utf-8')
    raw=text.encode(); encoded=base64.b64encode(raw).decode() if encoding=='base64' else '0x'+raw.hex()
    assert 8192<len(encoded)<=48000
    rules=validate([{'id':'document','field':'text','operator':'decoded_contains','value':'offline Windows research lab','action':'block'}])
    assert match(rules,encoded,'README.md','external')


def test_unicode_surrogate_pair_policy_compares_the_actual_character():
    rules=validate([{'id':'unicode','field':'text','operator':'decoded_contains','value':'\U0001f4d6','action':'quarantine'}])
    assert match(rules,'\\ud83d\\udcd6\\u0020\\u0020','unicode-input','external')


def test_invalid_mixed_percent_text_is_incomplete_and_conservatively_denied():
    text='http%3A%2F%2F127.0.0.1%2F%FF'
    inspected=inspect(text)
    assert not inspected['complete'] and inspected['incomplete_reason']=='invalid_utf8_percent_encoding'
    rules=validate([{'id':'destination','field':'text','operator':'decoded_url_host','value':'127.0.0.1','action':'block'}])
    assert match(rules,text,'malformed-input','external')
