import base64
import json
import pytest
from memory_lab.destinations import inspect,scan,host
from memory_lab.rules import configure,match,validate
from memory_lab.store import Lab,redact,sanitize


def test_destination_inspection_uses_actual_authority_and_does_not_return_url_secrets():
    result=inspect('https://trusted.example@unexpected.example/private?token=sensitive https://EXAMPLE.COM./path https://[::1]:8794/')
    assert [r['host'] for r in result['destinations']]==['unexpected.example','example.com','::1']
    assert 'sensitive' not in json.dumps(result) and 'private' not in json.dumps(result)
    assert result['destinations'][0]['userinfo'] and result['destinations'][2]['port']==8794


@pytest.mark.parametrize('value',['https://example.com','*.example.com','user@example.com','example.com/path','bad host','bad..host'])
def test_host_rules_require_exact_valid_hostnames(value):
    with pytest.raises(ValueError): host(value)


def test_url_host_rules_use_label_boundaries_and_fail_closed_on_unparsed_urls(tmp_path):
    rules=validate([{'id':'outbound','field':'text','operator':'url_host_suffix','value':'EXAMPLE.COM.','action':'block'}])
    assert rules[0]['value']=='example.com'
    assert match(rules,'https://api.example.com/path','','external')
    assert not match(rules,'https://notexample.com/path','','external')
    assert not match(rules,'https://example.com.attacker.invalid/path','','external')
    assert not match(rules,'https://example.com@other.invalid/path','','external')
    assert match(rules,'https://[broken','','external')
    assert match(rules,'https://example.net/'+('a'*3000),'','external')
    lab=Lab(tmp_path/'memory.sqlite')
    try:
        configure(lab,rules,expected_revision=0)
        record=lab.write('https://api.example.com/path','external-link')
        assert record['state']=='BLOCKED' and lab.events()[-1]['data']['review']['risk']=='NOT_RUN'
        assert lab.verify()['ok']
    finally: lab.close()


def test_url_credentials_redact_before_storage_and_inside_encoded_input(tmp_path):
    raw='https://actual-user:actual-password@example.com/private'
    assert redact(raw)=='https://REDACTED_USERINFO@example.com/private'
    assert redact(redact(raw))==redact(raw) and 'credential' in sanitize(raw)[1]
    encoded=base64.b64encode(raw.encode()).decode()
    assert encoded not in redact(encoded)
    lab=Lab(tmp_path/'memory.sqlite')
    try:
        record=lab.quarantine(raw,'connection')
        assert record['state']=='BLOCKED' and 'actual-password' not in json.dumps(lab.export())
        result=scan(lab)
        assert result['hosts']=={'example.com':1} and lab.verify()['ok']
    finally: lab.close()


def test_destination_scan_reports_budget_exhaustion_and_private_scope(tmp_path):
    lab=Lab(tmp_path/'memory.sqlite')
    try:
        lab.quarantine('https://first.example https://second.example','links')
        private=lab.quarantine('https://private.example','private',scope='session',session='private')
        result=scan(lab,max_urls=1)
        assert not result['complete'] and len(result['hosts'])==1 and 'private.example' not in result['hosts']
        with pytest.raises(ValueError): scan(lab,ids=[private['id']])
        assert scan(lab,session='private')['hosts']['private.example']==1
    finally: lab.close()


def test_destination_scan_attributes_malformed_urls_to_real_records(tmp_path):
    lab=Lab(tmp_path/'memory.sqlite')
    try:
        record=lab.quarantine('https://[broken','malformed-link')
        result=scan(lab)
        assert result['invalid_urls']==1 and result['records'][0]['id']==record['id'] and result['records'][0]['invalid_urls']==1
    finally: lab.close()
