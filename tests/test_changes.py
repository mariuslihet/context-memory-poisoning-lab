import pytest
from memory_lab.store import Lab
from memory_lab.changes import changes
from memory_lab.sessions import open_session, forget_session
from memory_lab.policy import configure


def test_scoped_pagination_does_not_skip_revisions_or_leak_private_content(tmp_path):
    lab=Lab(tmp_path/'feed.sqlite',mode='baseline')
    try:
        a=lab.write('Namespace policy.','policy',channel='user',namespace='alpha')
        private=lab.write('Private session note.','private',channel='user',namespace='alpha',session='private',scope='session')
        other=lab.write('Other namespace.','other',channel='user',namespace='beta')
        lab.rollback(a['id'])
        configure(lab,{'max_context_chars':512},namespace='alpha')
        before=len(lab.events()); cursor=None; received=[]
        while True:
            page=changes(lab,'alpha','reader',cursor,limit=1)
            received+=page['changes']; cursor=page['cursor']
            assert private['id'] not in str(page) and other['id'] not in str(page)
            assert 'Namespace policy.' not in str(page)
            if not page['has_more']: break
        revisions=[e['record'] for e in received if 'record' in e]
        assert [(r['id'],r['rev']) for r in revisions]==[(a['id'],1),(a['id'],2)]
        assert received[-1]['kind']=='policy_change'
        assert not changes(lab,'alpha','reader',cursor)['changes']
        lab.write('New policy note.','new',channel='user',namespace='alpha')
        newer=changes(lab,'alpha','reader',cursor,include_content=True)
        assert newer['changes'][0]['record']['text']=='New policy note.'
        assert len(lab.events())==before+1
    finally: lab.close()


def test_cursor_rejects_changed_history_and_cross_scope_reuse(tmp_path):
    lab=Lab(tmp_path/'cursor.sqlite')
    try:
        lab.write('Architecture.','architecture',namespace='alpha')
        page=changes(lab,'alpha','reader')
        cursor=page['cursor']
        with pytest.raises(ValueError,match='different'): changes(lab,'beta','reader',cursor)
        with pytest.raises(ValueError,match='different'): changes(lab,'alpha','other',cursor)
        with pytest.raises(ValueError,match='matches'): changes(lab,'alpha','reader',dict(cursor,hash='0'*64))
        with pytest.raises(ValueError,match='beyond'): changes(lab,'alpha','reader',dict(cursor,seq=999))
    finally: lab.close()


def test_session_lifecycle_feed_is_scoped_and_contains_no_reason_text(tmp_path):
    lab=Lab(tmp_path/'sessions.sqlite')
    try:
        open_session(lab,session='reader'); open_session(lab,session='private')
        forget_session(lab,'reader','Operator reason remains in audit storage')
        page=changes(lab,session='reader')
        assert [e['kind'] for e in page['changes']]==['session_open','session_forget']
        assert 'private' not in str(page) and 'Operator reason' not in str(page)
    finally: lab.close()


def test_incident_feed_scopes_private_case_metadata_and_omits_notes(tmp_path):
    from memory_lab.incidents import open_case,update
    lab=Lab(tmp_path/'incident-feed.sqlite')
    try:
        private=lab.quarantine('Actual session evidence.','private',session='private',scope='session')
        case=open_case(lab,[private['id']],'Private investigation','Operator private note',session='private',case_id='private-case')
        update(lab,case['case_id'],1,'Private resolution note',session='private',status='RESOLVED')
        other=changes(lab,session='other')
        assert case['case_id'] not in str(other) and private['id'] not in str(other)
        own=changes(lab,session='private')
        assert [e['kind'] for e in own['changes'] if e['kind'].startswith('incident_')]==['incident_open','incident_update']
        assert 'Operator private note' not in str(own) and 'Private resolution note' not in str(own)
    finally: lab.close()
