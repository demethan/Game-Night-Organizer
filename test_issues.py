import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from starlette.requests import Request
import app as a


class IssueTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        a.DB_PATH = Path(self.tmp.name) / 'test.db'
        a.init_db()
        self.request = Request({'type': 'http', 'method': 'GET', 'path': '/', 'headers': [], 'query_string': b'', 'scheme': 'https', 'server': ('example.org', 443), 'session': {}})
        self.login = patch.object(a, 'require_login', return_value=2)
        self.login.start()
        self.csrf = patch.object(a, 'verify_csrf', return_value=True)
        self.csrf.start()
        self.sms = patch.object(a, 'send_logicv_sms', return_value=(True, 'test accepted'))
        self.send = self.sms.start()
        c = a.get_db()
        for i in (1, 2, 3):
            c.execute("INSERT INTO users(id,email,password_hash,name,created_at) VALUES (?,?,?,?,?)", (i,f'{i}@example.org','unused',f'User {i}','2026-01-01'))
            a.ensure_organizer_invitee(c, i, f'416555000{i}', f'Person {i}')
            c.execute("INSERT INTO organizer_invitee_lists(id,organizer_id,name,created_at,updated_at) VALUES (?,?,?,'2026-01-01','2026-01-01')", (i,i,f'List {i}'))
            c.execute("INSERT INTO organizer_invitee_list_members(list_id,phone,name,created_at,updated_at) VALUES (?,?,?,'2026-01-01','2026-01-01')", (i,f'416555000{i}',f'Person {i}'))
        c.execute("INSERT INTO games(id,organizer_id,code,title,location,game_date,game_time,total_players,created_at) VALUES(1,1,'testgame','Test','Here','2099-12-31','19:00',10,'2026-01-01T00:00:00')")
        c.execute("INSERT INTO game_co_organizers(game_id,user_id,invited_by,created_at) VALUES(1,2,1,'2026-01-01')")
        c.commit()
        c.close()

    def tearDown(self):
        self.sms.stop()
        self.csrf.stop()
        self.login.stop()
        self.tmp.cleanup()

    def test_56_coorganizer_sees_own_lists_and_contacts(self):
        with patch.object(a.templates, 'TemplateResponse', side_effect=lambda template, context: context):
            context = a.view_game(self.request, 1)
        self.assertEqual([r['id'] for r in context['invitee_lists']], [2])
        self.assertEqual([r['phone'] for r in context['invitee_directory']], ['4165550002'])

    def test_56_list_send_is_scoped_and_deduplicated_with_single_contact(self):
        response = a.send_sms_invites_to_lists(self.request, 1, [1,2,3], '', '4165550002', 'csrf')
        self.assertIn('success=', response.headers['location'])
        self.assertEqual(self.send.call_count, 1)
        self.assertEqual(self.send.call_args.args[0], '+14165550002')
        c = a.get_db()
        self.assertEqual(c.execute('SELECT organizer_id FROM organizer_invitees WHERE id=(SELECT invitee_id FROM rsvps)').fetchone()[0], 1)
        c.close()

    def test_53_single_contact_and_reject_foreign_contact(self):
        response = a.send_sms_invites_to_lists(self.request, 1, [], '', '4165550003', 'csrf')
        self.assertIn('Contact%20not%20found', response.headers['location'])
        self.send.assert_not_called()
        a.send_sms_invites_to_lists(self.request, 1, [], '', '4165550002', 'csrf')
        self.send.assert_called_once()

    def test_56_nonmanager_cannot_send(self):
        with patch.object(a, 'require_login', return_value=3):
            response = a.send_sms_invites_to_lists(self.request, 1, [3], '', '', 'csrf')
        self.assertEqual(response.headers['location'], '/dashboard')
        self.send.assert_not_called()

    def test_51_failed_invite_retries_then_finishes(self):
        c = a.get_db()
        a.record_sms_outbound(c, 1, '4165550002', 'invite', 'Neutral invitation', False, 'timeout')
        c.execute("UPDATE sms_invite_retries SET due_at='2000-01-01'")
        c.commit()
        c.close()
        a.retry_due_invites()
        c = a.get_db()
        row = c.execute('SELECT * FROM sms_invite_retries').fetchone()
        self.assertEqual((row['state'], row['attempts'], row['body']), ('done', 1, ''))
        c.close()

    def test_51_retry_limit_and_opt_out(self):
        self.send.return_value = (False, 'test failure')
        c = a.get_db()
        a.record_sms_outbound(c, 1, '4165550002', 'invite', 'Neutral invitation', False, 'timeout')
        c.commit()
        for _ in range(3):
            c.execute("UPDATE sms_invite_retries SET due_at='2000-01-01'")
            c.commit()
            a.retry_due_invites()
        row = c.execute('SELECT * FROM sms_invite_retries').fetchone()
        self.assertEqual((row['state'], row['attempts']), ('failed', 3))
        self.assertEqual(self.send.call_count, 3)
        a.record_sms_outbound(c, 1, '4165550002', 'invite', 'Another invitation', False, 'timeout')
        c.execute("INSERT INTO sms_opt_outs(phone,created_at) VALUES('4165550002','2026-01-01')")
        c.execute("UPDATE sms_invite_retries SET due_at='2000-01-01'")
        c.commit()
        a.retry_due_invites()
        self.assertEqual(self.send.call_count, 3)
        c.close()

    def test_52_manual_player_excluded_from_response_competition(self):
        c = a.get_db()
        for i, source in [(1,'organizer'), (2,'web')]:
            c.execute("INSERT INTO rsvps(game_id,name,phone,status,created_at,first_responded_at,response_source,response_rank_excluded) VALUES(1,?,?,'IN',?,?,?,?)", (f'Person {i}',f'416555000{i}',f'2026-01-01T00:00:0{i}',f'2026-01-01T00:00:0{i}',source,int(i==1)))
        c.commit()
        payload = a.host_snapshot_payload(c, c.execute('SELECT * FROM games').fetchone())
        people = {p['name']:p for p in payload['players']}
        self.assertIsNone(people['Person 1']['response_rank'])
        self.assertIsNone(people['Person 1']['response_elapsed_ms'])
        self.assertEqual(people['Person 2']['response_rank'], 1)
        c.close()

    def test_55_audit_chronology_search_and_date_filter(self):
        c = a.get_db()
        a.record_rsvp_audit(c,1,None,'Alice','4165550002','IN','INVITED','IN','web',None,None,None)
        a.record_game_event(c,1,'seat','Seats assigned')
        c.commit()
        c.close()
        with patch.object(a.templates, 'TemplateResponse', side_effect=lambda template, context: context):
            context = a.game_event_log(self.request,1,kind='rsvp',q='Alice',order='asc')
            self.assertEqual(context['total'],1)
            self.assertEqual(context['events'][0]['person'],'Alice')
            self.assertIn('INVITED -> IN',context['events'][0]['message'])
            context = a.game_event_log(self.request,1,start='2099-01-01')
            self.assertEqual(context['total'],0)

    def test_54_full_width_and_single_invite_template(self):
        css = (a.BASE_DIR/'static/styles.css').read_text()
        self.assertIn('.app.event-log-app { max-width: none; }',css)
        self.assertIn('overflow-x: auto',css)
        template = (a.BASE_DIR/'templates/game_view.html').read_text()
        self.assertIn('name="invite_phone"',template)


if __name__ == '__main__':
    unittest.main(verbosity=2)
