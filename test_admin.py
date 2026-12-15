import unittest
from unittest.mock import patch
import app as a
import test_issues


class AdminTests(unittest.TestCase):
    setUp = test_issues.IssueTests.setUp
    tearDown = test_issues.IssueTests.tearDown

    def test_counts_include_history_without_double_counting_owner(self):
        c=a.get_db()
        c.execute("INSERT INTO game_co_organizers(game_id,user_id,created_at) VALUES(1,1,'2026-01-01')")
        rows={r['id']:r for r in a.admin_user_rows(c)}
        self.assertEqual((rows[1]['created_count'],rows[1]['coorganized_count'],rows[1]['game_count']), (1,0,1))
        self.assertEqual((rows[2]['created_count'],rows[2]['coorganized_count'],rows[2]['game_count']), (0,1,1))
        c.execute('UPDATE games SET is_cancelled=1 WHERE id=1')
        row=a.admin_user_rows(c)[0]
        rows={r['id']:r for r in a.admin_user_rows(c)}
        self.assertEqual((rows[1]['cancelled_count'],rows[1]['upcoming_count']), (1,0))
        c.execute('DELETE FROM games WHERE id=1')
        rows={r['id']:r for r in a.admin_user_rows(c)}
        self.assertEqual((rows[1]['game_count'],rows[1]['deleted_count']), (1,1))
        c.close()

    def test_recover_deleted_creation_audit_and_idempotent_migration(self):
        c=a.get_db()
        a.record_game_event(c, 98, 'game','Game created',detail='organizer_id=1; date=2026-01-01')
        a.record_game_event(c, 99, 'game','Game created',detail='organizer_id=999; date=2026-01-01')
        c.commit(); c.close()
        a.init_db(); a.init_db()
        c=a.get_db()
        rows={r['id']:r for r in a.admin_user_rows(c)}
        self.assertEqual((rows[1]['game_count'], rows[1]['deleted_count']), (2,1))
        self.assertEqual(c.execute('SELECT COUNT(*) FROM game_management_history WHERE user_id=999').fetchone()[0],0)
        c.close()

    def test_login_and_throttled_activity_excluding_background_refresh(self):
        self.login.stop()
        c=a.get_db(); user=c.execute('SELECT * FROM users WHERE id=1').fetchone(); c.close()
        a.complete_login_session(self.request,user)
        c=a.get_db()
        row=c.execute('SELECT * FROM users WHERE id=1').fetchone()
        self.assertEqual(row['last_login_at'], row['last_used_at'])
        first=row['last_used_at']
        a.require_login(self.request)
        self.assertEqual(c.execute('SELECT last_used_at FROM users WHERE id=1').fetchone()[0],first)
        c.execute("UPDATE users SET last_used_at='2000-01-01'"); c.commit()
        from starlette.requests import Request
        a.require_login(Request({**self.request.scope, 'path':'/games/1/snapshot'}))
        self.assertEqual(c.execute('SELECT last_used_at FROM users WHERE id=1').fetchone()[0],'2000-01-01')
        a.require_login(Request({**self.request.scope, 'path':'/dashboard'}))
        self.assertNotEqual(c.execute('SELECT last_used_at FROM users WHERE id=1').fetchone()[0],'2000-01-01')
        c.close()

    def test_admin_renders_and_does_not_disclose_password_hash(self):
        self.request.session.update(user_id=1,is_admin=1)
        response=a.admin_dashboard(self.request)
        self.assertEqual(response.status_code,200)
        self.assertIn(b'Total managed',response.body)
        self.assertIn(b'Not recorded',response.body)
        c=a.get_db()
        self.assertNotIn('password_hash',a.admin_user_rows(c)[0].keys())
        c.close()

    def test_activity_filters_separate_unknown_from_older(self):
        from starlette.requests import Request
        c=a.get_db()
        rows=a.admin_user_rows(c)
        older=a.admin_context(Request({**self.request.scope,'query_string':b'usage=older'}),rows)
        unknown=a.admin_context(Request({**self.request.scope,'query_string':b'usage=unknown'}),rows)
        self.assertEqual([r['id'] for r in older['users']], [1])
        self.assertEqual({r['id'] for r in unknown['users']}, {2,3})
        self.assertEqual(older['users'][0]['activity_source'],'Game created')
        c.close()

    def test_backup_recovery_is_idempotent(self):
        import sqlite3
        from pathlib import Path
        from recover_admin_history import recover
        c=a.get_db()
        backup=Path(self.tmp.name)/'backup.db'
        dest=sqlite3.connect(backup); c.backup(dest); dest.close()
        c.execute('DELETE FROM games WHERE id=1')
        c.execute('DELETE FROM game_management_history')
        recover(c,backup); recover(c,backup)
        rows={r['id']:r for r in a.admin_user_rows(c)}
        self.assertEqual((rows[1]['created_count'],rows[1]['deleted_count']), (1,1))
        self.assertEqual(rows[2]['coorganized_count'],1)
        c.close()


if __name__=='__main__':
    unittest.main(verbosity=2)
