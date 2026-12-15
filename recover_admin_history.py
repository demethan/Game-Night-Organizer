"""Recover count-only game history from a compatible backup; never restore game content."""
import argparse
import sqlite3
from pathlib import Path
import app


def recover(conn, backup_path):
    source = sqlite3.connect(f'file:{Path(backup_path).resolve()}?mode=ro', uri=True)
    source.row_factory = sqlite3.Row
    try:
        # IDs are only reusable when the backup agrees with surviving game identities.
        for game in source.execute('SELECT id, code FROM games'):
            current = conn.execute('SELECT code FROM games WHERE id=?', (game['id'],)).fetchone()
            if current and current['code'] != game['code']:
                raise ValueError('Backup game IDs do not match the current database')
        matched = set()
        for user in source.execute('SELECT id, name, created_at FROM users'):
            current = conn.execute('SELECT name, created_at FROM users WHERE id=?', (user['id'],)).fetchone()
            if current and tuple(current) == (user['name'], user['created_at']):
                matched.add(user['id'])
        before = conn.total_changes
        for game in source.execute('SELECT id, organizer_id, created_at FROM games'):
            if game['organizer_id'] in matched:
                conn.execute('INSERT INTO game_management_history VALUES(?,?,1,?) ON CONFLICT(game_id,user_id) DO UPDATE SET is_creator=1',
                             (game['id'],game['organizer_id'],game['created_at']))
        for co in source.execute('SELECT g.id, co.user_id, g.created_at FROM games g JOIN game_co_organizers co ON co.game_id=g.id'):
            if co['user_id'] in matched:
                conn.execute('INSERT OR IGNORE INTO game_management_history VALUES(?,?,0,?)',tuple(co))
        return conn.total_changes-before
    finally:
        source.close()


if __name__ == '__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--database',required=True)
    parser.add_argument('--backup',required=True)
    args=parser.parse_args()
    app.DB_PATH=Path(args.database)
    app.init_db()
    c=app.get_db()
    try:
        recover(c,args.backup)
        c.commit()
        for row in app.admin_user_rows(c):
            if row['name'].lower()=='jessy':
                print({key:row[key] for key in ('name','created_count','coorganized_count','game_count','deleted_count','last_known_activity')})
    finally:
        c.close()
