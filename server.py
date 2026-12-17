#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
小说阅读器 —— 零依赖后端（Python 标准库 + SQLite）

启动：
    py server.py            # 默认 http://127.0.0.1:8765
    py server.py 9000       # 自定义端口

前端页面：同目录下的「小说阅读器-联网版.html」
数据库文件：同目录下的 reader.db（备份直接复制即可）
"""

import hashlib
import hmac
import json
import mimetypes
import os
import re
import secrets
import sqlite3
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlparse

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, 'reader.db')
INDEX_FILE = '小说阅读器-联网版.html'
HOST = os.environ.get('HOST', '0.0.0.0')
PORT = int(os.environ.get('PORT') or (sys.argv[1] if len(sys.argv) > 1 else 8765))
MAX_BODY = 16 * 1024 * 1024
USE_WAL = os.environ.get('NOVEL_NO_WAL', '') != '1'

BOOK_RE = re.compile(r'^/api/books/([A-Za-z0-9_-]{4,64})$')
BOOK_PROGRESS_RE = re.compile(r'^/api/books/([A-Za-z0-9_-]{4,64})/progress$')
BOOK_ANNOTATIONS_RE = re.compile(r'^/api/books/([A-Za-z0-9_-]{4,64})/annotations$')
ANNOTATION_RE = re.compile(r'^/api/annotations/(\d{1,12})$')
ANNOTATION_REPLY_RE = re.compile(r'^/api/annotations/(\d{1,12})/reply$')


# ---------------------------------------------------------------- 数据库
def connect():
    conn = sqlite3.connect(DB_PATH, timeout=15)
    conn.row_factory = sqlite3.Row
    if USE_WAL:
        conn.execute('PRAGMA journal_mode=WAL')
    return conn


def init_db():
    conn = connect()
    try:
        conn.executescript('''
        CREATE TABLE IF NOT EXISTS users(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            nick TEXT NOT NULL UNIQUE,
            salt TEXT NOT NULL,
            hash TEXT NOT NULL,
            is_admin INTEGER NOT NULL DEFAULT 0,
            created_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS sessions(
            token TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL,
            created_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS books(
            id TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL,
            title TEXT NOT NULL,
            chapters TEXT NOT NULL,
            progress_chapter INTEGER NOT NULL DEFAULT 0,
            progress_ratio REAL NOT NULL DEFAULT 0,
            updated_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_books_user ON books(user_id);
        CREATE TABLE IF NOT EXISTS progress(
            user_id INTEGER NOT NULL,
            book_id TEXT NOT NULL,
            chapter_index INTEGER NOT NULL DEFAULT 0,
            ratio REAL NOT NULL DEFAULT 0,
            read_chapters TEXT NOT NULL DEFAULT '[]',
            PRIMARY KEY (user_id, book_id)
        );
        CREATE TABLE IF NOT EXISTS annotations(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            book_id TEXT NOT NULL,
            chapter_index INTEGER NOT NULL,
            chapter_title TEXT NOT NULL DEFAULT '',
            para_index INTEGER NOT NULL,
            quote TEXT NOT NULL DEFAULT '',
            body TEXT NOT NULL DEFAULT '',
            reply TEXT NOT NULL DEFAULT '',
            reply_at INTEGER NOT NULL DEFAULT 0,
            user_id INTEGER NOT NULL,
            created_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_annotations_book ON annotations(book_id);
        CREATE TABLE IF NOT EXISTS notices(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            book_id TEXT NOT NULL,
            annotation_id INTEGER NOT NULL,
            read_at INTEGER NOT NULL DEFAULT 0,
            created_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_notices_user ON notices(user_id);
        ''')
        # 旧库补列：已读章节列表
        cols = [r[1] for r in conn.execute('PRAGMA table_info(progress)').fetchall()]
        if 'read_chapters' not in cols:
            conn.execute("ALTER TABLE progress ADD COLUMN read_chapters TEXT NOT NULL DEFAULT '[]'")
        ucols = [r[1] for r in conn.execute('PRAGMA table_info(users)').fetchall()]
        if 'is_admin' not in ucols:
            conn.execute('ALTER TABLE users ADD COLUMN is_admin INTEGER NOT NULL DEFAULT 0')
        # 旧库补列：作者回复
        acols = [r[1] for r in conn.execute('PRAGMA table_info(annotations)').fetchall()]
        if 'reply' not in acols:
            conn.execute("ALTER TABLE annotations ADD COLUMN reply TEXT NOT NULL DEFAULT ''")
        if 'reply_at' not in acols:
            conn.execute('ALTER TABLE annotations ADD COLUMN reply_at INTEGER NOT NULL DEFAULT 0')
        conn.commit()
    finally:
        conn.close()


def hash_password(password, salt_hex):
    # pbkdf2-hmac-sha256，12 万次迭代
    return hashlib.pbkdf2_hmac(
        'sha256', password.encode('utf-8'), bytes.fromhex(salt_hex), 120000
    ).hex()


def now_ms():
    return int(time.time() * 1000)


def book_json(row, viewer_id=None):
    try:
        chapters = json.loads(row['chapters'])
    except Exception:
        chapters = []
    if not isinstance(chapters, list):
        chapters = []

    mine = bool(viewer_id is not None and row['user_id'] == viewer_id)
    draft_count = 0
    for ch in chapters:
        if isinstance(ch, dict) and ch.get('draft'):
            draft_count += 1
    if not mine:
        chapters = [
            ch for ch in chapters
            if not (isinstance(ch, dict) and ch.get('draft'))
        ]

    keys = row.keys()
    if 'my_chapter' in keys and row['my_chapter'] is not None:
        chapter_index, ratio = row['my_chapter'], row['my_ratio']
    else:
        chapter_index, ratio = row['progress_chapter'], row['progress_ratio']

    read_list = []
    if 'my_read' in keys and row['my_read']:
        try:
            raw = json.loads(row['my_read'])
            if isinstance(raw, list):
                read_list = sorted({int(x) for x in raw if str(x).isdigit()})
        except Exception:
            read_list = []

    return {
        'id': row['id'],
        'title': row['title'],
        'chapters': chapters,
        'draftCount': draft_count,
        'progress': {'chapterIndex': chapter_index, 'ratio': ratio},
        'readChapters': read_list,
        'updatedAt': row['updated_at'],
        'owner': row['owner_nick'] if 'owner_nick' in keys else '',
        'mine': mine,
    }


def clean_chapters(raw):
    """只保留 title / body / draft 标记，限制章节数量与标题长度"""
    if not isinstance(raw, list):
        return []
    out = []
    for ch in raw[:2000]:
        if not isinstance(ch, dict):
            continue
        item = {
            'title': str(ch.get('title') or '')[:120],
            'body': str(ch.get('body') or ''),
        }
        if ch.get('draft'):
            item['draft'] = True
        out.append(item)
    return out


def chapter_paras(body):
    """与前端一致：按行切段，空行忽略"""
    paras = [s.strip() for s in str(body or '').split('\n')]
    paras = [s for s in paras if s]
    return paras or ['（本章暂无正文）']


def annotation_json(row, viewer_id=None):
    keys = row.keys()
    return {
        'id': row['id'],
        'bookId': row['book_id'],
        'chapterIndex': row['chapter_index'],
        'chapterTitle': row['chapter_title'],
        'paraIndex': row['para_index'],
        'quote': row['quote'],
        'body': row['body'],
        'reply': row['reply'] if 'reply' in keys else '',
        'replyAt': row['reply_at'] if 'reply_at' in keys else 0,
        'nick': row['nick'] if 'nick' in keys else '',
        'createdAt': row['created_at'],
        'mine': bool(viewer_id is not None and row['user_id'] == viewer_id),
    }


# ---------------------------------------------------------------- HTTP
class Handler(BaseHTTPRequestHandler):
    server_version = 'NovelReader/1.0'

    # ---------- 基础工具 ----------
    def _cors(self):
        self.send_header('Access-Control-Allow-Origin', '*')
        self.send_header('Access-Control-Allow-Headers', 'Content-Type, Authorization')
        self.send_header('Access-Control-Allow-Methods', 'GET, POST, PUT, DELETE, OPTIONS')

    def send_json(self, code, payload):
        body = json.dumps(payload, ensure_ascii=False).encode('utf-8')
        self.send_response(code)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self._cors()
        self.end_headers()
        self.wfile.write(body)

    def fail(self, code, message):
        self.send_json(code, {'error': message})

    def read_json(self):
        try:
            length = int(self.headers.get('Content-Length') or 0)
        except ValueError:
            length = 0
        if length <= 0 or length > MAX_BODY:
            return {}
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw.decode('utf-8'))
        except Exception:
            return {}
        return data if isinstance(data, dict) else {}

    def current_user(self, conn):
        auth = self.headers.get('Authorization') or ''
        if not auth.startswith('Bearer '):
            return None
        token = auth[7:].strip()
        if not token:
            return None
        return conn.execute(
            'SELECT u.* FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token = ?',
            (token,)
        ).fetchone()

    def log_message(self, fmt, *args):
        sys.stdout.write('[%s] %s\n' % (time.strftime('%H:%M:%S'), fmt % args))

    # ---------- 路由 ----------
    def do_OPTIONS(self):
        self.send_response(204)
        self._cors()
        self.end_headers()

    def do_GET(self):
        path = unquote(urlparse(self.path).path)

        if path == '/api/health':
            return self.send_json(200, {'ok': True, 'time': now_ms()})

        if path == '/api/me':
            conn = connect()
            try:
                user = self.current_user(conn)
                if not user:
                    return self.fail(401, '登录已失效，请重新登录')
                return self.send_json(200, {'nick': user['nick'], 'admin': bool(user['is_admin'])})
            finally:
                conn.close()

        if path == '/api/admin/users':
            return self.api_admin_users()

        if path == '/api/books':
            conn = connect()
            try:
                user = self.current_user(conn)
                if not user:
                    return self.fail(401, '登录已失效，请重新登录')
                rows = conn.execute(
                    '''SELECT b.*, u.nick AS owner_nick,
                              p.chapter_index AS my_chapter,
                              p.ratio AS my_ratio,
                              p.read_chapters AS my_read
                       FROM books b
                       JOIN users u ON u.id = b.user_id
                       LEFT JOIN progress p
                              ON p.book_id = b.id AND p.user_id = ?
                       ORDER BY b.updated_at DESC''',
                    (user['id'],)
                ).fetchall()
                return self.send_json(200, {
                    'books': [book_json(r, user['id']) for r in rows]
                })
            finally:
                conn.close()

        if path == '/api/notices':
            return self.api_list_notices()

        m = BOOK_ANNOTATIONS_RE.match(path)
        if m:
            return self.api_list_annotations(m.group(1))

        return self.serve_static(path)

    def do_POST(self):
        path = unquote(urlparse(self.path).path)
        if path == '/api/register':
            return self.api_register()
        if path == '/api/login':
            return self.api_login()
        if path == '/api/logout':
            return self.api_logout()
        if path == '/api/books':
            return self.api_create_book()
        if path == '/api/notices/read':
            return self.api_read_notices()
        m = BOOK_ANNOTATIONS_RE.match(path)
        if m:
            return self.api_create_annotation(m.group(1))
        m = ANNOTATION_REPLY_RE.match(path)
        if m:
            return self.api_reply_annotation(int(m.group(1)))
        return self.fail(404, '接口不存在')

    def do_PUT(self):
        path = unquote(urlparse(self.path).path)
        m = BOOK_PROGRESS_RE.match(path)
        if m:
            return self.api_update_progress(m.group(1))
        m = BOOK_RE.match(path)
        if m:
            return self.api_update_book(m.group(1))
        return self.fail(404, '接口不存在')

    def do_DELETE(self):
        path = unquote(urlparse(self.path).path)
        m = ANNOTATION_RE.match(path)
        if m:
            return self.api_delete_annotation(m.group(1))
        m = BOOK_RE.match(path)
        if m:
            return self.api_delete_book(m.group(1))
        return self.fail(404, '接口不存在')

    # ---------- 账号 ----------
    def api_register(self):
        data = self.read_json()
        nick = str(data.get('nick') or '').strip()
        password = str(data.get('password') or '')
        if not (2 <= len(nick) <= 16):
            return self.fail(400, '昵称需 2~16 个字符')
        if len(password) < 4:
            return self.fail(400, '密码至少 4 位')

        salt = secrets.token_hex(16)
        pw_hash = hash_password(password, salt)
        conn = connect()
        try:
            try:
                cur = conn.execute(
                    'INSERT INTO users(nick, salt, hash, created_at) VALUES(?,?,?,?)',
                    (nick, salt, pw_hash, now_ms())
                )
            except sqlite3.IntegrityError:
                return self.fail(409, '这个昵称已经被注册了')
            uid = cur.lastrowid
            token = secrets.token_urlsafe(32)
            conn.execute(
                'INSERT INTO sessions(token, user_id, created_at) VALUES(?,?,?)',
                (token, uid, now_ms())
            )
            conn.commit()
            return self.send_json(200, {'token': token, 'nick': nick})
        finally:
            conn.close()

    def api_admin_users(self):
        conn = connect()
        try:
            user = self.current_user(conn)
            if not user:
                return self.fail(401, '登录已失效，请重新登录')
            if not user['is_admin']:
                return self.fail(403, '仅管理员可查看')
            rows = conn.execute(
                '''SELECT u.nick, u.created_at,
                          (SELECT COUNT(*) FROM books b WHERE b.user_id = u.id) AS book_count
                   FROM users u ORDER BY u.created_at'''
            ).fetchall()
            items = [{
                'nick': r['nick'],
                'createdAt': r['created_at'],
                'books': r['book_count'],
            } for r in rows]
            return self.send_json(200, {'total': len(items), 'users': items})
        finally:
            conn.close()

    def api_login(self):
        data = self.read_json()
        nick = str(data.get('nick') or '').strip()
        password = str(data.get('password') or '')
        if not nick or not password:
            return self.fail(400, '请输入昵称和密码')

        conn = connect()
        try:
            row = conn.execute('SELECT * FROM users WHERE nick = ?', (nick,)).fetchone()
            if not row or not hmac.compare_digest(
                hash_password(password, row['salt']), row['hash']
            ):
                return self.fail(401, '昵称或密码不正确')
            token = secrets.token_urlsafe(32)
            conn.execute(
                'INSERT INTO sessions(token, user_id, created_at) VALUES(?,?,?)',
                (token, row['id'], now_ms())
            )
            conn.commit()
            return self.send_json(200, {
                'token': token, 'nick': row['nick'],
                'admin': bool(row['is_admin'])
            })
        finally:
            conn.close()

    def api_logout(self):
        conn = connect()
        try:
            user = self.current_user(conn)
            if not user:
                return self.send_json(200, {'ok': True})
            auth = self.headers.get('Authorization') or ''
            conn.execute('DELETE FROM sessions WHERE token = ?', (auth[7:].strip(),))
            conn.commit()
            return self.send_json(200, {'ok': True})
        finally:
            conn.close()

    # ---------- 书稿 ----------
    def api_create_book(self):
        data = self.read_json()
        conn = connect()
        try:
            user = self.current_user(conn)
            if not user:
                return self.fail(401, '登录已失效，请重新登录')
            title = (str(data.get('title') or '').strip() or '未命名书稿')[:60]
            chapters = clean_chapters(data.get('chapters')) or [{'title': '', 'body': ''}]
            bid = secrets.token_hex(9)
            conn.execute(
                '''INSERT INTO books(id, user_id, title, chapters,
                   progress_chapter, progress_ratio, updated_at)
                   VALUES(?,?,?,?,0,0,?)''',
                (bid, user['id'], title,
                 json.dumps(chapters, ensure_ascii=False), now_ms())
            )
            conn.commit()
            row = conn.execute('SELECT * FROM books WHERE id = ?', (bid,)).fetchone()
            book = book_json(row, user['id'])
            book['owner'] = user['nick']
            return self.send_json(200, {'book': book})
        finally:
            conn.close()

    def api_update_book(self, bid):
        data = self.read_json()
        conn = connect()
        try:
            user = self.current_user(conn)
            if not user:
                return self.fail(401, '登录已失效，请重新登录')
            row = conn.execute('SELECT * FROM books WHERE id = ?', (bid,)).fetchone()
            if not row or row['user_id'] != user['id']:
                return self.fail(404, '书稿不存在')

            title = (str(data.get('title') or '').strip() or '未命名书稿')[:60]
            chapters = clean_chapters(data.get('chapters'))
            if not chapters:
                chapters = [{'title': '', 'body': ''}]
            conn.execute(
                'UPDATE books SET title = ?, chapters = ?, updated_at = ? WHERE id = ?',
                (title, json.dumps(chapters, ensure_ascii=False), now_ms(), bid)
            )
            conn.commit()
            row = conn.execute('SELECT * FROM books WHERE id = ?', (bid,)).fetchone()
            book = book_json(row, user['id'])
            book['owner'] = user['nick']
            return self.send_json(200, {'book': book})
        finally:
            conn.close()

    def api_update_progress(self, bid):
        data = self.read_json()
        try:
            chapter_index = max(0, int(data.get('chapterIndex') or 0))
        except (TypeError, ValueError):
            chapter_index = 0
        try:
            ratio = min(1.0, max(0.0, float(data.get('ratio') or 0)))
        except (TypeError, ValueError):
            ratio = 0.0

        conn = connect()
        try:
            user = self.current_user(conn)
            if not user:
                return self.fail(401, '登录已失效，请重新登录')
            row = conn.execute('SELECT id FROM books WHERE id = ?', (bid,)).fetchone()
            if not row:
                return self.fail(404, '书稿不存在')

            read_set = set()
            prev = conn.execute(
                'SELECT read_chapters FROM progress WHERE user_id = ? AND book_id = ?',
                (user['id'], bid)
            ).fetchone()
            if prev and prev['read_chapters']:
                try:
                    for x in json.loads(prev['read_chapters']):
                        read_set.add(int(x))
                except Exception:
                    pass
            incoming = data.get('readChapters')
            if isinstance(incoming, list):
                for x in incoming:
                    try:
                        read_set.add(int(x))
                    except (TypeError, ValueError):
                        pass
            read_set.add(chapter_index)
            read_json = json.dumps(sorted(read_set))

            conn.execute(
                '''INSERT INTO progress(user_id, book_id, chapter_index, ratio, read_chapters)
                   VALUES(?,?,?,?,?)
                   ON CONFLICT(user_id, book_id) DO UPDATE SET
                     chapter_index = excluded.chapter_index,
                     ratio = excluded.ratio,
                     read_chapters = excluded.read_chapters''',
                (user['id'], bid, chapter_index, ratio, read_json)
            )
            conn.commit()
            return self.send_json(200, {'ok': True, 'readChapters': sorted(read_set)})
        finally:
            conn.close()

    def api_delete_book(self, bid):
        conn = connect()
        try:
            user = self.current_user(conn)
            if not user:
                return self.fail(401, '登录已失效，请重新登录')
            row = conn.execute('SELECT user_id FROM books WHERE id = ?', (bid,)).fetchone()
            if not row or row['user_id'] != user['id']:
                return self.fail(404, '书稿不存在')
            conn.execute('DELETE FROM books WHERE id = ?', (bid,))
            conn.execute('DELETE FROM progress WHERE book_id = ?', (bid,))
            conn.execute('DELETE FROM annotations WHERE book_id = ?', (bid,))
            conn.execute('DELETE FROM notices WHERE book_id = ?', (bid,))
            conn.commit()
            return self.send_json(200, {'ok': True})
        finally:
            conn.close()

    # ---------- 划线批注 ----------
    def api_list_annotations(self, bid):
        conn = connect()
        try:
            user = self.current_user(conn)
            if not user:
                return self.fail(401, '登录已失效，请重新登录')
            if not conn.execute('SELECT id FROM books WHERE id = ?', (bid,)).fetchone():
                return self.fail(404, '书稿不存在')
            rows = conn.execute(
                '''SELECT a.*, u.nick AS nick
                   FROM annotations a JOIN users u ON u.id = a.user_id
                   WHERE a.book_id = ?
                   ORDER BY a.chapter_index, a.para_index, a.created_at''',
                (bid,)
            ).fetchall()
            return self.send_json(200, {
                'annotations': [annotation_json(r, user['id']) for r in rows]
            })
        finally:
            conn.close()

    def api_create_annotation(self, bid):
        data = self.read_json()
        body = str(data.get('body') or '').strip()[:1000]
        quote = str(data.get('quote') or '').strip()[:160]
        chapter_title = str(data.get('chapter_title') or data.get('chapterTitle') or '').strip()[:120]
        try:
            chapter_index = max(0, int(data.get('chapterIndex') or 0))
        except (TypeError, ValueError):
            chapter_index = 0
        try:
            para_index = max(0, int(data.get('paraIndex') or 0))
        except (TypeError, ValueError):
            para_index = 0
        if not body and not quote:
            return self.fail(400, '写点内容再发布吧')

        conn = connect()
        try:
            user = self.current_user(conn)
            if not user:
                return self.fail(401, '登录已失效，请重新登录')
            row = conn.execute('SELECT * FROM books WHERE id = ?', (bid,)).fetchone()
            if not row:
                return self.fail(404, '书稿不存在')
            try:
                chapters = json.loads(row['chapters'])
            except Exception:
                chapters = []
            published = [
                ch for ch in chapters
                if isinstance(ch, dict) and not ch.get('draft')
            ]
            if chapter_index >= len(published):
                return self.fail(400, '这一章不存在或尚未发布')
            chapter = published[chapter_index]
            paras = chapter_paras(chapter.get('body'))
            if para_index >= len(paras):
                return self.fail(400, '这一段不存在')
            if not quote:
                quote = paras[para_index][:160]
            if not chapter_title:
                chapter_title = str(chapter.get('title') or '')[:120]

            cur = conn.execute(
                '''INSERT INTO annotations(book_id, chapter_index, chapter_title,
                   para_index, quote, body, user_id, created_at)
                   VALUES(?,?,?,?,?,?,?,?)''',
                (bid, chapter_index, chapter_title, para_index, quote, body,
                 user['id'], now_ms())
            )
            aid = cur.lastrowid
            if row['user_id'] != user['id']:
                conn.execute(
                    '''INSERT INTO notices(user_id, book_id, annotation_id,
                       read_at, created_at)
                       VALUES(?,?,?,0,?)''',
                    (row['user_id'], bid, aid, now_ms())
                )
            conn.commit()
            ann = conn.execute(
                '''SELECT a.*, u.nick AS nick FROM annotations a
                   JOIN users u ON u.id = a.user_id WHERE a.id = ?''',
                (aid,)
            ).fetchone()
            return self.send_json(200, {
                'annotation': annotation_json(ann, user['id'])
            })
        finally:
            conn.close()

    def api_delete_annotation(self, aid):
        conn = connect()
        try:
            user = self.current_user(conn)
            if not user:
                return self.fail(401, '登录已失效，请重新登录')
            row = conn.execute(
                '''SELECT a.user_id, b.user_id AS owner_id
                   FROM annotations a JOIN books b ON b.id = a.book_id
                   WHERE a.id = ?''',
                (aid,)
            ).fetchone()
            if not row:
                return self.fail(404, '批注不存在')
            if row['user_id'] != user['id'] and row['owner_id'] != user['id']:
                return self.fail(403, '只能删除自己的批注')
            conn.execute('DELETE FROM annotations WHERE id = ?', (aid,))
            conn.execute('DELETE FROM notices WHERE annotation_id = ?', (aid,))
            conn.commit()
            return self.send_json(200, {'ok': True})
        finally:
            conn.close()

    def api_reply_annotation(self, aid):
        data = self.read_json()
        reply = str(data.get('reply') or data.get('body') or '').strip()[:1000]
        conn = connect()
        try:
            user = self.current_user(conn)
            if not user:
                return self.fail(401, '登录已失效，请重新登录')
            row = conn.execute(
                '''SELECT a.user_id, a.book_id, b.user_id AS owner_id
                   FROM annotations a JOIN books b ON b.id = a.book_id
                   WHERE a.id = ?''',
                (aid,)
            ).fetchone()
            if not row:
                return self.fail(404, '批注不存在')
            if row['owner_id'] != user['id']:
                return self.fail(403, '只有作者可以回复')
            conn.execute(
                'UPDATE annotations SET reply = ?, reply_at = ? WHERE id = ?',
                (reply, now_ms() if reply else 0, aid)
            )
            conn.commit()
            ann = conn.execute(
                '''SELECT a.*, u.nick AS nick FROM annotations a
                   JOIN users u ON u.id = a.user_id WHERE a.id = ?''',
                (aid,)
            ).fetchone()
            return self.send_json(200, {'annotation': annotation_json(ann, user['id'])})
        finally:
            conn.close()

    # ---------- 作者提醒 ----------
    def api_list_notices(self):
        conn = connect()
        try:
            user = self.current_user(conn)
            if not user:
                return self.fail(401, '登录已失效，请重新登录')
            rows = conn.execute(
                '''SELECT n.id, n.read_at, n.created_at, a.book_id, a.chapter_index,
                          a.chapter_title, a.para_index, a.quote, a.body,
                          b.title AS book_title, u.nick AS nick
                   FROM notices n
                   JOIN annotations a ON a.id = n.annotation_id
                   JOIN books b ON b.id = a.book_id
                   JOIN users u ON u.id = a.user_id
                   WHERE n.user_id = ?
                   ORDER BY n.created_at DESC LIMIT 100''',
                (user['id'],)
            ).fetchall()
            unread = conn.execute(
                'SELECT COUNT(*) AS c FROM notices WHERE user_id = ? AND read_at = 0',
                (user['id'],)
            ).fetchone()['c']
            items = [{
                'id': r['id'],
                'bookId': r['book_id'],
                'bookTitle': r['book_title'],
                'chapterIndex': r['chapter_index'],
                'chapterTitle': r['chapter_title'],
                'paraIndex': r['para_index'],
                'quote': r['quote'],
                'body': r['body'],
                'nick': r['nick'],
                'createdAt': r['created_at'],
                'read': bool(r['read_at']),
            } for r in rows]
            return self.send_json(200, {'items': items, 'unread': unread})
        finally:
            conn.close()

    def api_read_notices(self):
        conn = connect()
        try:
            user = self.current_user(conn)
            if not user:
                return self.fail(401, '登录已失效，请重新登录')
            conn.execute(
                'UPDATE notices SET read_at = ? WHERE user_id = ? AND read_at = 0',
                (now_ms(), user['id'])
            )
            conn.commit()
            return self.send_json(200, {'ok': True})
        finally:
            conn.close()

    # ---------- 静态文件 ----------
    def serve_static(self, path):
        if path in ('', '/'):
            path = '/' + INDEX_FILE
        rel = path.lstrip('/')
        full = os.path.realpath(os.path.join(BASE_DIR, rel))
        if not full.startswith(os.path.realpath(BASE_DIR) + os.sep):
            return self.fail(403, '禁止访问')
        if not os.path.isfile(full):
            return self.fail(404, '文件不存在')

        ctype = mimetypes.guess_type(full)[0] or 'application/octet-stream'
        if full.lower().endswith(('.html', '.htm')):
            ctype = 'text/html; charset=utf-8'
        with open(full, 'rb') as f:
            body = f.read()

        self.send_response(200)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-cache')
        self.end_headers()
        self.wfile.write(body)


def main():
    init_db()
    httpd = ThreadingHTTPServer((HOST, PORT), Handler)
    print('小说阅读器后端已启动')
    print('  本机访问: http://127.0.0.1:%d/' % PORT)
    print('  数据库文件: %s' % DB_PATH)
    print('  按 Ctrl+C 停止')
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print('\n已停止')
    finally:
        httpd.server_close()


if __name__ == '__main__':
    main()
