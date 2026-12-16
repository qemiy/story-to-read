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
            PRIMARY KEY (user_id, book_id)
        );
        ''')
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

    keys = row.keys()
    if 'my_chapter' in keys and row['my_chapter'] is not None:
        chapter_index, ratio = row['my_chapter'], row['my_ratio']
    else:
        chapter_index, ratio = row['progress_chapter'], row['progress_ratio']

    return {
        'id': row['id'],
        'title': row['title'],
        'chapters': chapters,
        'progress': {'chapterIndex': chapter_index, 'ratio': ratio},
        'updatedAt': row['updated_at'],
        'owner': row['owner_nick'] if 'owner_nick' in keys else '',
        'mine': bool(viewer_id is not None and row['user_id'] == viewer_id),
    }


def clean_chapters(raw):
    """只保留 title / body，限制章节数量与标题长度"""
    if not isinstance(raw, list):
        return []
    out = []
    for ch in raw[:2000]:
        if not isinstance(ch, dict):
            continue
        out.append({
            'title': str(ch.get('title') or '')[:120],
            'body': str(ch.get('body') or ''),
        })
    return out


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
                return self.send_json(200, {'nick': user['nick']})
            finally:
                conn.close()

        if path == '/api/books':
            conn = connect()
            try:
                user = self.current_user(conn)
                if not user:
                    return self.fail(401, '登录已失效，请重新登录')
                rows = conn.execute(
                    '''SELECT b.*, u.nick AS owner_nick,
                              p.chapter_index AS my_chapter,
                              p.ratio AS my_ratio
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
            return self.send_json(200, {'token': token, 'nick': row['nick']})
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
            conn.execute(
                '''INSERT INTO progress(user_id, book_id, chapter_index, ratio)
                   VALUES(?,?,?,?)
                   ON CONFLICT(user_id, book_id) DO UPDATE SET
                     chapter_index = excluded.chapter_index,
                     ratio = excluded.ratio''',
                (user['id'], bid, chapter_index, ratio)
            )
            conn.commit()
            return self.send_json(200, {'ok': True})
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
