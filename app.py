#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
小说阅读器 —— WSGI 入口（PythonAnywhere / 任意 WSGI 主机，零依赖）

本地调试：
    py -c "from wsgiref.simple_server import make_server; import app; \
make_server('127.0.0.1', 8766, app.application).serve_forever()"

PythonAnywhere：
    1) 把 server.py 和 app.py 上传到 /home/你的用户名/story-to-read/
    2) Web 标签里编辑 WSGI 配置文件，内容见 README 说明
"""

import json
import os
import re
import secrets
import traceback
from urllib.parse import unquote

# PythonAnywhere 的文件系统是网络盘，SQLite 用 WAL 容易出问题，这里强制关掉
os.environ.setdefault('NOVEL_NO_WAL', '1')

import server as core

core.init_db()

BASE_DIR = core.BASE_DIR
MAX_BODY = core.MAX_BODY
BOOK_RE = core.BOOK_RE
BOOK_PROGRESS_RE = core.BOOK_PROGRESS_RE
BOOK_ANNOTATIONS_RE = core.BOOK_ANNOTATIONS_RE
ANNOTATION_RE = core.ANNOTATION_RE
ANNOTATION_REPLY_RE = core.ANNOTATION_REPLY_RE

PAGE_INDEX = '小说阅读器-联网版.html'
PAGES = {
    '/': PAGE_INDEX,
    '/index.html': PAGE_INDEX,
    '/' + PAGE_INDEX: PAGE_INDEX,
    '/小说阅读器.html': '小说阅读器.html',
}

STATUS = {
    200: '200 OK',
    400: '400 Bad Request',
    401: '401 Unauthorized',
    403: '403 Forbidden',
    404: '404 Not Found',
    405: '405 Method Not Allowed',
    409: '409 Conflict',
    500: '500 Internal Server Error',
}


# ---------------------------------------------------------------- 工具
def _headers(extra=None):
    base = [
        ('Access-Control-Allow-Origin', '*'),
        ('Access-Control-Allow-Headers', 'Content-Type, Authorization'),
        ('Access-Control-Allow-Methods', 'GET, POST, PUT, DELETE, OPTIONS'),
        ('Cache-Control', 'no-store'),
    ]
    if extra:
        base.extend(extra)
    return base


def json_response(start_response, code, payload):
    body = json.dumps(payload, ensure_ascii=False).encode('utf-8')
    start_response(STATUS.get(code, '200 OK'), _headers([
        ('Content-Type', 'application/json; charset=utf-8'),
        ('Content-Length', str(len(body))),
    ]))
    return [body]


def fail(start_response, code, message):
    return json_response(start_response, code, {'error': message})


def read_body(environ):
    try:
        length = int(environ.get('CONTENT_LENGTH') or 0)
    except ValueError:
        length = 0
    if length <= 0 or length > MAX_BODY:
        return {}
    raw = environ['wsgi.input'].read(length)
    try:
        data = json.loads(raw.decode('utf-8'))
    except Exception:
        return {}
    return data if isinstance(data, dict) else {}


def current_user(conn, environ):
    auth = environ.get('HTTP_AUTHORIZATION') or ''
    if not auth.startswith('Bearer '):
        return None
    token = auth[7:].strip()
    if not token:
        return None
    return conn.execute(
        'SELECT u.* FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token = ?',
        (token,)
    ).fetchone()


def serve_page(start_response, name):
    full = os.path.join(BASE_DIR, name)
    if not os.path.isfile(full):
        return fail(start_response, 404, '页面不存在')
    with open(full, 'rb') as f:
        body = f.read()
    start_response('200 OK', _headers([
        ('Content-Type', 'text/html; charset=utf-8'),
        ('Content-Length', str(len(body))),
    ]))
    return [body]


# ---------------------------------------------------------------- 接口
def api_register(start_response, environ):
    data = read_body(environ)
    nick = str(data.get('nick') or '').strip()
    password = str(data.get('password') or '')
    if not (2 <= len(nick) <= 16):
        return fail(start_response, 400, '昵称需 2~16 个字符')
    if len(password) < 4:
        return fail(start_response, 400, '密码至少 4 位')

    salt = secrets.token_hex(16)
    pw_hash = core.hash_password(password, salt)
    conn = core.connect()
    try:
        try:
            cur = conn.execute(
                'INSERT INTO users(nick, salt, hash, created_at) VALUES(?,?,?,?)',
                (nick, salt, pw_hash, core.now_ms())
            )
        except core.sqlite3.IntegrityError:
            return fail(start_response, 409, '这个昵称已经被注册了')
        token = secrets.token_urlsafe(32)
        conn.execute(
            'INSERT INTO sessions(token, user_id, created_at) VALUES(?,?,?)',
            (token, cur.lastrowid, core.now_ms())
        )
        conn.commit()
        return json_response(start_response, 200, {'token': token, 'nick': nick, 'admin': False})
    finally:
        conn.close()


def api_login(start_response, environ):
    data = read_body(environ)
    nick = str(data.get('nick') or '').strip()
    password = str(data.get('password') or '')
    if not nick or not password:
        return fail(start_response, 400, '请输入昵称和密码')

    conn = core.connect()
    try:
        row = conn.execute('SELECT * FROM users WHERE nick = ?', (nick,)).fetchone()
        if not row or not core.hmac.compare_digest(
            core.hash_password(password, row['salt']), row['hash']
        ):
            return fail(start_response, 401, '昵称或密码不正确')
        token = secrets.token_urlsafe(32)
        conn.execute(
            'INSERT INTO sessions(token, user_id, created_at) VALUES(?,?,?)',
            (token, row['id'], core.now_ms())
        )
        conn.commit()
        return json_response(start_response, 200, {
            'token': token, 'nick': row['nick'],
            'admin': bool(row['is_admin'])
        })
    finally:
        conn.close()


def api_logout(start_response, environ):
    conn = core.connect()
    try:
        auth = environ.get('HTTP_AUTHORIZATION') or ''
        if auth.startswith('Bearer '):
            conn.execute('DELETE FROM sessions WHERE token = ?', (auth[7:].strip(),))
            conn.commit()
        return json_response(start_response, 200, {'ok': True})
    finally:
        conn.close()


def api_me(start_response, environ):
    conn = core.connect()
    try:
        user = current_user(conn, environ)
        if not user:
            return fail(start_response, 401, '登录已失效，请重新登录')
        return json_response(start_response, 200, {
            'nick': user['nick'], 'admin': bool(user['is_admin'])
        })
    finally:
        conn.close()


def api_admin_users(start_response, environ):
    conn = core.connect()
    try:
        user = current_user(conn, environ)
        if not user:
            return fail(start_response, 401, '登录已失效，请重新登录')
        if not user['is_admin']:
            return fail(start_response, 403, '仅管理员可查看')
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
        return json_response(start_response, 200, {'total': len(items), 'users': items})
    finally:
        conn.close()


def api_list_books(start_response, environ):
    conn = core.connect()
    try:
        user = current_user(conn, environ)
        if not user:
            return fail(start_response, 401, '登录已失效，请重新登录')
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
        return json_response(start_response, 200, {
            'books': [core.book_json(r, user['id']) for r in rows]
        })
    finally:
        conn.close()


def api_create_book(start_response, environ):
    data = read_body(environ)
    conn = core.connect()
    try:
        user = current_user(conn, environ)
        if not user:
            return fail(start_response, 401, '登录已失效，请重新登录')
        title = (str(data.get('title') or '').strip() or '未命名书稿')[:60]
        chapters = core.clean_chapters(data.get('chapters')) or [{'title': '', 'body': ''}]
        bid = secrets.token_hex(9)
        conn.execute(
            '''INSERT INTO books(id, user_id, title, chapters,
               progress_chapter, progress_ratio, updated_at)
               VALUES(?,?,?,?,0,0,?)''',
            (bid, user['id'], title,
             json.dumps(chapters, ensure_ascii=False), core.now_ms())
        )
        conn.commit()
        row = conn.execute('SELECT * FROM books WHERE id = ?', (bid,)).fetchone()
        book = core.book_json(row, user['id'])
        book['owner'] = user['nick']
        return json_response(start_response, 200, {'book': book})
    finally:
        conn.close()


def api_update_book(start_response, environ, bid):
    data = read_body(environ)
    conn = core.connect()
    try:
        user = current_user(conn, environ)
        if not user:
            return fail(start_response, 401, '登录已失效，请重新登录')
        row = conn.execute('SELECT * FROM books WHERE id = ?', (bid,)).fetchone()
        if not row or row['user_id'] != user['id']:
            return fail(start_response, 404, '书稿不存在或不属于你')

        title = (str(data.get('title') or '').strip() or '未命名书稿')[:60]
        chapters = core.clean_chapters(data.get('chapters'))
        if not chapters:
            chapters = [{'title': '', 'body': ''}]
        conn.execute(
            'UPDATE books SET title = ?, chapters = ?, updated_at = ? WHERE id = ?',
            (title, json.dumps(chapters, ensure_ascii=False), core.now_ms(), bid)
        )
        conn.commit()
        row = conn.execute('SELECT * FROM books WHERE id = ?', (bid,)).fetchone()
        book = core.book_json(row, user['id'])
        book['owner'] = user['nick']
        return json_response(start_response, 200, {'book': book})
    finally:
        conn.close()


def api_update_progress(start_response, environ, bid):
    data = read_body(environ)
    try:
        chapter_index = max(0, int(data.get('chapterIndex') or 0))
    except (TypeError, ValueError):
        chapter_index = 0
    try:
        ratio = min(1.0, max(0.0, float(data.get('ratio') or 0)))
    except (TypeError, ValueError):
        ratio = 0.0

    conn = core.connect()
    try:
        user = current_user(conn, environ)
        if not user:
            return fail(start_response, 401, '登录已失效，请重新登录')
        if not conn.execute('SELECT id FROM books WHERE id = ?', (bid,)).fetchone():
            return fail(start_response, 404, '书稿不存在')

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
        return json_response(start_response, 200, {'ok': True, 'readChapters': sorted(read_set)})
    finally:
        conn.close()


def api_delete_book(start_response, environ, bid):
    conn = core.connect()
    try:
        user = current_user(conn, environ)
        if not user:
            return fail(start_response, 401, '登录已失效，请重新登录')
        row = conn.execute('SELECT user_id FROM books WHERE id = ?', (bid,)).fetchone()
        if not row or row['user_id'] != user['id']:
            return fail(start_response, 404, '书稿不存在或不属于你')
        conn.execute('DELETE FROM books WHERE id = ?', (bid,))
        conn.execute('DELETE FROM progress WHERE book_id = ?', (bid,))
        conn.execute('DELETE FROM annotations WHERE book_id = ?', (bid,))
        conn.execute('DELETE FROM notices WHERE book_id = ?', (bid,))
        conn.commit()
        return json_response(start_response, 200, {'ok': True})
    finally:
        conn.close()


def api_list_annotations(start_response, environ, bid):
    conn = core.connect()
    try:
        user = current_user(conn, environ)
        if not user:
            return fail(start_response, 401, '登录已失效，请重新登录')
        if not conn.execute('SELECT id FROM books WHERE id = ?', (bid,)).fetchone():
            return fail(start_response, 404, '书稿不存在')
        rows = conn.execute(
            '''SELECT a.*, u.nick AS nick
               FROM annotations a JOIN users u ON u.id = a.user_id
               WHERE a.book_id = ?
               ORDER BY a.chapter_index, a.para_index, a.created_at''',
            (bid,)
        ).fetchall()
        return json_response(start_response, 200, {
            'annotations': [core.annotation_json(r, user['id']) for r in rows]
        })
    finally:
        conn.close()


def api_create_annotation(start_response, environ, bid):
    data = read_body(environ)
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
        return fail(start_response, 400, '写点内容再发布吧')

    conn = core.connect()
    try:
        user = current_user(conn, environ)
        if not user:
            return fail(start_response, 401, '登录已失效，请重新登录')
        row = conn.execute('SELECT * FROM books WHERE id = ?', (bid,)).fetchone()
        if not row:
            return fail(start_response, 404, '书稿不存在')
        try:
            chapters = json.loads(row['chapters'])
        except Exception:
            chapters = []
        published = [
            ch for ch in chapters
            if isinstance(ch, dict) and not ch.get('draft')
        ]
        if chapter_index >= len(published):
            return fail(start_response, 400, '这一章不存在或尚未发布')
        chapter = published[chapter_index]
        paras = core.chapter_paras(chapter.get('body'))
        if para_index >= len(paras):
            return fail(start_response, 400, '这一段不存在')
        if not quote:
            quote = paras[para_index][:160]
        if not chapter_title:
            chapter_title = str(chapter.get('title') or '')[:120]

        cur = conn.execute(
            '''INSERT INTO annotations(book_id, chapter_index, chapter_title,
               para_index, quote, body, user_id, created_at)
               VALUES(?,?,?,?,?,?,?,?)''',
            (bid, chapter_index, chapter_title, para_index, quote, body,
             user['id'], core.now_ms())
        )
        aid = cur.lastrowid
        if row['user_id'] != user['id']:
            conn.execute(
                '''INSERT INTO notices(user_id, book_id, annotation_id,
                   read_at, created_at)
                   VALUES(?,?,?,0,?)''',
                (row['user_id'], bid, aid, core.now_ms())
            )
        conn.commit()
        ann = conn.execute(
            '''SELECT a.*, u.nick AS nick FROM annotations a
               JOIN users u ON u.id = a.user_id WHERE a.id = ?''',
            (aid,)
        ).fetchone()
        return json_response(start_response, 200, {
            'annotation': core.annotation_json(ann, user['id'])
        })
    finally:
        conn.close()


def api_delete_annotation(start_response, environ, aid):
    conn = core.connect()
    try:
        user = current_user(conn, environ)
        if not user:
            return fail(start_response, 401, '登录已失效，请重新登录')
        row = conn.execute(
            '''SELECT a.user_id, b.user_id AS owner_id
               FROM annotations a JOIN books b ON b.id = a.book_id
               WHERE a.id = ?''',
            (aid,)
        ).fetchone()
        if not row:
            return fail(start_response, 404, '批注不存在')
        if row['user_id'] != user['id'] and row['owner_id'] != user['id']:
            return fail(start_response, 403, '只能删除自己的批注')
        conn.execute('DELETE FROM annotations WHERE id = ?', (aid,))
        conn.execute('DELETE FROM notices WHERE annotation_id = ?', (aid,))
        conn.commit()
        return json_response(start_response, 200, {'ok': True})
    finally:
        conn.close()


def api_reply_annotation(start_response, environ, aid):
    data = read_body(environ)
    reply = str(data.get('reply') or data.get('body') or '').strip()[:1000]
    conn = core.connect()
    try:
        user = current_user(conn, environ)
        if not user:
            return fail(start_response, 401, '登录已失效，请重新登录')
        row = conn.execute(
            '''SELECT a.user_id, a.book_id, b.user_id AS owner_id
               FROM annotations a JOIN books b ON b.id = a.book_id
               WHERE a.id = ?''',
            (aid,)
        ).fetchone()
        if not row:
            return fail(start_response, 404, '批注不存在')
        if row['owner_id'] != user['id']:
            return fail(start_response, 403, '只有作者可以回复')
        conn.execute(
            'UPDATE annotations SET reply = ?, reply_at = ? WHERE id = ?',
            (reply, core.now_ms() if reply else 0, aid)
        )
        conn.commit()
        ann = conn.execute(
            '''SELECT a.*, u.nick AS nick FROM annotations a
               JOIN users u ON u.id = a.user_id WHERE a.id = ?''',
            (aid,)
        ).fetchone()
        return json_response(start_response, 200, {
            'annotation': core.annotation_json(ann, user['id'])
        })
    finally:
        conn.close()


def api_list_notices(start_response, environ):
    conn = core.connect()
    try:
        user = current_user(conn, environ)
        if not user:
            return fail(start_response, 401, '登录已失效，请重新登录')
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
        return json_response(start_response, 200, {'items': items, 'unread': unread})
    finally:
        conn.close()


def api_read_notices(start_response, environ):
    conn = core.connect()
    try:
        user = current_user(conn, environ)
        if not user:
            return fail(start_response, 401, '登录已失效，请重新登录')
        conn.execute(
            'UPDATE notices SET read_at = ? WHERE user_id = ? AND read_at = 0',
            (core.now_ms(), user['id'])
        )
        conn.commit()
        return json_response(start_response, 200, {'ok': True})
    finally:
        conn.close()


def api_dispatch(method, path, environ, start_response):
    if path == '/api/health':
        return json_response(start_response, 200, {'ok': True, 'time': core.now_ms()})
    if path == '/api/me':
        return api_me(start_response, environ)
    if path == '/api/admin/users' and method == 'GET':
        return api_admin_users(start_response, environ)
    if path == '/api/notices' and method == 'GET':
        return api_list_notices(start_response, environ)
    if path == '/api/notices/read' and method == 'POST':
        return api_read_notices(start_response, environ)
    if path == '/api/register' and method == 'POST':
        return api_register(start_response, environ)
    if path == '/api/login' and method == 'POST':
        return api_login(start_response, environ)
    if path == '/api/logout' and method == 'POST':
        return api_logout(start_response, environ)
    if path == '/api/books':
        if method == 'GET':
            return api_list_books(start_response, environ)
        if method == 'POST':
            return api_create_book(start_response, environ)
        return fail(start_response, 405, '方法不允许')

    m = BOOK_PROGRESS_RE.match(path)
    if m and method == 'PUT':
        return api_update_progress(start_response, environ, m.group(1))

    m = BOOK_ANNOTATIONS_RE.match(path)
    if m:
        if method == 'GET':
            return api_list_annotations(start_response, environ, m.group(1))
        if method == 'POST':
            return api_create_annotation(start_response, environ, m.group(1))
        return fail(start_response, 405, '方法不允许')

    m = ANNOTATION_REPLY_RE.match(path)
    if m and method == 'POST':
        return api_reply_annotation(start_response, environ, int(m.group(1)))

    m = ANNOTATION_RE.match(path)
    if m and method == 'DELETE':
        return api_delete_annotation(start_response, environ, m.group(1))

    m = BOOK_RE.match(path)
    if m:
        if method == 'PUT':
            return api_update_book(start_response, environ, m.group(1))
        if method == 'DELETE':
            return api_delete_book(start_response, environ, m.group(1))
        if method == 'GET':
            return fail(start_response, 405, '不支持单个书稿查询')
        return fail(start_response, 405, '方法不允许')

    return fail(start_response, 404, '接口不存在')


# ---------------------------------------------------------------- WSGI
def application(environ, start_response):
    try:
        method = (environ.get('REQUEST_METHOD') or 'GET').upper()
        raw_path = environ.get('PATH_INFO') or '/'
        try:
            path = raw_path.encode('latin-1').decode('utf-8')
        except Exception:
            path = raw_path
        path = unquote(path)

        if method == 'OPTIONS':
            start_response('204 No Content', _headers())
            return [b'']

        if path.startswith('/api/'):
            return api_dispatch(method, path, environ, start_response)

        if path in PAGES:
            return serve_page(start_response, PAGES[path])
        if path == '/favicon.ico':
            start_response('204 No Content', _headers())
            return [b'']
        return fail(start_response, 404, '页面不存在')
    except Exception:
        traceback.print_exc()
        return fail(start_response, 500, '服务器内部错误')


app = application

if __name__ == '__main__':
    from wsgiref.simple_server import make_server
    port = int(os.environ.get('PORT') or 8766)
    print('本地 WSGI 服务: http://127.0.0.1:%d/' % port)
    make_server('127.0.0.1', port, application).serve_forever()
