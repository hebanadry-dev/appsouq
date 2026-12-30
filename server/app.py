"""AppSouq API — submissions, review queue, publishing.

Storage is two GitHub repositories owned by the account:
  PUBLIC_REPO  the storefront itself: data/apps.json, apps/<slug>/...
  INBOX_REPO   private: submissions/<id>/... (nothing here is public until approved)

The storefront (GitHub Pages) talks to this API. Uploaded APKs live in the
public repo only after a reviewer approves them.
"""
import base64
import hashlib
import hmac
import io
import json
import os
import re
import secrets
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request

from flask import Flask, jsonify, request, Response

import analyze

GH_API = 'https://api.github.com'
TOKEN = os.environ.get('GH_TOKEN', '').strip()
PUBLIC_REPO = os.environ.get('PUBLIC_REPO', 'hebanadry-dev/appsouq').strip()
INBOX_REPO = os.environ.get('INBOX_REPO', 'hebanadry-dev/appsouq-inbox').strip()
ADMIN_PASSWORD = os.environ.get('ADMIN_PASSWORD', '').strip()
SECRET_KEY = os.environ.get('SECRET_KEY', 'change-me').strip()
STORE_NAME = os.environ.get('STORE_NAME', 'AppSouq').strip()
STORE_URL = os.environ.get('STORE_URL', 'https://hebanadry-dev.github.io/appsouq/').strip()
MAX_APK_MB = int(os.environ.get('MAX_APK_MB', '60'))
SESSION_DAYS = int(os.environ.get('SESSION_DAYS', '30'))

app = Flask(__name__)
app.config['MAX_CONTENT_LENGTH'] = (MAX_APK_MB + 12) * 1024 * 1024

_SUBMIT_HITS = {}


# ---------------------------------------------------------------- github io
def _gh(method, path, body=None, raw=False, timeout=60):
    url = path if path.startswith('http') else GH_API + path
    data = None
    headers = {
        'Authorization': 'Bearer %s' % TOKEN,
        'Accept': 'application/vnd.github+json',
        'X-GitHub-Api-Version': '2022-11-28',
        'User-Agent': 'appsouq-api',
    }
    if body is not None:
        data = json.dumps(body).encode()
        headers['Content-Type'] = 'application/json'
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            payload = resp.read()
            if raw:
                return payload
            return json.loads(payload.decode() or '{}')
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode('utf-8', 'ignore')[:400]
        raise RuntimeError('GitHub %s %s -> %s %s' % (method, url, exc.code, detail))


def gh_get_file(repo, path):
    """Return (bytes, sha) or (None, None)."""
    try:
        res = _gh('GET', '/repos/%s/contents/%s' % (repo, urllib.parse.quote(path)))
    except RuntimeError as exc:
        if ' 404 ' in str(exc) or '-> 404' in str(exc):
            return None, None
        raise
    if isinstance(res, list):
        return None, None
    content = base64.b64decode(res.get('content', ''))
    return content, res.get('sha')


def gh_put_file(repo, path, content, message, sha=None):
    body = {
        'message': message,
        'content': base64.b64encode(content).decode(),
    }
    if sha:
        body['sha'] = sha
    return _gh('PUT', '/repos/%s/contents/%s' % (repo, urllib.parse.quote(path)), body)


def gh_delete_file(repo, path, message):
    content, sha = gh_get_file(repo, path)
    if not sha:
        return False
    _gh('DELETE', '/repos/%s/contents/%s' % (repo, urllib.parse.quote(path)),
        {'message': message, 'sha': sha})
    return True


def gh_list_dir(repo, path):
    try:
        res = _gh('GET', '/repos/%s/contents/%s' % (repo, urllib.parse.quote(path)))
    except RuntimeError as exc:
        if '-> 404' in str(exc):
            return []
        raise
    if not isinstance(res, list):
        return []
    return res


# ---------------------------------------------------------------- helpers
def now():
    return int(time.time())


def iso(ts=None):
    return time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(ts or now()))


def slugify(text, fallback):
    text = unicodedata.normalize('NFKD', text or '')
    ascii_text = ''.join(c for c in text if ord(c) < 128)
    ascii_text = re.sub(r'[^A-Za-z0-9]+', '-', ascii_text).strip('-').lower()
    ascii_text = re.sub(r'-+', '-', ascii_text)[:40]
    return ascii_text or fallback


def make_session():
    payload = str(now() + SESSION_DAYS * 86400)
    sig = hmac.new(SECRET_KEY.encode(), payload.encode(), hashlib.sha256).hexdigest()[:40]
    return payload + '.' + sig


def check_session(token):
    if not token or '.' not in token:
        return False
    payload, sig = token.rsplit('.', 1)
    good = hmac.new(SECRET_KEY.encode(), payload.encode(), hashlib.sha256).hexdigest()[:40]
    if not hmac.compare_digest(sig, good):
        return False
    try:
        return int(payload) > now()
    except ValueError:
        return False


def admin_ok():
    auth = request.headers.get('Authorization', '')
    token = auth[7:] if auth.lower().startswith('bearer ') else request.args.get('t', '')
    return check_session(token)


def json_body():
    return request.get_json(silent=True) or {}


def read_apps():
    raw, _sha = gh_get_file(PUBLIC_REPO, 'data/apps.json')
    if not raw:
        return {'updated_at': iso(), 'store': STORE_NAME, 'apps': []}
    try:
        data = json.loads(raw.decode())
    except Exception:
        data = {'updated_at': iso(), 'store': STORE_NAME, 'apps': []}
    data.setdefault('apps', [])
    data.setdefault('store', STORE_NAME)
    return data


def write_apps(data):
    data['updated_at'] = iso()
    data['store'] = STORE_NAME
    body = json.dumps(data, ensure_ascii=False, indent=1).encode()
    _sha = None
    try:
        _raw, _sha = gh_get_file(PUBLIC_REPO, 'data/apps.json')
    except Exception:
        pass
    gh_put_file(PUBLIC_REPO, 'data/apps.json', body,
                'appsouq: update catalogue', sha=_sha)


def sub_path(sid, name):
    return 'submissions/%s/%s' % (sid, name)


def read_sub(sid, attempts=3):
    # GitHub's contents API can briefly miss a file written a second ago,
    # so a fresh submission is retried before we call it missing.
    for i in range(attempts):
        raw, _sha = gh_get_file(INBOX_REPO, sub_path(sid, 'meta.json'))
        if raw:
            return json.loads(raw.decode())
        if i < attempts - 1:
            time.sleep(0.8)
    return None


def write_sub(sid, meta):
    meta['updated_at'] = iso()
    body = json.dumps(meta, ensure_ascii=False, indent=1).encode()
    _raw, sha = gh_get_file(INBOX_REPO, sub_path(sid, 'meta.json'))
    gh_put_file(INBOX_REPO, sub_path(sid, 'meta.json'), body,
                'appsouq: %s %s' % (sid, meta.get('status', 'update')), sha=sha)


def all_subs():
    out = []
    for entry in gh_list_dir(INBOX_REPO, 'submissions'):
        if entry.get('type') != 'dir':
            continue
        try:
            meta = read_sub(entry['name'])
        except Exception:
            continue
        if meta:
            out.append(meta)
    out.sort(key=lambda m: m.get('created_at', ''), reverse=True)
    return out


def thumb_url(sid, name):
    return '%s/api/admin/file/%s/%s' % (request.host_url.rstrip('/'), sid, name)


def public_app_url(slug):
    return '%s#/app/%s' % (STORE_URL, slug)


def save_upload(file_storage, limit_mb, what):
    data = file_storage.read()
    if not data:
        raise ValueError('%s is empty' % what)
    if len(data) > limit_mb * 1024 * 1024:
        raise ValueError('%s is larger than %d MB' % (what, limit_mb))
    return data


def parse_form(require_details=True):
    """Read the multipart submission form. Returns dict of fields + file bytes."""
    fields = {
        'developer_name': (request.form.get('developer_name') or '').strip(),
        'developer_email': (request.form.get('developer_email') or '').strip(),
        'app_name': (request.form.get('app_name') or '').strip(),
        'description': (request.form.get('description') or '').strip(),
        'category': (request.form.get('category') or 'Other').strip(),
        'version_name': (request.form.get('version_name') or '').strip(),
        'dev_note': (request.form.get('dev_note') or '').strip(),
    }
    problems = []
    if require_details:
        if not (2 <= len(fields['developer_name']) <= 60):
            problems.append('Developer name must be 2 to 60 characters')
        if not re.match(r'^[^@\s]+@[^@\s]+\.[A-Za-z]{2,}$', fields['developer_email']):
            problems.append('That email address is not valid')
        if not (2 <= len(fields['app_name']) <= 60):
            problems.append('App name must be 2 to 60 characters')
        if not (20 <= len(fields['description']) <= 3000):
            problems.append('Description must be 20 to 3000 characters')
    apk = request.files.get('apk')
    if not apk or not apk.filename:
        problems.append('An APK file is required')
        apk_bytes = None
    else:
        if not apk.filename.lower().endswith('.apk'):
            problems.append('The file must be a .apk')
        apk_bytes = save_upload(apk, MAX_APK_MB, 'The APK')
    icon_bytes = None
    icon = request.files.get('icon')
    if icon and icon.filename:
        icon_bytes = save_upload(icon, 4, 'The icon')
    shots = []
    for key in ('shot1', 'shot2', 'shot3', 'shot4'):
        f = request.files.get(key)
        if f and f.filename:
            shots.append(save_upload(f, 6, 'A screenshot'))
    if problems:
        raise ValueError(' — '.join(problems))
    return fields, apk_bytes, icon_bytes, shots


def store_revision(sid, fields, apk_bytes, icon_bytes, shots, revision_no):
    analysis = analyze.analyze(apk_bytes)
    apk_name = 'r%d.apk' % revision_no
    gh_put_file(INBOX_REPO, sub_path(sid, apk_name), apk_bytes,
                'appsouq: %s revision %d apk' % (sid, revision_no))
    if icon_bytes:
        gh_put_file(INBOX_REPO, sub_path(sid, 'icon.png'), icon_bytes,
                    'appsouq: %s icon' % sid)
    for i, shot in enumerate(shots, 1):
        gh_put_file(INBOX_REPO, sub_path(sid, 'shot%d.png' % i), shot,
                    'appsouq: %s screenshot %d' % (sid, i))
    return {
        'n': revision_no,
        'created_at': iso(),
        'apk_file': apk_name,
        'apk_size': len(apk_bytes),
        'apk_sha256': analysis['sha256'],
        'version_name': fields['version_name'] or analysis.get('version_name'),
        'package': analysis.get('package'),
        'dev_note': fields['dev_note'],
        'analysis': analysis,
        'status': 'pending',
    }


# ---------------------------------------------------------------- routes
@app.after_request
def cors(resp):
    resp.headers['Access-Control-Allow-Origin'] = '*'
    resp.headers['Access-Control-Allow-Headers'] = 'Content-Type, Authorization'
    resp.headers['Access-Control-Allow-Methods'] = 'GET, POST, OPTIONS'
    resp.headers['Cache-Control'] = 'no-store'
    return resp


@app.route('/api/<path:_any>', methods=['OPTIONS'])
def preflight(_any):
    return ('', 204)


@app.route('/')
def index():
    return jsonify({
        'name': STORE_NAME,
        'store': STORE_URL,
        'status': 'ok',
        'published_repo': PUBLIC_REPO,
        'time': iso(),
    })


@app.route('/api/health')
def health():
    return jsonify({'ok': True, 'time': iso()})


@app.route('/api/apps')
def api_apps():
    data = read_apps()
    return jsonify({'store': STORE_NAME, 'updated_at': data.get('updated_at'),
                    'apps': data.get('apps', [])})


@app.route('/api/submit', methods=['POST'])
def api_submit():
    ip = (request.headers.get('X-Forwarded-For', request.remote_addr or '') or '').split(',')[0].strip()
    hits = [t for t in _SUBMIT_HITS.get(ip, []) if now() - t < 3600]
    if len(hits) >= 6:
        return jsonify({'ok': False, 'error': 'Too many uploads from this device. Try again a bit later.'}), 429
    try:
        fields, apk_bytes, icon_bytes, shots = parse_form()
    except ValueError as exc:
        return jsonify({'ok': False, 'error': str(exc)}), 400

    sid = secrets.token_hex(5)
    dev_token = secrets.token_hex(12)
    revision = store_revision(sid, fields, apk_bytes, icon_bytes, shots, 1)
    meta = {
        'id': sid,
        'created_at': iso(),
        'updated_at': iso(),
        'status': 'pending',
        'developer_name': fields['developer_name'],
        'developer_email': fields['developer_email'],
        'app_name': fields['app_name'],
        'description': fields['description'],
        'category': fields['category'],
        'version_name': revision.get('version_name'),
        'package': revision.get('package'),
        'dev_token': dev_token,
        'revisions': [revision],
        'review_notes': [],
        'published': None,
    }
    write_sub(sid, meta)
    _SUBMIT_HITS.setdefault(ip, []).append(now())
    status_url = '%s#/status?id=%s&t=%s' % (STORE_URL, sid, dev_token)
    return jsonify({'ok': True, 'id': sid, 'token': dev_token,
                    'status_url': status_url,
                    'message': 'Got it — your app is in review now.'})


@app.route('/api/status/<sid>')
def api_status(sid):
    meta = read_sub(sid)
    token = request.args.get('t', '')
    if not meta or not token or not hmac.compare_digest(token, meta.get('dev_token', '')):
        return jsonify({'ok': False, 'error': 'not found'}), 404
    last = meta['revisions'][-1] if meta.get('revisions') else {}
    return jsonify({
        'ok': True,
        'id': meta['id'],
        'app_name': meta['app_name'],
        'status': meta['status'],
        'created_at': meta['created_at'],
        'updated_at': meta.get('updated_at'),
        'notes': meta.get('review_notes', []),
        'revisions': [{'n': r['n'], 'created_at': r['created_at'],
                       'version_name': r.get('version_name'),
                       'apk_size': r.get('apk_size'),
                       'dev_note': r.get('dev_note')} for r in meta.get('revisions', [])],
        'analysis_flags': (last.get('analysis') or {}).get('flags', []),
        'published_url': (meta.get('published') or {}).get('url'),
    })


@app.route('/api/status/<sid>/resubmit', methods=['POST'])
def api_resubmit(sid):
    meta = read_sub(sid)
    token = request.args.get('t', '') or request.form.get('t', '')
    if not meta or not token or not hmac.compare_digest(token, meta.get('dev_token', '')):
        return jsonify({'ok': False, 'error': 'not found'}), 404
    if meta.get('status') == 'approved':
        return jsonify({'ok': False, 'error': 'This app is already published. Send the new version as a new submission.'}), 400
    try:
        fields, apk_bytes, icon_bytes, shots = parse_form(require_details=False)
    except ValueError as exc:
        return jsonify({'ok': False, 'error': str(exc)}), 400
    fields['developer_name'] = fields['developer_name'] or meta.get('developer_name', '')
    fields['developer_email'] = fields['developer_email'] or meta.get('developer_email', '')
    fields['app_name'] = fields['app_name'] or meta.get('app_name', '')
    fields['description'] = fields['description'] or meta.get('description', '')
    revision = store_revision(sid, fields, apk_bytes, icon_bytes, shots,
                              len(meta.get('revisions', [])) + 1)
    meta['revisions'].append(revision)
    meta['status'] = 'pending'
    meta['version_name'] = revision.get('version_name') or meta.get('version_name')
    meta['package'] = revision.get('package') or meta.get('package')
    write_sub(sid, meta)
    return jsonify({'ok': True, 'id': sid, 'message': 'New version received — it is in review now.'})


@app.route('/api/admin/login', methods=['POST'])
def admin_login():
    body = json_body()
    password = (body.get('password') or '').strip()
    if not ADMIN_PASSWORD:
        return jsonify({'ok': False, 'error': 'ADMIN_PASSWORD not configured'}), 500
    if not hmac.compare_digest(password, ADMIN_PASSWORD):
        time.sleep(0.4)
        return jsonify({'ok': False, 'error': 'wrong password'}), 401
    return jsonify({'ok': True, 'token': make_session(), 'store': STORE_NAME})


@app.route('/api/admin/queue')
def admin_queue():
    if not admin_ok():
        return jsonify({'ok': False, 'error': 'unauthorized'}), 401
    items = []
    for meta in all_subs():
        last = meta['revisions'][-1] if meta.get('revisions') else {}
        an = last.get('analysis') or {}
        items.append({
            'id': meta['id'],
            'app_name': meta.get('app_name'),
            'developer_name': meta.get('developer_name'),
            'developer_email': meta.get('developer_email'),
            'status': meta.get('status'),
            'created_at': meta.get('created_at'),
            'updated_at': meta.get('updated_at'),
            'package': an.get('package') or meta.get('package'),
            'version_name': last.get('version_name'),
            'size': last.get('apk_size'),
            'sha256': last.get('apk_sha256'),
            'flags': an.get('flags', []),
            'high_risk': len(an.get('high_risk_permissions', [])),
            'revisions': len(meta.get('revisions', [])),
            'icon': thumb_url(meta['id'], 'icon.png') if meta.get('revisions') else None,
        })
    order = {'pending': 0, 'changes_requested': 1, 'approved': 2, 'rejected': 3}
    items.sort(key=lambda i: (order.get(i['status'], 9), i.get('created_at') or ''))
    return jsonify({'ok': True, 'items': items})


@app.route('/api/admin/submission/<sid>')
def admin_submission(sid):
    if not admin_ok():
        return jsonify({'ok': False, 'error': 'unauthorized'}), 401
    meta = read_sub(sid)
    if not meta:
        return jsonify({'ok': False, 'error': 'not found'}), 404
    meta.pop('dev_token', None)
    for r in meta.get('revisions', []):
        r['apk_url'] = thumb_url(sid, r['apk_file'])
        r['icon_url'] = thumb_url(sid, 'icon.png')
        r['shots'] = [thumb_url(sid, 'shot%d.png' % i) for i in range(1, 5)]
    return jsonify({'ok': True, 'submission': meta})


@app.route('/api/admin/file/<sid>/<name>')
def admin_file(sid, name):
    if not admin_ok():
        return jsonify({'ok': False, 'error': 'unauthorized'}), 401
    if not re.match(r'^(r\d+\.apk|icon\.png|shot[1-4]\.png)$', name):
        return jsonify({'ok': False, 'error': 'bad name'}), 400
    data, _sha = gh_get_file(INBOX_REPO, sub_path(sid, name))
    if not data:
        return jsonify({'ok': False, 'error': 'missing'}), 404
    mime = 'application/vnd.android.package-archive' if name.endswith('.apk') else 'image/png'
    return Response(data, mimetype=mime)


@app.route('/api/admin/note', methods=['POST'])
def admin_note():
    if not admin_ok():
        return jsonify({'ok': False, 'error': 'unauthorized'}), 401
    body = json_body()
    sid = body.get('id')
    note = (body.get('note') or '').strip()
    if not sid or not note:
        return jsonify({'ok': False, 'error': 'id and note required'}), 400
    meta = read_sub(sid)
    if not meta:
        return jsonify({'ok': False, 'error': 'not found'}), 404
    meta.setdefault('review_notes', []).append({
        'at': iso(), 'by': 'reviewer', 'text': note,
        'decision': body.get('decision') or 'note',
    })
    write_sub(sid, meta)
    return jsonify({'ok': True})


def publish(meta):
    apps = read_apps()
    last = meta['revisions'][-1]
    apk_bytes, _sha = gh_get_file(INBOX_REPO, sub_path(meta['id'], last['apk_file']))
    if not apk_bytes:
        raise RuntimeError('APK missing from the inbox')

    existing = None
    for a in apps['apps']:
        if a.get('package') and a.get('package') == last.get('package'):
            existing = a
            break
    if existing:
        slug = existing['slug']
    else:
        slug = slugify(meta['app_name'], '')
        if not slug:
            parts = (last.get('package') or '').split('.')
            slug = slugify('-'.join(parts[-2:]) if len(parts) >= 2 else (parts[-1] if parts else ''), '')
        if not slug:
            slug = 'app-%s' % meta['id']
    if not existing:
        while any(a['slug'] == slug for a in apps['apps']):
            slug = '%s-%s' % (slug, secrets.token_hex(2))

    gh_put_file(PUBLIC_REPO, 'apps/%s/app.apk' % slug, apk_bytes,
                'appsouq: publish %s' % slug)
    icon_bytes, _ = gh_get_file(INBOX_REPO, sub_path(meta['id'], 'icon.png'))
    if icon_bytes:
        gh_put_file(PUBLIC_REPO, 'apps/%s/icon.png' % slug, icon_bytes,
                    'appsouq: icon %s' % slug)
    shots = []
    for i in range(1, 5):
        shot, _ = gh_get_file(INBOX_REPO, sub_path(meta['id'], 'shot%d.png' % i))
        if shot:
            gh_put_file(PUBLIC_REPO, 'apps/%s/shot%d.png' % (slug, i), shot,
                        'appsouq: screenshot %s' % slug)
            shots.append('apps/%s/shot%d.png' % (slug, i))

    entry = {
        'slug': slug,
        'name': meta['app_name'],
        'developer': meta['developer_name'],
        'category': meta.get('category') or 'Other',
        'description': meta['description'],
        'version': last.get('version_name') or '',
        'package': last.get('package') or '',
        'size': last.get('apk_size'),
        'sha256': last.get('apk_sha256'),
        'icon': 'apps/%s/icon.png' % slug if icon_bytes else '',
        'apk': 'apps/%s/app.apk' % slug,
        'screenshots': shots,
        'permissions': (last.get('analysis') or {}).get('high_risk_permissions', []),
        'published_at': iso(),
        'submission_id': meta['id'],
    }
    if existing:
        apps['apps'] = [entry if a['slug'] == slug else a for a in apps['apps']]
    else:
        apps['apps'].insert(0, entry)
    write_apps(apps)
    return entry


@app.route('/api/admin/decision', methods=['POST'])
def admin_decision():
    if not admin_ok():
        return jsonify({'ok': False, 'error': 'unauthorized'}), 401
    body = json_body()
    sid = body.get('id')
    action = body.get('action')
    note = (body.get('note') or '').strip()
    if action not in ('approve', 'changes', 'reject'):
        return jsonify({'ok': False, 'error': 'bad action'}), 400
    meta = read_sub(sid)
    if not meta:
        return jsonify({'ok': False, 'error': 'not found'}), 404
    if action in ('changes', 'reject') and not note:
        return jsonify({'ok': False, 'error': 'Write a note for the developer first'}), 400

    if action == 'approve':
        entry = publish(meta)
        meta['status'] = 'approved'
        meta['published'] = {'slug': entry['slug'], 'url': public_app_url(entry['slug']),
                             'at': iso()}
        if note:
            meta.setdefault('review_notes', []).append(
                {'at': iso(), 'by': 'reviewer', 'text': note, 'decision': 'approve'})
        write_sub(sid, meta)
        return jsonify({'ok': True, 'status': 'approved', 'url': public_app_url(entry['slug'])})

    meta['status'] = 'changes_requested' if action == 'changes' else 'rejected'
    meta.setdefault('review_notes', []).append(
        {'at': iso(), 'by': 'reviewer', 'text': note, 'decision': action})
    if meta.get('revisions'):
        meta['revisions'][-1]['status'] = action
    write_sub(sid, meta)
    return jsonify({'ok': True, 'status': meta['status']})


@app.route('/api/admin/unpublish', methods=['POST'])
def admin_unpublish():
    if not admin_ok():
        return jsonify({'ok': False, 'error': 'unauthorized'}), 401
    body = json_body()
    slug = body.get('slug')
    apps = read_apps()
    entry = next((a for a in apps['apps'] if a['slug'] == slug), None)
    if not entry:
        return jsonify({'ok': False, 'error': 'not found'}), 404
    apps['apps'] = [a for a in apps['apps'] if a['slug'] != slug]
    write_apps(apps)
    for path in [entry.get('apk'), entry.get('icon')] + entry.get('screenshots', []):
        if path:
            try:
                gh_delete_file(PUBLIC_REPO, path, 'appsouq: unpublish %s' % slug)
            except Exception:
                pass
    if entry.get('submission_id'):
        meta = read_sub(entry['submission_id'])
        if meta:
            meta['status'] = 'unpublished'
            meta['published'] = None
            write_sub(entry['submission_id'], meta)
    return jsonify({'ok': True})


@app.errorhandler(413)
def too_large(_e):
    return jsonify({'ok': False,
                    'error': 'The file is larger than the %d MB limit' % MAX_APK_MB}), 413


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=int(os.environ.get('PORT', '5000')), debug=False)
