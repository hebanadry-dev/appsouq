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
    sha = res.get('sha')
    raw = res.get('content') or ''
    if res.get('encoding') == 'none' or not raw:
        # The contents API stops inlining a file's bytes above 1 MB, so a big
        # APK comes back with no content. Read the blob itself instead of
        # treating the file as missing.
        blob = _gh('GET', '/repos/%s/git/blobs/%s' % (repo, sha))
        raw = blob.get('content') or ''
    return base64.b64decode(raw), sha


def gh_put_file(repo, path, content, message, sha=None):
    # GitHub refuses to overwrite an existing file without its blob sha.
    # Fetch it when the caller did not pass one, so a second publish of the
    # same app (a new version, a re-approval) updates the file instead of 422.
    if not sha:
        try:
            _existing, sha = gh_get_file(repo, path)
        except Exception:
            sha = None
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

    acc = current_account()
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
        'owner_account_id': acc['id'] if acc else None,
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
            # Same package means "a new version of that app" only when it comes
            # from the same account or carries the same name. Otherwise it is a
            # different app that happens to reuse a package name, and it must not
            # take over the existing listing.
            same_owner = (not a.get('owner_account_id')) or (a.get('owner_account_id') == meta.get('owner_account_id'))
            same_name = (a.get('name') or '').strip().lower() == (meta.get('app_name') or '').strip().lower()
            if same_owner or same_name:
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
        'owner_account_id': meta.get('owner_account_id'),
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
        try:
            entry = publish(meta)
        except Exception as exc:
            import traceback
            traceback.print_exc()
            return jsonify({'ok': False, 'error': 'Publish failed: %s' % exc}), 500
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



# ---------------------------------------------------------------- accounts
ACCOUNTS_PATH = 'accounts.json'
RATINGS_PATH = 'ratings.json'
STATS_PATH = 'stats.json'


def _load(name, default):
    raw, _sha = gh_get_file(INBOX_REPO, name)
    if not raw:
        return default
    try:
        return json.loads(raw.decode())
    except Exception:
        return default


def _save(name, data):
    body = json.dumps(data, ensure_ascii=False, indent=1).encode()
    _raw, sha = gh_get_file(INBOX_REPO, name)
    gh_put_file(INBOX_REPO, name, body, 'appsouq: %s' % name, sha=sha)


def hash_password(password, salt=None):
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac('sha256', password.encode(), bytes.fromhex(salt), 200000)
    return salt, digest.hex()


def check_password(password, salt, expected):
    _salt, digest = hash_password(password, salt)
    return hmac.compare_digest(digest, expected)


def issue_session(account_id):
    payload = '%s:%d' % (account_id, now() + SESSION_DAYS * 86400)
    sig = hmac.new(SECRET_KEY.encode(), payload.encode(), hashlib.sha256).hexdigest()[:40]
    return payload + '.' + sig


def session_account_id(token):
    if not token or '.' not in token:
        return None
    payload, sig = token.rsplit('.', 1)
    good = hmac.new(SECRET_KEY.encode(), payload.encode(), hashlib.sha256).hexdigest()[:40]
    if not hmac.compare_digest(sig, good):
        return None
    try:
        aid, exp = payload.split(':')
    except ValueError:
        return None
    if int(exp) < now():
        return None
    return aid


def bearer_token():
    auth = request.headers.get('Authorization', '')
    if auth.lower().startswith('bearer '):
        return auth[7:]
    return request.args.get('t', '')


def current_account():
    aid = session_account_id(bearer_token())
    if not aid:
        return None
    data = _load(ACCOUNTS_PATH, {'accounts': []})
    for acc in data.get('accounts', []):
        if acc['id'] == aid:
            return acc
    return None


def public_account(acc):
    return {'id': acc['id'], 'username': acc['username'], 'email': acc['email'],
            'created_at': acc.get('created_at')}


@app.route('/api/auth/signup', methods=['POST'])
def auth_signup():
    body = json_body()
    username = (body.get('username') or '').strip()
    email = (body.get('email') or '').strip().lower()
    password = body.get('password') or ''
    if not re.match(r'^[A-Za-z0-9_.-]{3,24}$', username):
        return jsonify({'ok': False, 'error': 'Username must be 3 to 24 characters: letters, numbers, dot, dash or underscore'}), 400
    if not re.match(r'^[^@\s]+@[^@\s]+\.[A-Za-z]{2,}$', email):
        return jsonify({'ok': False, 'error': 'That email address is not valid'}), 400
    if len(password) < 8:
        return jsonify({'ok': False, 'error': 'Password must be at least 8 characters'}), 400
    data = _load(ACCOUNTS_PATH, {'accounts': []})
    for acc in data['accounts']:
        if acc['username'].lower() == username.lower():
            return jsonify({'ok': False, 'error': 'That username is taken'}), 409
        if acc['email'].lower() == email:
            return jsonify({'ok': False, 'error': 'There is already an account with that email'}), 409
    salt, digest = hash_password(password)
    acc = {'id': secrets.token_hex(6), 'username': username, 'email': email,
           'salt': salt, 'hash': digest, 'created_at': iso()}
    data['accounts'].append(acc)
    _save(ACCOUNTS_PATH, data)

    # claim submissions that belong to this person
    claimed = []
    try:
        for meta in all_subs():
            if meta.get('owner_account_id'):
                continue
            same_email = (meta.get('developer_email') or '').lower() == email
            if same_email:
                meta['owner_account_id'] = acc['id']
                write_sub(meta['id'], meta)
                claimed.append(meta['id'])
    except Exception:
        pass
    return jsonify({'ok': True, 'token': issue_session(acc['id']),
                    'account': public_account(acc), 'claimed': claimed})


@app.route('/api/auth/login', methods=['POST'])
def auth_login():
    body = json_body()
    who = (body.get('username') or '').strip().lower()
    password = body.get('password') or ''
    data = _load(ACCOUNTS_PATH, {'accounts': []})
    acc = None
    for a in data['accounts']:
        if a['username'].lower() == who or a['email'].lower() == who:
            acc = a
            break
    if not acc or not check_password(password, acc['salt'], acc['hash']):
        time.sleep(0.4)
        return jsonify({'ok': False, 'error': 'Wrong username or password'}), 401
    return jsonify({'ok': True, 'token': issue_session(acc['id']), 'account': public_account(acc)})


@app.route('/api/auth/me')
def auth_me():
    acc = current_account()
    if not acc:
        return jsonify({'ok': False}), 401
    return jsonify({'ok': True, 'account': public_account(acc)})


# ---------------------------------------------------------------- ratings + downloads
def _slug_exists(slug):
    apps = read_apps()
    return any(a['slug'] == slug for a in apps.get('apps', []))


def _stats():
    return _load(STATS_PATH, {'downloads': {}})


def _ratings():
    return _load(RATINGS_PATH, {'ratings': []})


def rating_summary(slug, ratings=None):
    ratings = ratings if ratings is not None else _ratings()['ratings']
    vals = [r['stars'] for r in ratings if r['app_slug'] == slug]
    if not vals:
        return {'count': 0, 'average': None}
    return {'count': len(vals), 'average': round(sum(vals) / len(vals), 2)}


@app.route('/api/stats')
def api_stats():
    # Public: ratings only. Download and visit numbers are the owner's business
    # and never leave the admin console or her own dashboard.
    ratings = _ratings()['ratings']
    out = {}
    acc = current_account()
    for slug in {r['app_slug'] for r in ratings}:
        out[slug] = {'rating': rating_summary(slug, ratings)}
    mine = {}
    if acc:
        for r in ratings:
            if r['account_id'] == acc['id']:
                mine[r['app_slug']] = r['stars']
    return jsonify({'ok': True, 'apps': out, 'mine': mine})


@app.route('/api/apps/<slug>/download', methods=['POST'])
def api_download(slug):
    apps = read_apps()
    entry = next((a for a in apps.get('apps', []) if a['slug'] == slug), None)
    if not entry:
        return jsonify({'ok': False, 'error': 'not found'}), 404
    acc = current_account()
    ip = (request.headers.get('X-Forwarded-For', request.remote_addr or '') or '').split(',')[0].strip()
    who = acc['id'] if acc else hashlib.sha256(ip.encode()).hexdigest()[:16]
    stats = _stats()
    rec = stats.setdefault('downloads', {}).setdefault(slug, {'total': 0, 'last': {}})
    last = rec.setdefault('last', {}).get(who, 0)
    counted = (now() - last) > 86400
    if counted:
        rec['total'] = int(rec.get('total', 0)) + 1
        rec['last'][who] = now()
        _save(STATS_PATH, stats)
    return jsonify({'ok': True, 'counted': counted, 'url': entry.get('apk')})


VISITS_PATH = 'visits.json'


def _visit_day(ts=None):
    return time.strftime('%Y-%m-%d', time.gmtime(ts if ts is not None else now()))


@app.route('/api/visit', methods=['POST'])
def api_visit():
    """One visit per browser session. Opening the store again in the same
    session is the same visit, so a refresh never inflates the number."""
    body = json_body()
    sid = str(body.get('sid') or '')[:64]
    if not sid:
        return jsonify({'ok': False, 'error': 'no session id'}), 400
    key = hashlib.sha256(sid.encode()).hexdigest()[:20]
    data = _load(VISITS_PATH, {'total': 0, 'days': {}, 'seen': {}})
    seen = data.setdefault('seen', {})
    cutoff = now() - 7 * 86400
    for k in [k for k, t in seen.items() if not isinstance(t, (int, float)) or t < cutoff]:
        seen.pop(k, None)
    if key in seen:
        return jsonify({'ok': True, 'counted': False})
    seen[key] = now()
    data['total'] = int(data.get('total', 0)) + 1
    day = _visit_day()
    data.setdefault('days', {})[day] = int(data.get('days', {}).get(day, 0)) + 1
    _save(VISITS_PATH, data)
    return jsonify({'ok': True, 'counted': True})


@app.route('/api/admin/numbers')
def api_admin_numbers():
    """Owner-only: visits and per-app downloads. Never public."""
    if not admin_ok():
        return jsonify({'ok': False, 'error': 'unauthorized'}), 401
    visits = _load(VISITS_PATH, {'total': 0, 'days': {}})
    days = visits.get('days', {}) or {}
    today = _visit_day()
    week = []
    t = now()
    for i in range(7):
        week.append(_visit_day(t - i * 86400))
    stats = _stats()
    ratings = _ratings()['ratings']
    apps = []
    for a in read_apps().get('apps', []):
        slug = a['slug']
        apps.append({
            'slug': slug,
            'name': a.get('name'),
            'downloads': int(stats.get('downloads', {}).get(slug, {}).get('total', 0)),
            'rating': rating_summary(slug, ratings),
        })
    return jsonify({'ok': True,
                    'visits': {
                        'total': int(visits.get('total', 0)),
                        'today': int(days.get(today, 0)),
                        'last7': sum(int(days.get(d, 0)) for d in week),
                        'by_day': {d: int(days[d]) for d in sorted(days)[-14:]},
                    },
                    'apps': apps})


@app.route('/api/apps/<slug>/rate', methods=['POST'])
def api_rate(slug):
    acc = current_account()
    if not acc:
        return jsonify({'ok': False, 'error': 'Sign in to rate an app'}), 401
    body = json_body()
    try:
        stars = int(body.get('stars'))
    except (TypeError, ValueError):
        stars = 0
    if stars < 1 or stars > 5:
        return jsonify({'ok': False, 'error': 'Rating must be 1 to 5 stars'}), 400
    data = _ratings()
    found = None
    for r in data['ratings']:
        if r['app_slug'] == slug and r['account_id'] == acc['id']:
            found = r
            break
    if found:
        found['stars'] = stars
        found['updated_at'] = iso()
    else:
        data['ratings'].append({'app_slug': slug, 'account_id': acc['id'],
                                'stars': stars, 'updated_at': iso()})
    _save(RATINGS_PATH, data)
    return jsonify({'ok': True, 'rating': rating_summary(slug, data['ratings']), 'mine': stars})


@app.route('/api/me/claim', methods=['POST'])
def api_claim():
    acc = current_account()
    if not acc:
        return jsonify({'ok': False, 'error': 'Sign in first'}), 401
    body = json_body()
    sid = (body.get('id') or '').strip()
    token = (body.get('token') or '').strip()
    meta = read_sub(sid) if sid else None
    if not meta or not token or not hmac.compare_digest(token, meta.get('dev_token', '')):
        return jsonify({'ok': False, 'error': 'That submission link is not valid'}), 404
    meta['owner_account_id'] = acc['id']
    write_sub(sid, meta)
    return jsonify({'ok': True, 'app_name': meta.get('app_name')})


@app.route('/api/me/submissions')
def api_my_submissions():
    acc = current_account()
    if not acc:
        return jsonify({'ok': False, 'error': 'Sign in first'}), 401
    apps = read_apps()
    by_slug = {a['slug']: a for a in apps.get('apps', [])}
    stats = _stats().get('downloads', {})
    ratings = _ratings()['ratings']
    out = []
    for meta in all_subs():
        if meta.get('owner_account_id') != acc['id']:
            continue
        pub = meta.get('published') or {}
        slug = pub.get('slug')
        entry = by_slug.get(slug) if slug else None
        out.append({
            'id': meta['id'],
            'app_name': meta.get('app_name'),
            'status': meta.get('status'),
            'version': meta.get('version_name'),
            'created_at': meta.get('created_at'),
            'updated_at': meta.get('updated_at'),
            'slug': slug,
            'url': pub.get('url'),
            'downloads': int(stats.get(slug, {}).get('total', 0)) if slug else 0,
            'rating': rating_summary(slug, ratings) if slug else {'count': 0, 'average': None},
            'review_notes': [n for n in meta.get('review_notes', []) if n.get('text')][-3:],
        })
    out.sort(key=lambda m: m.get('created_at', ''), reverse=True)
    return jsonify({'ok': True, 'account': public_account(acc), 'submissions': out})


@app.route('/api/admin/assign', methods=['POST'])
def admin_assign():
    if not admin_ok():
        return jsonify({'ok': False, 'error': 'unauthorized'}), 401
    body = json_body()
    sid = body.get('id')
    email = (body.get('email') or '').strip().lower()
    meta = read_sub(sid) if sid else None
    if not meta:
        return jsonify({'ok': False, 'error': 'not found'}), 404
    data = _load(ACCOUNTS_PATH, {'accounts': []})
    acc = next((a for a in data['accounts'] if a['email'].lower() == email or a['username'].lower() == email), None)
    if not acc:
        return jsonify({'ok': False, 'error': 'no account with that email or username'}), 404
    meta['owner_account_id'] = acc['id']
    write_sub(sid, meta)
    return jsonify({'ok': True, 'account': public_account(acc)})


@app.errorhandler(413)
def too_large(_e):
    return jsonify({'ok': False,
                    'error': 'The file is larger than the %d MB limit' % MAX_APK_MB}), 413


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=int(os.environ.get('PORT', '5000')), debug=False)
