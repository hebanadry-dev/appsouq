"""Static inspection of a submitted APK for the AppSouq review queue.

What this can and cannot do is stated plainly in the admin screen: it reads
the file as a zip, decodes the manifest, checks for signing blocks, lists
embedded URLs and flags permissions and structures that deserve a look.
It is not an antivirus and cannot prove an app is safe.
"""
import hashlib
import io
import re
import zipfile

import axml

HIGH_RISK_PERMS = {
    'android.permission.SEND_SMS': 'sends SMS',
    'android.permission.READ_SMS': 'reads SMS',
    'android.permission.RECEIVE_SMS': 'receives SMS',
    'android.permission.CALL_PHONE': 'places calls',
    'android.permission.READ_PHONE_STATE': 'reads phone state / IMEI',
    'android.permission.READ_CONTACTS': 'reads contacts',
    'android.permission.WRITE_CONTACTS': 'writes contacts',
    'android.permission.READ_CALL_LOG': 'reads call log',
    'android.permission.RECORD_AUDIO': 'records audio',
    'android.permission.CAMERA': 'uses camera',
    'android.permission.ACCESS_FINE_LOCATION': 'precise location',
    'android.permission.ACCESS_BACKGROUND_LOCATION': 'background location',
    'android.permission.REQUEST_INSTALL_PACKAGES': 'can install other APKs',
    'android.permission.SYSTEM_ALERT_WINDOW': 'draws over other apps',
    'android.permission.BIND_ACCESSIBILITY_SERVICE': 'accessibility service',
    'android.permission.READ_EXTERNAL_STORAGE': 'reads shared storage',
    'android.permission.WRITE_EXTERNAL_STORAGE': 'writes shared storage',
    'android.permission.MANAGE_EXTERNAL_STORAGE': 'all-files access',
    'android.permission.QUERY_ALL_PACKAGES': 'sees all installed apps',
    'android.permission.READ_PHONE_NUMBERS': 'reads phone numbers',
    'android.permission.PROCESS_OUTGOING_CALLS': 'intercepts calls',
    'android.permission.BODY_SENSORS': 'body sensors',
    'android.permission.GET_ACCOUNTS': 'reads device accounts',
}

URL_RE = re.compile(rb'https?://[A-Za-z0-9\-._~:/?#\[\]@!$&\'()*+,;=%]{4,200}')
IP_URL_RE = re.compile(rb'https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}')
TEXTY = ('.dex', '.xml', '.json', '.txt', '.js', '.html', '.properties', '.so', '.arsc')


def _decode_manifest(zf):
    for name in ('AndroidManifest.xml',):
        try:
            return zf.read(name)
        except KeyError:
            return None
    return None


def analyze(data, filename='app.apk'):
    out = {
        'ok': False, 'error': None,
        'sha256': hashlib.sha256(data).hexdigest(),
        'size': len(data),
        'package': None, 'version_name': None, 'version_code': None,
        'min_sdk': None, 'target_sdk': None,
        'permissions': [], 'high_risk_permissions': [],
        'activities': 0, 'services': 0, 'receivers': 0, 'providers': 0,
        'debuggable': False, 'cleartext': None, 'allow_backup': None,
        'signed_v1': False, 'signed_v2plus': False, 'cert_files': [],
        'urls': [], 'ip_urls': [], 'cleartext_urls': [],
        'file_count': 0, 'native_libs': [], 'dex_count': 0,
        'embedded_apks': [], 'largest': [], 'flags': [],
    }
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except Exception as exc:
        out['error'] = 'not a valid APK/ZIP: %s' % exc
        return out
    names = zf.namelist()
    out['file_count'] = len(names)
    out['ok'] = True

    man = _decode_manifest(zf)
    if man:
        try:
            info = axml.manifest_info(man)
            for k in ('package', 'version_name', 'version_code', 'min_sdk', 'target_sdk',
                      'activities', 'services', 'receivers', 'providers', 'debuggable',
                      'cleartext', 'allow_backup'):
                out[k] = info.get(k)
            out['permissions'] = info.get('permissions', [])
            out['manifest_notes'] = []
            if info.get('package_source'):
                out['manifest_notes'].append('package read from the string table (manifest attribute block missing)')
            if info.get('version_source'):
                out['manifest_notes'].append('version read from the string table')
        except Exception as exc:
            out['flags'].append('manifest could not be decoded (%s)' % exc)
    else:
        out['flags'].append('no AndroidManifest.xml in the archive')

    out['high_risk_permissions'] = [
        {'name': p, 'why': HIGH_RISK_PERMS[p]} for p in out['permissions'] if p in HIGH_RISK_PERMS
    ]

    # signing
    certs = [n for n in names if n.upper().startswith('META-INF/') and
             n.upper().endswith(('.RSA', '.DSA', '.EC'))]
    sf = [n for n in names if n.upper().startswith('META-INF/') and n.upper().endswith('.SF')]
    out['cert_files'] = certs[:6]
    out['signed_v1'] = bool(certs and sf)
    out['signed_v2plus'] = b'APK Sig Block 42' in data[-1024 * 1024:] or b'APK Sig Block 42' in data

    # structure
    out['dex_count'] = len([n for n in names if n.endswith('.dex')])
    out['native_libs'] = sorted({n.split('/')[-1] for n in names if n.endswith('.so')})[:10]
    out['embedded_apks'] = [n for n in names if n.endswith(('.apk', '.jar', '.zip'))][:10]
    sized = []
    for n in names:
        try:
            sized.append((zf.getinfo(n).file_size, n))
        except Exception:
            pass
    sized.sort(reverse=True)
    out['largest'] = [{'name': n, 'bytes': s} for s, n in sized[:5]]

    # URLs from texty entries
    urls, ip_urls = [], []
    for n in names:
        if not n.lower().endswith(TEXTY):
            continue
        try:
            raw = zf.read(n)
        except Exception:
            continue
        if len(raw) > 40 * 1024 * 1024:
            continue
        for m in URL_RE.findall(raw):
            try:
                u = m.decode('utf-8', 'ignore').rstrip('.,)')
            except Exception:
                continue
            if u not in urls:
                urls.append(u)
        for m in IP_URL_RE.findall(raw):
            try:
                u = m.decode('utf-8', 'ignore').rstrip('.,)')
            except Exception:
                continue
            if u not in ip_urls:
                ip_urls.append(u)
    out['urls'] = urls[:80]
    out['ip_urls'] = ip_urls[:20]
    out['cleartext_urls'] = [u for u in urls if u.startswith('http://')][:20]

    # flags worth a human look
    if not out['signed_v1'] and not out['signed_v2plus']:
        out['flags'].append('no signature found (unsigned APK)')
    if out['debuggable']:
        out['flags'].append('manifest is debuggable')
    if out['cleartext']:
        out['flags'].append('allows cleartext (http) traffic')
    if out['embedded_apks']:
        out['flags'].append('contains other APK/ZIP/JAR files')
    if out['native_libs']:
        out['flags'].append('ships native libraries')
    if out['ip_urls']:
        out['flags'].append('talks to a raw IP address')
    if len(out['high_risk_permissions']) >= 3:
        out['flags'].append('several high-risk permissions')
    if out['target_sdk'] not in (None, '') and isinstance(out['target_sdk'], int) and out['target_sdk'] < 30:
        out['flags'].append('targets an old Android SDK (%s)' % out['target_sdk'])
    return out
