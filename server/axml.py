"""Minimal Android binary XML (AXML) reader.

Only what the AppSouq review screen needs: the manifest's package name,
version, SDK levels, permissions and a few application flags.
"""
import struct

CHUNK_XML = 0x0003
CHUNK_STRING_POOL = 0x0001
CHUNK_START_ELEMENT = 0x0100


def _read_string_pool(data, off):
    _typ, hsize, _size = struct.unpack_from('<HHI', data, off)
    scount, _stcount, flags, sstart, _tstart = struct.unpack_from('<IIIII', data, off + 8)
    utf8 = bool(flags & 0x100)
    offs = struct.unpack_from('<%dI' % scount, data, off + hsize)
    base = off + sstart
    out = []
    for o in offs:
        p = base + o
        try:
            if utf8:
                n = data[p]
                p += 1
                if n & 0x80:
                    n = ((n & 0x7f) << 8) | data[p]
                    p += 1
                n2 = data[p]
                p += 1
                if n2 & 0x80:
                    n2 = ((n2 & 0x7f) << 8) | data[p]
                    p += 1
                out.append(data[p:p + n2].decode('utf-8', 'replace'))
            else:
                n = struct.unpack_from('<H', data, p)[0]
                p += 2
                if n & 0x8000:
                    n2 = struct.unpack_from('<H', data, p)[0]
                    p += 2
                    n = ((n & 0x7fff) << 16) | n2
                out.append(data[p:p + n * 2].decode('utf-16-le', 'replace'))
        except Exception:
            out.append('')
    return out


def parse(data):
    """Return (elements, strings). elements is a list of (tag, attrs)."""
    if len(data) < 8:
        raise ValueError('empty')
    typ, hsize, _total = struct.unpack_from('<HHI', data, 0)
    if typ != CHUNK_XML:
        raise ValueError('not android binary xml')
    off = hsize
    strings = []
    elems = []
    while off + 8 <= len(data):
        ctyp, _chdr, csize = struct.unpack_from('<HHI', data, off)
        if csize < 8:
            break
        if ctyp == CHUNK_STRING_POOL:
            strings = _read_string_pool(data, off)
        elif ctyp == CHUNK_START_ELEMENT:
            name_i = struct.unpack_from('<I', data, off + 20)[0]
            astart, asize, acount = struct.unpack_from('<HHH', data, off + 24)
            attrs = {}
            for i in range(acount):
                a = off + 16 + astart + i * asize
                if a + 20 > len(data):
                    break
                _ans, aname, araw = struct.unpack_from('<III', data, a)
                _dsize, _res0, dtype, dval = struct.unpack_from('<HBBI', data, a + 12)
                key = strings[aname] if aname < len(strings) else str(aname)
                if araw != 0xFFFFFFFF and araw < len(strings):
                    val = strings[araw]
                elif dtype == 0x03 and dval < len(strings):
                    val = strings[dval]
                elif dtype == 0x12:
                    val = bool(dval)
                else:
                    val = dval
                attrs[key] = val
            tag = strings[name_i] if name_i < len(strings) else ''
            elems.append((tag, attrs))
        off += csize
    return elems, strings


def manifest_info(data):
    elems, _strings = parse(data)
    info = {
        'package': None, 'version_name': None, 'version_code': None,
        'min_sdk': None, 'target_sdk': None, 'permissions': [],
        'activities': 0, 'services': 0, 'receivers': 0, 'providers': 0,
        'debuggable': False, 'cleartext': None, 'allow_backup': None,
        'app_label': None,
    }
    for tag, attrs in elems:
        if tag == 'manifest':
            info['package'] = attrs.get('package')
            info['version_name'] = attrs.get('versionName')
            info['version_code'] = attrs.get('versionCode')
        elif tag == 'uses-sdk':
            info['min_sdk'] = attrs.get('minSdkVersion')
            info['target_sdk'] = attrs.get('targetSdkVersion')
        elif tag == 'uses-permission':
            n = attrs.get('name')
            if n:
                info['permissions'].append(n)
        elif tag == 'uses-permission-sdk-23':
            n = attrs.get('name')
            if n:
                info['permissions'].append(n)
        elif tag == 'application':
            info['debuggable'] = bool(attrs.get('debuggable'))
            if 'usesCleartextTraffic' in attrs:
                info['cleartext'] = bool(attrs.get('usesCleartextTraffic'))
            if 'allowBackup' in attrs:
                info['allow_backup'] = bool(attrs.get('allowBackup'))
            info['app_label'] = attrs.get('label')
        elif tag == 'activity' or tag == 'activity-alias':
            info['activities'] += 1
        elif tag == 'service':
            info['services'] += 1
        elif tag == 'receiver':
            info['receivers'] += 1
        elif tag == 'provider':
            info['providers'] += 1
    info['permissions'] = sorted(set(info['permissions']))
    if not info['package'] or not info['permissions']:
        # Some packers write element nodes without the attribute block.
        # The string table still holds the package and permission names,
        # so fall back to it and mark the source.
        import re as _re
        strings = _strings
        pkg = None
        for st in strings:
            if _re.match(r'^[a-z][a-z0-9_]*(\.[a-z0-9_]+){2,}$', st) and not st.startswith(
                    ('android.', 'com.android.', 'androidx.', 'http')):
                pkg = st
                break
        perms = [st for st in strings if st.startswith('android.permission.')]
        ver = None
        for st in strings:
            if _re.match(r'^\d+(\.\d+){1,3}$', st):
                ver = st
                break
        if not info['package'] and pkg:
            info['package'] = pkg
            info['package_source'] = 'string table'
        if not info['permissions'] and perms:
            info['permissions'] = sorted(set(perms))
        if not info['version_name'] and ver:
            info['version_name'] = ver
            info['version_source'] = 'string table'
    return info
