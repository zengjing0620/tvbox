# -*- coding: utf-8 -*-
"""看看鸭 kankanya.me 源 —— 纯标准库"""
import base64
import hashlib
import json
import random
import re
import sys
import time
import urllib.parse
import urllib.error
import urllib.request
import http.cookiejar

sys.path.append('..')
from base.spider import Spider


# ============ 反爬：/robot.php 人机验证 ============
_SC = "PXhw7UT1B0a9kQDKZsjIASmOezxYG4CHo5Jyfg2b8FLpEvRr3WtVnlqMidu6cN"


def _enc_guard(s):
    out = []
    for ch in s:
        n = _SC.find(ch)
        c = ch if n < 0 else _SC[(n + 3) % 62]
        out.append(_SC[random.randrange(62)])
        out.append(c)
        out.append(_SC[random.randrange(62)])
    return base64.b64encode(''.join(out).encode('latin-1')).decode()


# ============ 播放解密：三层 ============
def _b64d(s):
    return base64.b64decode(s + '=' * (-len(s) % 4))


def _kky_decode(enc):
    """L1 b64+MD5('test')XOR  ->  L2 b64 -> L3 双表置换（urlmode=1）"""
    try:
        k = hashlib.md5(b'test').hexdigest()
        raw = _b64d(enc)
        s1 = ''.join(chr(b ^ ord(k[i % len(k)])) for i, b in enumerate(raw))
        p = _b64d(s1).decode('latin-1')
        seg = p.split('/')
        if len(seg) < 3:
            return ''
        A = json.loads(_b64d(seg[0]).decode('utf-8'))
        B = json.loads(_b64d(seg[1]).decode('utf-8'))
        body = _b64d(seg[2]).decode('latin-1')
        return ''.join(A[B.index(c)] if (c.isalpha() and c in B) else c for c in body)
    except Exception:
        return ''


def _kky_decode2(enc):
    """urlmode=2：atob -> 每 3 取中 -> 表内 -3"""
    try:
        raw = _b64d(enc).decode('latin-1')
        out = []
        for i in range(1, len(raw), 3):
            ch = raw[i]
            n = _SC.find(ch)
            out.append(ch if n < 0 else _SC[(n + 59) % 62])
        return ''.join(out)
    except Exception:
        return ''


class Spider(Spider):
    HOST = 'https://www.kankanya.me'
    UA = ('Mozilla/5.0 (Linux; Android 13; 22021211RC Build/TKQ1.221114.001; wv) '
          'AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/120.0.0.0 Mobile Safari/537.36')

    # 分类：type_id -> (显示名, /show 前缀)
    TYPES = [
        ('dianying', '电影'),
        ('juji', '剧集'),
        ('zongyi', '综艺'),
        ('dongman', '动漫'),
    ]

    def getName(self):
        return '看看鸭'

    def init(self, extend=''):
        self._cj = http.cookiejar.CookieJar()
        self._op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self._cj))
        self._guard_ok = False
        return {'status': 0}

    # ---------- 网络 ----------
    def _hdr(self, ref=None):
        return {
            'User-Agent': self.UA,
            'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
            'Accept-Language': 'zh-CN,zh;q=0.9',
            'Referer': ref or (self.HOST + '/'),
        }

    def _open(self, url, data=None, ref=None, ajax=False):
        h = self._hdr(ref)
        if ajax:
            h['X-Requested-With'] = 'XMLHttpRequest'
            h['Accept'] = 'application/json, text/javascript, */*; q=0.01'
        if data is not None:
            h['Content-Type'] = 'application/x-www-form-urlencoded'
        req = urllib.request.Request(url, data=data, headers=h)
        r = self._op.open(req, timeout=25)
        return r.status, r.read()

    def _is_challenge(self, html):
        return ('人机验证' in html) or ('/robot.php' in html) or ('防火墙正在检查' in html)

    def _pass_guard(self, url):
        """过 /robot.php 闸。整源只做一次，尽量不打疼。"""
        try:
            st, body = self._open(url)
        except Exception:
            return False
        html = body.decode('utf-8', 'replace')
        if not self._is_challenge(html):
            self._guard_ok = True
            return True
        m = re.search(r'var\s+token\s*=\s*encrypt\("([^"]+)"\)', html)
        if not m:
            return False
        tok = m.group(1)
        m2 = re.search(r"var\s+url\s*=\s*'([^']+)'", html)
        path = m2.group(1) if m2 else '/robot.php'
        time.sleep(0.8 + random.random() * 1.2)
        data = ('value=' + urllib.parse.quote(_enc_guard(url), safe='') +
                '&token=' + urllib.parse.quote(_enc_guard(tok), safe='')).encode()
        try:
            self._open(self.HOST + path, data=data, ref=url, ajax=True)
        except Exception:
            return False
        self._guard_ok = True
        return True

    def _get(self, url, ajax=False):
        """带过闸的 GET"""
        if not self._guard_ok:
            self._pass_guard(url)
        st, body = self._open(url, ajax=ajax)
        html = body.decode('utf-8', 'replace')
        if self._is_challenge(html):
            if self._pass_guard(url):
                st, body = self._open(url, ajax=ajax)
                html = body.decode('utf-8', 'replace')
        return html

    def _safe(self, s):
        s = str(s or '')
        try:
            s.encode('ascii')
            return s
        except Exception:
            return urllib.parse.quote(s, safe='')

    # ---------- HTML 解析 ----------
    _CARD = re.compile(
        r'<a\s+href="(/detail/[^"]+)"\s+title="([^"]+)"[^>]*>([\s\S]{0,1200}?)</a>', re.I)

    def _cards(self, html, xml=False):
        out = []
        seen = set()
        for m in self._CARD.finditer(html):
            href, name, body = m.group(1), m.group(2), m.group(3)
            if href in seen:
                continue
            seen.add(href)
            pic = re.search(r'data-original="([^"]+)"', body)
            note = re.search(r'module-item-note">([^<]*)<', body)
            vid = href.rsplit('/', 1)[-1].replace('.html', '')
            out.append({
                'vod_id': vid,
                'vod_name': name.strip(),
                'vod_pic': pic.group(1) if pic else '',
                'vod_remarks': note.group(1).strip() if note else '',
            })
        return out

    def _pagecount(self, html):
        m = re.search(r'href="[^"]*?(\d+)---\.html"[^>]*title="尾页"', html)
        if m:
            try:
                return int(m.group(1))
            except Exception:
                pass
        return 1

    # ---------- 首页 ----------
    def homeContent(self, filter):
        classes = [{'type_id': k, 'type_name': n} for k, n in self.TYPES]
        lst = []
        try:
            html = self._get(self.HOST + '/')
            lst = self._cards(html)
        except Exception:
            pass
        return {'class': classes, 'filters': self._filters(), 'list': lst}

    def homeVideoContent(self):
        return {'list': []}

    def _filters(self):
        """从 /show 页静态取筛选维度（地区/类型/语言/年份）"""
        if getattr(self, '_flt', None):
            return self._flt
        f = {}
        for tid, _ in self.TYPES:
            try:
                html = self._get(self.HOST + '/show/%s-----------.html' % tid)
                g = self._build_filter(html, tid)
                if g:
                    f[tid] = g
            except Exception:
                pass
        self._flt = f
        return f

    def _build_filter(self, html, prefix):
        groups = []
        # 插入位：zone=1 kind=3 lang=4 page=8 year=11（见 _show_url）
        zones = self._screen(html, r'/show/' + prefix + r'-([^"\-]+)----------\.html')
        kinds = self._screen(html, r'/show/' + prefix + r'---([^"\-]+)--------\.html')
        langs = self._screen(html, r'/show/' + prefix + r'----([^"\-]+)-------\.html')
        years = self._screen(html, r'/show/' + prefix + r'-----------(\d{4})\.html')
        if zones:
            groups.append({'key': 'zone', 'name': '地区', 'value': zones})
        if kinds:
            groups.append({'key': 'kind', 'name': '类型', 'value': kinds})
        if langs:
            groups.append({'key': 'lang', 'name': '语言', 'value': langs})
        if years:
            groups.append({'key': 'year', 'name': '年份', 'value': years})
        return groups

    def _screen(self, html, pat):
        vals = []
        seen = set()
        for m in re.finditer(pat, html):
            raw = m.group(1)
            raw = raw if not isinstance(raw, tuple) else raw[0]
            name = urllib.parse.unquote(raw)
            if name in seen:
                continue
            seen.add(name)
            vals.append({'n': name, 'v': raw})
        if not vals:
            return []
        return [{'n': '全部', 'v': ''}] + vals

    # ---------- 分类 ----------
    def categoryContent(self, tid, page, filter, ext):
        pg = int(page or 1)
        f = filter if isinstance(filter, dict) else (ext if isinstance(ext, dict) else {})
        zone = str(f.get('zone', '') or '')
        kind = str(f.get('kind', '') or '')
        lang = str(f.get('lang', '') or '')
        year = str(f.get('year', '') or '')
        url = self.HOST + self._show_url(tid, pg, zone, kind, lang, year)
        html = ''
        lst = []
        try:
            html = self._get(url)
            lst = self._cards(html)
        except Exception:
            pass
        if not lst and pg > 1:
            try:
                html = self._get(self.HOST + self._show_url(tid, pg))
                lst = self._cards(html)
            except Exception:
                pass
        return {'list': lst, 'page': pg, 'pagecount': self._pagecount(html),
                'limit': 40, 'total': 9999}

    def _show_url(self, tid, pg=1, zone='', kind='', lang='', year=''):
        """槽位：0=type 1=zone 2=- 3=kind 4=lang 5-7=- 8=page 9,10=- 11=year"""
        seg = [''] * 12
        seg[0] = tid
        seg[1] = self._safe(zone) if zone else ''
        seg[3] = self._safe(kind) if kind else ''
        seg[4] = self._safe(lang) if lang else ''
        seg[8] = str(pg) if int(pg) > 1 else ''
        seg[11] = str(year) if year else ''
        return '/show/' + '-'.join(seg) + '.html'

    def searchContent(self, key, quick, page='1'):
        pg = int(page or 1)
        q = urllib.parse.quote(key)
        path = '/search/-------------.html?wd=' + q
        if pg > 1:
            path = '/search/%s--------%d---.html?wd=%s' % ('', pg, q)
        try:
            html = self._get(self.HOST + path)
            lst = self._cards(html)
            if not lst:
                # 搜索结果用 module-card-item 结构
                lst = self._cards_card(html)
        except Exception:
            lst, html = [], ''
        return {'list': lst, 'page': pg}

    def _cards_card(self, html):
        """搜索结果卡片：/detail/x.html 在 module-card-item 里"""
        out, seen = [], set()
        for m in re.finditer(r'<a\s+href="(/detail/[^"]+)"\s+class="module-card-item-poster"[\s\S]{0,1500}?</a>',
                             html, re.I):
            href = m.group(1)
            if href in seen:
                continue
            seen.add(href)
            seg = m.group(0)
            pic = re.search(r'data-original="([^"]+)"', seg)
            note = re.search(r'module-item-note">([^<]*)<', seg)
            out.append({
                'vod_id': href.rsplit('/', 1)[-1].replace('.html', ''),
                'vod_name': '',
                'vod_pic': pic.group(1) if pic else '',
                'vod_remarks': note.group(1).strip() if note else '',
            })
        # 名字在 module-card-item-title 里
        for i, item in enumerate(out):
            m = re.search(r'module-card-item-title[\s\S]{0,300}?<strong>([^<]+)</strong>', html)
            if m and not item['vod_name']:
                mm = re.findall(
                    r'href="/detail/%s\.html"[^>]*>\s*(?:<strong>)?([^<]+)' % re.escape(item['vod_id']),
                    html)
                if mm:
                    item['vod_name'] = mm[-1].strip()
        return [x for x in out if x['vod_name']]

    # ---------- 详情 ----------
    def detailContent(self, ids):
        vid = str(ids[0]).strip()
        url = self.HOST + '/detail/%s.html' % vid
        html = self._get(url)
        name = ''
        m = re.search(r'<h1>([^<]+)</h1>', html)
        if m:
            name = m.group(1).strip()
        if not name:
            m = re.search(r'<title>([^<]+?)详情', html)
            name = m.group(1).strip() if m else vid
        pic = ''
        m = re.search(r'data-original="([^"]+)"', html)
        if m:
            pic = m.group(1)
        desc = ''
        m = re.search(r'module-info-introduction-content">\s*<p>([\s\S]*?)</p>', html)
        if m:
            desc = re.sub(r'<[^>]+>', '', m.group(1)).strip()
        year = ''
        m = re.search(r'/show/[^"]*?(\d{4})\.html"[^>]*>(\d{4})</a>', html)
        if m:
            year = m.group(1)
        area = ''
        m = re.search(r'/show/[^"]*%[^"]*----------\.html"[^>]*>([^<]+)</a>', html)
        if m:
            area = m.group(1)
        # 线路：多个 panel，每个 panel 一组 play 链接
        panels = re.split(r'id="panel\d+"', html)
        tabs = re.findall(r'data-dropdown-value="([^"]+)"><span>([^<]+)</span>', html)
        froms, urls = [], []
        pidx = 0
        for seg in panels[1:]:
            links = re.findall(r'href="(/play/[^"]+)"[^>]*title="[^"]*第?([^"<]*)集?"[^>]*>\s*<span>([^<]+)</span>', seg)
            if not links:
                links = [(h, '', t) for h, t in re.findall(r'href="(/play/[^"]+)"[^>]*>\s*<span>([^<]+)</span>', seg)]
            if not links:
                continue
            nm = tabs[pidx][1] if pidx < len(tabs) else ('线路%d' % (pidx + 1))
            pidx += 1
            eps = []
            for h, _, ep in links:
                if not ep:
                    ep = '第%d集' % (len(eps) + 1)
                eps.append('%s$%s' % (ep.replace('$', '_'), h))
            if eps:
                froms.append(nm)
                urls.append('#'.join(eps))
        if not froms:
            links = re.findall(r'href="(/play/[^"]+)"[^>]*>\s*<span>([^<]+)</span>', html)
            eps = ['%s$%s' % (t.replace('$', '_'), h) for h, t in links]
            if eps:
                froms.append('线路1')
                urls.append('#'.join(eps))
        vod = {
            'vod_id': vid,
            'vod_name': name,
            'vod_pic': pic,
            'vod_year': year,
            'vod_area': area,
            'vod_content': desc,
            'vod_play_from': '$$$'.join(froms),
            'vod_play_url': '$$$'.join(urls),
        }
        return {'list': [vod]}

    # ---------- 播放 ----------
    def playerContent(self, flag, id, vipFlags):
        raw = str(id or '').strip()
        if '$' in raw:
            raw = raw.split('$')[-1]
        path = raw if raw.startswith('/') else '/' + raw.lstrip('/')
        url = self.HOST + path if not path.startswith('http') else path
        play_ref = url
        try:
            html = self._get(url)
            m = re.search(r'var\s+player_aaaa=(\{[\s\S]*?\})</script>', html)
            if m:
                d = json.loads(m.group(1))
                vid = d.get('url', '')
                if vid:
                    api = self.HOST + '/kkyplayer/api.php'
                    data = urllib.parse.urlencode({'vid': vid}).encode()
                    st, body = self._open(api, data=data, ref=url, ajax=True)
                    txt = body.decode('utf-8', 'replace')
                    i = txt.find('{')
                    j = json.loads(txt[i:])
                    if int(j.get('code', 0)) == 200:
                        dat = j['data']
                        mode = str(dat.get('urlmode', '1'))
                        direct = _kky_decode2(dat['url']) if mode == '2' else _kky_decode(dat['url'])
                        if not direct.startswith('http'):
                            direct = _kky_decode(dat['url']) or _kky_decode2(dat['url'])
                        if direct.startswith('http'):
                            # m3u8 走代理：要跟 302 拿真实 base，且部分 CDN 要 ASCII 播放页 Referer
                            if '.m3u8' in direct or 'viedo.php' in direct:
                                ref_ascii = play_ref
                                try:
                                    ref_ascii.encode('ascii')
                                except Exception:
                                    ref_ascii = ''
                                q = 'proxy://siteKey=kankanya&t=play&u=' + \
                                    urllib.parse.quote(direct, safe='')
                                if ref_ascii:
                                    q += '&r=' + urllib.parse.quote(ref_ascii, safe='')
                                return {
                                    'parse': 0,
                                    'playUrl': '',
                                    'url': q,
                                    'header': json.dumps({'User-Agent': self.UA}),
                                }
                            return {
                                'parse': 0,
                                'playUrl': '',
                                'url': direct,
                                'header': json.dumps({'User-Agent': self.UA}),
                            }
        except Exception:
            pass
        return {
            'parse': 1,
            'playUrl': '',
            'url': url,
            'header': json.dumps({'User-Agent': self.UA, 'Referer': play_ref}),
        }

    # ---------- 本地代理：m3u8 绝对化 + 分片剥伪 PNG 壳 ----------
    def _raw(self, url, timeout=25, ref=None):
        h = {'User-Agent': self.UA}
        if ref:
            h['Referer'] = ref
        r = urllib.request.urlopen(urllib.request.Request(url, headers=h), timeout=timeout)
        return r.geturl(), r.read()

    def localProxy(self, param):
        try:
            p = param
            if isinstance(p, str):
                s0 = p.strip()
                if s0.startswith('{'):
                    p = json.loads(s0)
                    # JSON 形态：值是 urlencode 过的，需要解一次
                    if isinstance(p.get('u'), str) and '%' in p['u']:
                        p['u'] = urllib.parse.unquote(p['u'])
                    if isinstance(p.get('r'), str) and '%' in p['r']:
                        p['r'] = urllib.parse.unquote(p['r'])
                else:
                    # query 形态：parse_qsl 已解码，禁止再 unquote（否则 %253D -> = 会坏链）
                    p = dict(urllib.parse.parse_qsl(s0.lstrip('?')))
            if not isinstance(p, dict):
                return [404, 'text/plain', b'', {}]
            t = str(p.get('t', ''))
            u = str(p.get('u', '') or '')
            if not u.startswith('http'):
                return [404, 'text/plain', b'', {}]
            ref = str(p.get('r', '') or '') or None

            if t == 'play':
                # 逐档试探 Referer：先无，再播放页（部分 CDN 把站根拉黑，部分反过来）
                cands = ['']
                if ref:
                    cands.append(ref)
                final = body = None
                last = None
                for rf in cands:
                    try:
                        f2, b2 = self._raw(u, ref=rf or None)
                        if b2[:7] == b'#EXTM3U':
                            final, body, ref = f2, b2, rf
                            break
                        last = 'HTTP200 非m3u8'
                    except Exception as e:
                        last = str(e)[:60]
                if body is None:
                    return [404, 'text/plain', last.encode(), {}]
                txt = body.decode('utf-8', 'replace')
                out = []
                for line in txt.splitlines():
                    s = line.strip()
                    if not s:
                        continue
                    if s.startswith('#'):
                        if 'URI="' in s:
                            s = re.sub(
                                r'URI="([^"]+)"',
                                lambda mm: 'URI="%s"' % urllib.parse.urljoin(final, mm.group(1)),
                                s)
                        out.append(s)
                    else:
                        nu = s if s.startswith('http') else urllib.parse.urljoin(final, s)
                        out.append(self._px(nu, ref))
                data = ('\n'.join(out) + '\n').encode('utf-8')
                return [200, 'application/vnd.apple.mpegurl', data,
                        {'Content-Type': 'application/vnd.apple.mpegurl'}]

            if t == 'seg':
                body = None
                last = None
                for rf in (None, ref):
                    try:
                        final, b2 = self._raw(u, timeout=30, ref=rf)
                        if b2 and b2[:1] in (b'\x47', b'\x00', b'\x89'):
                            body = self._unpng(b2)
                            break
                        last = 'non-media'
                    except Exception as e:
                        last = str(e)[:60]
                if body is None:
                    return [404, 'text/plain', (last or '').encode(), {}]
                ct = 'video/mp2t'
                if body[:1] != b'\x47' and (b'ftyp' in body[:64] or body[:4] in
                                            (b'\x00\x00\x00\x20', b'\x00\x00\x00\x18')):
                    ct = 'video/mp4'
                return [200, ct, body, {'Content-Type': ct}]
        except Exception:
            pass
        return [404, 'text/plain', b'', {}]

    def _unpng(self, b):
        """伪 PNG 壳：剥到 IEND 之后，取真 TS"""
        if not b.startswith(b'\x89PNG'):
            return b
        i = b.find(b'IEND')
        if i < 0:
            return b
        j = i + 8                       # IEND + crc
        while j < len(b) and b[j] != 0x47 and j < i + 4096:
            j += 1
        return b[j:] if j < len(b) else b

    def _px(self, u, ref=None):
        q = 'http://127.0.0.1:9978/proxy?siteKey=kankanya&t=seg&u=' + \
            urllib.parse.quote(u, safe='')
        if ref:
            q += '&r=' + urllib.parse.quote(ref, safe='')
        return q