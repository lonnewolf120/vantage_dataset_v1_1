"""Minimal stdlib HTTP session for the c1r-webatk driver (container has no `requests`).
Keeps cookies, never normalizes paths (urllib sends '../' as-is), no Accept-Encoding (so response
bodies on the wire are plaintext and the pcap-side marker check is not hidden by gzip)."""
import http.cookiejar, urllib.request, urllib.parse, urllib.error, json, re, time, uuid

UA = {
 "ff":  "Mozilla/5.0 (X11; Linux x86_64; rv:120.0) Gecko/20100101 Firefox/120.0",
 "chr": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/118.0.0.0 Safari/537.36",
}

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k): return None

class Resp:
    def __init__(self, code, headers, body, url): self.code, self.headers, self.body, self.url = code, headers, body, url
    @property
    def text(self): return self.body.decode("latin-1")
    def json(self):
        try: return json.loads(self.body)
        except Exception: return None

class Sess:
    def __init__(self, ua="ff", follow=False, timeout=15):
        self.cj = http.cookiejar.CookieJar()
        h = [urllib.request.HTTPCookieProcessor(self.cj)]
        if not follow: h.append(NoRedirect())
        self.op = urllib.request.build_opener(*h)
        self.ua = UA[ua]; self.timeout = timeout; self.nreq = 0
    def req(self, method, url, data=None, headers=None, ctype=None, timeout=None):
        hd = {"User-Agent": self.ua, "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
              "Accept-Language": "en-US,en;q=0.5", "Connection": "close"}
        if headers: hd.update(headers)
        if isinstance(data, dict): data = urllib.parse.urlencode(data).encode(); ctype = ctype or "application/x-www-form-urlencoded"
        elif isinstance(data, str): data = data.encode()
        if data is not None and ctype: hd["Content-Type"] = ctype
        rq = urllib.request.Request(url, data=data, headers=hd, method=method)
        self.nreq += 1
        try:
            r = self.op.open(rq, timeout=timeout or self.timeout); return Resp(r.status, r.headers, r.read(), url)
        except urllib.error.HTTPError as e:
            return Resp(e.code, e.headers, e.read() if e.fp else b"", url)
        except Exception as e:
            return Resp(0, {}, str(e).encode(), url)
    def get(self, url, **k): return self.req("GET", url, **k)
    def post(self, url, data=None, **k): return self.req("POST", url, data=data, **k)
    def set_cookie(self, name, val, host):
        c = http.cookiejar.Cookie(0, name, val, None, False, host, True, False, "/", True, False, None, False, None, None, {})
        self.cj.set_cookie(c)
    def cookie(self, name):
        for c in self.cj:
            if c.name == name: return c.value

def multipart(fields, files):
    b = "----WebKitFormBoundary" + uuid.uuid4().hex[:16]
    out = b""
    for k, v in fields.items():
        out += f'--{b}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode()
    for k, (fn, ct, content) in files.items():
        out += f'--{b}\r\nContent-Disposition: form-data; name="{k}"; filename="{fn}"\r\nContent-Type: {ct}\r\n\r\n'.encode() + content + b"\r\n"
    out += f"--{b}--\r\n".encode()
    return out, f"multipart/form-data; boundary={b}"

def dvwa_login(s, host, port=8081):
    base = f"http://{host}:{port}"
    r = s.get(base + "/login.php")
    m = re.search(r"name=['\"]user_token['\"] value=['\"]([^'\"]+)", r.text)
    d = {"username": "admin", "password": "password", "Login": "Login"}
    if m: d["user_token"] = m.group(1)
    r = s.post(base + "/login.php", d)
    s.set_cookie("security", "low", host)
    return r.code in (301, 302) and "login" not in (r.headers.get("Location") or "")

def bwapp_login(s, host, port=8082):
    base = f"http://{host}:{port}"
    r = s.post(base + "/login.php", {"login": "bee", "password": "bug", "security_level": "0", "form": "submit"})
    return r.code in (301, 302)
