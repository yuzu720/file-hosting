#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
streamrelay — 网页端：为「需鉴权的文件直链」签发 Cloudflare Worker 转发直链
纯标准库实现，无第三方依赖，监听 127.0.0.1，通过 cloudflared 隧道对外。

路由：
  GET  /               控制台页面
  GET  /healthz        健康检查
  GET  /api/config     前端配置
  POST /api/sign       {url, ttl, name, profile} -> {link, token, exp}
  POST /api/probe      {token} -> 经 Worker 探测源站状态
  POST /api/admin/auth {admin_key, header_name, header_value} -> 推送 Worker secret
"""
import base64
import hashlib
import hmac
import json
import os
import ssl
import sys
import time
import threading
import urllib.error
import urllib.parse
import urllib.request
import socketserver
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

CFG_PATH = os.environ.get("STREAMRELAY_CONFIG", "/opt/streamrelay/config.json")

_cfg_lock = threading.Lock()
_cfg_cache = {"mtime": 0.0, "data": {}}


def cfg():
    try:
        st = os.stat(CFG_PATH)
    except OSError:
        return {}
    with _cfg_lock:
        if st.st_mtime != _cfg_cache["mtime"]:
            with open(CFG_PATH, "r", encoding="utf-8") as f:
                _cfg_cache["data"] = json.load(f)
            _cfg_cache["mtime"] = st.st_mtime
        return _cfg_cache["data"]


def b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def sign_token(url: str, ttl: int, name: str = "", profile: str = "default"):
    c = cfg()
    key = (c.get("sign_key") or "").encode()
    exp = int(time.time()) + max(60, int(ttl))
    body = {"u": url, "e": exp, "n": name or "", "p": profile or "default"}
    msg = f"{url}\n{exp}\n{name or ''}".encode()
    body["s"] = hmac.new(key, msg, hashlib.sha256).hexdigest()[:32]
    token = b64u(json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode())
    base = (c.get("worker_base") or "").rstrip("/")
    return token, f"{base}/f/{token}", exp


def check_url(url: str):
    """返回 (ok, msg)。域名白名单在本地先挡一层，Worker 端还会再校验一次。"""
    try:
        p = urllib.parse.urlparse(url)
    except Exception:
        return False, "URL 解析失败"
    if p.scheme not in ("http", "https"):
        return False, "只支持 http/https 源站"
    if not p.hostname:
        return False, "缺少主机名"
    allow = [x.strip().lower() for x in (cfg().get("allow_hosts") or []) if x.strip()]
    if allow:
        host = p.hostname.lower()
        if not any(host == a or host.endswith("." + a) for a in allow):
            return False, "该域名不在 allow_hosts 白名单内"
    return True, ""


def http_json(url, payload=None, headers=None, method=None, timeout=15):
    data = None
    hdrs = {"user-agent": "streamrelay/1.0"}
    if payload is not None:
        data = json.dumps(payload).encode()
        hdrs["content-type"] = "application/json"
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    ctx = ssl.create_default_context()
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
        raw = r.read()
        try:
            return r.status, json.loads(raw.decode() or "{}")
        except Exception:
            return r.status, {"raw": raw[:2000].decode("utf-8", "replace")}


PAGE = r"""<!doctype html>
<html lang="zh-CN">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>__TITLE__</title>
<link rel="icon" href="data:,">
<style>
:root{color-scheme:dark;--bg:#080b12;--card:#0f1523;--line:#1e2a3d;--txt:#e6edf7;--dim:#8fa3bf;
--acc:#38bdf8;--acc2:#22c55e;--warn:#f59e0b}
*{box-sizing:border-box}
body{margin:0;background:radial-gradient(1200px 600px at 20% -10%,#13243c 0%,transparent 60%),var(--bg);
color:var(--txt);font:15px/1.65 -apple-system,BlinkMacSystemFont,"Segoe UI","Noto Sans SC",sans-serif;
min-height:100vh;padding:32px 18px 64px}
.wrap{max-width:860px;margin:0 auto}
header{display:flex;align-items:center;gap:12px;margin-bottom:22px}
.logo{width:38px;height:38px;border-radius:11px;background:linear-gradient(135deg,#0ea5e9,#22c55e);
display:grid;place-items:center;font-weight:700;color:#04121c}
h1{font-size:19px;margin:0;letter-spacing:.2px}
.sub{color:var(--dim);font-size:13px;margin-top:2px}
.card{background:linear-gradient(165deg,#101827,#0c1220);border:1px solid var(--line);
border-radius:16px;padding:22px;margin-bottom:16px;box-shadow:0 18px 50px rgba(0,0,0,.45)}
label{display:block;font-size:13px;color:var(--dim);margin:0 0 7px}
input,select,textarea{width:100%;background:#0a121f;border:1px solid #22334a;border-radius:10px;
color:var(--txt);padding:11px 13px;font:14px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace;outline:none}
input:focus,select:focus,textarea:focus{border-color:#2f6f9e;box-shadow:0 0 0 3px rgba(56,189,248,.12)}
.row{display:grid;grid-template-columns:1fr 1fr;gap:14px}
@media(max-width:640px){.row{grid-template-columns:1fr}}
.btns{display:flex;gap:10px;flex-wrap:wrap;margin-top:16px}
button{cursor:pointer;border:0;border-radius:10px;padding:11px 18px;font-weight:600;font-size:14px;
background:#16233a;color:#cfe2f8;border:1px solid #24354d;transition:.15s}
button:hover{background:#1c2d47;border-color:#33507a}
button.primary{background:linear-gradient(135deg,#0ea5e9,#2563eb);border:0;color:#fff}
button.primary:hover{filter:brightness(1.12)}
button.ghost{background:transparent}
.out{margin-top:16px;display:none}
.out.on{display:block}
.link{display:flex;gap:8px;align-items:flex-start}
.link input{font-size:13px;word-break:break-all}
.tag{display:inline-block;font-size:11.5px;padding:2px 9px;border-radius:999px;background:#0b2a1c;
color:#7ee2a8;border:1px solid #14532d;margin-left:8px;vertical-align:middle}
.tag.bad{background:#2a1114;color:#fca5a5;border-color:#7f1d1d}
.tag.off{background:#1b2333;color:#9fb0c9;border-color:#2d3d55}
pre{margin:12px 0 0;background:#080e19;border:1px solid #1b2a3f;border-radius:10px;padding:12px;
font-size:12.5px;color:#9fb6d1;overflow:auto;max-height:240px;white-space:pre-wrap;word-break:break-all}
.hint{font-size:12.5px;color:var(--dim);margin-top:10px}
.kv{display:flex;flex-wrap:wrap;gap:8px;margin-top:10px}
.kv span{font-size:12px;color:#9fb6d1;background:#0b1422;border:1px solid #1d2b3f;border-radius:8px;padding:3px 9px}
.toast{position:fixed;left:50%;bottom:28px;transform:translate(-50%,20px);opacity:0;transition:.25s;
background:#0e2a1d;border:1px solid #1c6b45;color:#86efac;padding:10px 18px;border-radius:10px;font-size:13.5px}
.toast.on{opacity:1;transform:translate(-50%,0)}
details summary{cursor:pointer;color:var(--dim);font-size:13px;outline:none}
</style>
<div class="wrap">
  <header>
    <div class="logo">SR</div>
    <div>
      <h1>__TITLE__</h1>
      <div class="sub">带鉴权头的源站直链 → 免鉴权、可流式播放的直链</div>
    </div>
  </header>

  <div class="card">
    <label for="url">源站直链（需要自定义请求头鉴权的那条）</label>
    <textarea id="url" rows="3" placeholder="https://origin.example.com/path/file.mp4"></textarea>

    <div class="row" style="margin-top:14px">
      <div>
        <label for="ttl">有效期</label>
        <select id="ttl">
          <option value="3600">1 小时</option>
          <option value="21600" selected>6 小时</option>
          <option value="86400">1 天</option>
          <option value="604800">7 天</option>
        </select>
      </div>
      <div>
        <label for="name">文件名（可选，用于 Content-Disposition）</label>
        <input id="name" placeholder="video.mp4">
      </div>
    </div>

    <div class="btns">
      <button class="primary" id="gen">生成免鉴权直链</button>
      <button id="probe">测试源站连通性</button>
      <button class="ghost" id="open">打开链接</button>
    </div>

    <div class="out" id="out">
      <label style="margin-top:4px">转发直链<span class="tag" id="state">已签名</span></label>
      <div class="link">
        <input id="link" readonly>
        <button id="copy">复制</button>
      </div>
      <pre id="extra"></pre>
    </div>
    <div class="hint" id="hint"></div>
  </div>

  <div class="card">
    <div class="kv" id="env"></div>
    <details style="margin-top:14px">
      <summary>运维：修改上游鉴权头（写入 Worker secret）</summary>
      <div class="row" style="margin-top:12px">
        <div><label>头名</label><input id="ah" placeholder="Authorization"></div>
        <div><label>头值</label><input id="av" placeholder="Bearer xxxxxx"></div>
      </div>
      <div class="row" style="margin-top:12px">
        <div><label>管理口令 admin_key</label><input id="ak" type="password" placeholder="config.json 里的 admin_key"></div>
        <div style="display:flex;align-items:flex-end"><button id="push" style="width:100%">推送</button></div>
      </div>
      <pre id="pushout" style="display:none"></pre>
    </details>
  </div>
</div>
<div class="toast" id="toast"></div>
<script>
const $ = (id) => document.getElementById(id);
let TOKEN = "";
function toast(msg, ok = true) {
  const t = $("toast");
  t.textContent = msg;
  t.style.background = ok ? "#0e2a1d" : "#2a1114";
  t.style.borderColor = ok ? "#1c6b45" : "#7f1d1d";
  t.style.color = ok ? "#86efac" : "#fca5a5";
  t.classList.add("on");
  setTimeout(() => t.classList.remove("on"), 2200);
}
async function api(path, body) {
  const r = await fetch(path, {
    method: body === undefined ? "GET" : "POST",
    headers: { "content-type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  return r.json();
}
(async function init() {
  const c = await api("/api/config");
  $("hint").textContent = c.hint || "";
  const bits = [
    "Worker: " + (c.worker_base || "未配置"),
    "鉴权头: " + (c.auth_header_name || "Authorization"),
    "默认时长: " + Math.round((c.default_ttl || 21600) / 3600) + "h",
    "白名单: " + ((c.allow_hosts && c.allow_hosts.length) ? c.allow_hosts.join(", ") : "不限"),
  ];
  $("env").innerHTML = bits.map((b) => "<span>" + b + "</span>").join("");
  if (c.default_ttl) $("ttl").value = String(c.default_ttl);
})();
$("gen").onclick = async () => {
  const url = $("url").value.trim();
  if (!url) return toast("先填源站直链", false);
  const r = await api("/api/sign", {
    url,
    ttl: Number($("ttl").value),
    name: $("name").value.trim(),
  });
  if (!r.ok) return toast(r.error || "生成失败", false);
  TOKEN = r.token;
  $("link").value = r.link;
  $("out").classList.add("on");
  $("state").textContent = "到期 " + new Date(r.exp * 1000).toLocaleString();
  $("state").className = "tag";
  const emb = '<video src="' + r.link + '" controls style="width:100%"></video>';
  $("extra").textContent = "HTML 播放器：\n" + emb + "\n\n强制下载：\n" + r.link + "?dl=1";
  toast("已生成");
};
$("probe").onclick = async () => {
  if (!TOKEN && $("link").value) {
    TOKEN = $("link").value.split("/f/")[1] || "";
  }
  if (!TOKEN) {
    const url = $("url").value.trim();
    if (!url) return toast("先填源站直链", false);
    await $("gen").onclick();
    if (!TOKEN) return;
  }
  $("extra").textContent = "探测中…";
  $("out").classList.add("on");
  const t0 = performance.now();
  const r = await api("/api/probe", { token: TOKEN });
  $("extra").textContent =
    "worker: " + Math.round(performance.now() - t0) + "ms\n" + JSON.stringify(r, null, 2);
  if (r.ok) { $("state").textContent = "源站 " + r.status; $("state").className = "tag"; toast("源站可达"); }
  else { $("state").textContent = "源站异常"; $("state").className = "tag bad"; toast("源站返回异常", false); }
};
$("copy").onclick = async () => {
  const v = $("link").value;
  try { await navigator.clipboard.writeText(v); toast("已复制"); }
  catch { $("link").select(); document.execCommand("copy"); toast("已复制"); }
};
$("open").onclick = () => { if ($("link").value) window.open($("link").value, "_blank"); };
$("push").onclick = async () => {
  const r = await api("/api/admin/auth", {
    admin_key: $("ak").value,
    header_name: $("ah").value.trim(),
    header_value: $("av").value.trim(),
  });
  $("pushout").style.display = "block";
  $("pushout").textContent = JSON.stringify(r, null, 2);
  toast(r.ok ? "已推送" : (r.error || "推送失败"), !!r.ok);
};
</script>
</html>
"""


class Handler(BaseHTTPRequestHandler):
    server_version = "streamrelay/1.0"
    protocol_version = "HTTP/1.1"

    # ---------- 基础 ----------
    def _send(self, code, body: bytes, ctype="text/html; charset=utf-8", extra=None):
        self.send_response(code)
        self.send_header("content-type", ctype)
        self.send_header("content-length", str(len(body)))
        self.send_header("cache-control", "no-store")
        self.send_header("x-content-type-options", "nosniff")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, code, obj):
        self._send(code, json.dumps(obj, ensure_ascii=False).encode(), "application/json; charset=utf-8")

    def log_message(self, fmt, *args):
        sys.stderr.write("[%s] %s - %s\n" % (time.strftime("%H:%M:%S"), self.address_string(), fmt % args))

    def _body(self):
        try:
            n = int(self.headers.get("content-length") or 0)
        except ValueError:
            n = 0
        if n <= 0:
            return {}
        try:
            return json.loads(self.rfile.read(n).decode() or "{}")
        except Exception:
            return {}

    # ---------- 路由 ----------
    def do_GET(self):
        path = urllib.parse.urlparse(self.path).path
        if path in ("/", "/index.html"):
            title = cfg().get("title") or "流式中转直链"
            html = PAGE.replace("__TITLE__", title)
            return self._send(200, html.encode())
        if path == "/healthz":
            return self._json(200, {"ok": True, "ts": int(time.time())})
        if path == "/api/config":
            c = cfg()
            return self._json(200, {
                "ok": True,
                "title": c.get("title"),
                "worker_base": c.get("worker_base"),
                "default_ttl": c.get("default_ttl", 21600),
                "max_ttl": c.get("max_ttl", 604800),
                "auth_header_name": c.get("auth_header_name", "Authorization"),
                "allow_hosts": c.get("allow_hosts") or [],
                "hint": c.get("hint", ""),
            })
        return self._json(404, {"ok": False, "error": "not found"})

    def do_HEAD(self):
        self.do_GET()

    def do_POST(self):
        path = urllib.parse.urlparse(self.path).path
        body = self._body()

        if path == "/api/sign":
            url = (body.get("url") or "").strip()
            ok, msg = check_url(url)
            if not ok:
                return self._json(400, {"ok": False, "error": msg})
            ttl = int(body.get("ttl") or cfg().get("default_ttl", 21600))
            ttl = max(60, min(ttl, int(cfg().get("max_ttl", 604800))))
            token, link, exp = sign_token(url, ttl, (body.get("name") or "").strip(), "default")
            return self._json(200, {"ok": True, "token": token, "link": link, "exp": exp, "ttl": ttl})

        if path == "/api/probe":
            token = (body.get("token") or "").strip()
            if not token:
                return self._json(400, {"ok": False, "error": "缺少 token"})
            base = (cfg().get("worker_base") or "").rstrip("/")
            try:
                code, data = http_json(f"{base}/p/{token}", timeout=20)
                data.setdefault("worker_status", code)
                return self._json(200, data)
            except urllib.error.HTTPError as e:
                try:
                    data = json.loads(e.read().decode())
                except Exception:
                    data = {"raw": str(e)}
                data["worker_status"] = e.code
                return self._json(200, data)
            except Exception as e:
                return self._json(200, {"ok": False, "error": f"探测请求失败: {e}"})

        if path == "/api/admin/auth":
            c = cfg()
            if not c.get("admin_key") or body.get("admin_key") != c.get("admin_key"):
                return self._json(403, {"ok": False, "error": "admin_key 不正确"})
            hname = (body.get("header_name") or "").strip()
            hvalue = (body.get("header_value") or "").strip()
            if not hname or not hvalue:
                return self._json(400, {"ok": False, "error": "头名和头值都要填"})
            acct = c.get("cf_account_id")
            apitok = c.get("cf_api_token")
            worker = c.get("worker_name") or "streamrelay"
            if not (acct and apitok):
                return self._json(200, {
                    "ok": False,
                    "error": "本机未配置 cf_api_token / cf_account_id，请在 Cloudflare 面板 Workers → streamrelay → Settings → Variables 里改 AUTH_HEADER_NAME / AUTH_HEADER_VALUE",
                })
            hdrs = {"authorization": f"Bearer {apitok}"}
            api = f"https://api.cloudflare.com/client/v4/accounts/{acct}/workers/scripts/{worker}/secrets"
            try:
                results = []
                for name, text in (("AUTH_HEADER_NAME", hname), ("AUTH_HEADER_VALUE", hvalue)):
                    code, data = http_json(api, {"name": name, "text": text, "type": "secret_text"}, hdrs)
                    results.append({"name": name, "status": code, "success": data.get("success")})
                ok = all(r["success"] for r in results)
                return self._json(200, {"ok": ok, "results": results})
            except urllib.error.HTTPError as e:
                return self._json(200, {"ok": False, "error": f"Cloudflare API {e.code}", "detail": e.read()[:500].decode("utf-8", "replace")})
            except Exception as e:
                return self._json(200, {"ok": False, "error": str(e)})

        return self._json(404, {"ok": False, "error": "not found"})


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def server_bind(self):
        # 跳过 server_name 的 getfqdn() 反解，否则无 DNS 环境下启动会卡住数秒
        socketserver.TCPServer.server_bind(self)
        host, port = self.server_address[:2]
        self.server_name = host
        self.server_port = port


def main():
    c = cfg()
    host = c.get("bind", "127.0.0.1")
    port = int(c.get("port", 8790))
    srv = Server((host, port), Handler)
    sys.stderr.write(f"streamrelay listening on http://{host}:{port}\n")
    srv.serve_forever()


if __name__ == "__main__":
    main()
