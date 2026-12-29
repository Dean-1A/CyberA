"""Unit tests verifying bug fixes across all DAST skill helper scripts."""

from __future__ import annotations

import datetime as dt
import http.server
import importlib.util
import io
import json
import shutil
import struct
import subprocess
import sys
import tarfile
import threading
import urllib.parse
import zipfile
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from pathlib import Path

import pytest

from cyber_agent.scenarios.investigation.assets.identity import normalize
from cyber_agent.scenarios.investigation.assets.models import RecordObservations

ROOT = Path(__file__).resolve().parents[3]
SKILLS = ROOT / "container/dast/skills"
JSC_PATH = Path("/System/Library/Frameworks/JavaScriptCore.framework/Versions/A/Helpers/jsc")


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _tar_bytes(entries: list[tuple[str, bytes]]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, content in entries:
            info = tarfile.TarInfo(name)
            info.size = len(content)
            tf.addfile(info, io.BytesIO(content))
    return buf.getvalue()


def _js_runner() -> list[str] | None:
    node = shutil.which("node")
    if node:
        return [node, "-e"]
    if JSC_PATH.is_file():
        return [str(JSC_PATH), "-e"]
    return None


def _node_bin() -> str | None:
    return shutil.which("node")


# ---------------------------------------------------------------------------
# 1. dast-recon-api-mapping scripts
# ---------------------------------------------------------------------------


def test_preload_js_runtime_behaviors():
    preload_path = SKILLS / "dast-recon-api-mapping/scripts/preload.js"
    src = preload_path.read_text(encoding="utf-8")
    # Static regression assertions
    assert r"""[^"'`\s]*""" in src and r"""[^"'`\\s]*""" not in src
    assert "Object.defineProperty(Location.prototype, 'href'" not in src
    assert "|authorized|" not in src

    runner = _js_runner()
    if runner is None:
        pytest.skip("neither node nor jsc available to execute JS harness")

    harness = f"""
    const fsRead = typeof readFile === 'function'
      ? readFile
      : (p) => require('fs').readFileSync(p, 'utf8');
    const out = typeof print === 'function' ? print : console.log;

    const listeners = {{}};
    const beforeHooks = [function guard() {{ return '/login'; }}];
    const mockRouter = {{
      beforeHooks,
      resolveHooks: [function r() {{}}],
      push: function (loc) {{ return Promise.resolve('pushed:' + loc); }},
      replace: function (loc) {{ return Promise.resolve('replaced:' + loc); }},
      getRoutes: function () {{ return [{{ path: '/dashboard' }}]; }},
    }};
    globalThis.window = globalThis;
    globalThis.location = {{ pathname: '/dashboard' }};
    globalThis.history = {{
      pushState: function (s, t, u) {{ globalThis.__lastPush = u; }},
      replaceState: function (s, t, u) {{ globalThis.__lastRep = u; }},
    }};
    globalThis.document = {{
      addEventListener: function (ev, fn) {{ listeners[ev] = fn; }},
      querySelector: function () {{ return {{ __vue_app__: {{ config: {{ globalProperties: {{ $router: mockRouter }} }} }} }}; }},
      getElementById: function () {{ return null; }},
    }};
    globalThis.addEventListener = function (ev, fn) {{ listeners[ev] = fn; }};
    globalThis.Headers = class Headers {{
      constructor(init) {{ this.map = Object.assign({{}}, init || {{}}); }}
      delete(k) {{ delete this.map[k]; }}
    }};
    globalThis.Response = class Response {{
      constructor(body, init) {{
        this._body = String(body);
        this.status = (init && init.status) || 200;
        this.statusText = (init && init.statusText) || 'OK';
        this.headers = (init && init.headers) || {{}};
      }}
      clone() {{ return new Response(this._body, {{ status: this.status, headers: this.headers }}); }}
      async text() {{ return this._body; }}
    }};
    globalThis.XMLHttpRequest = function XMLHttpRequest() {{}};
    XMLHttpRequest.prototype.open = function () {{}};
    XMLHttpRequest.prototype.send = function () {{}};
    XMLHttpRequest.prototype.setRequestHeader = function () {{}};

    let networkCalls = 0;
    globalThis.fetch = async function (url) {{
      networkCalls += 1;
      if (url.includes('/normal')) {{
        return new Response(JSON.stringify({{ response_code: 0, message: 'authorized ok', items: [1, 2] }}), {{ status: 200 }});
      }}
      if (url.includes('/denied')) {{
        return new Response(JSON.stringify({{ response_code: 401, message: 'not authorized', data: null }}), {{ status: 401 }});
      }}
      return new Response(JSON.stringify({{ hint: '/api/v1/users/list extra' }}), {{ status: 200 }});
    }};

    let code = fsRead({json.dumps(str(preload_path))});
    code = code.replace('forward: false,', 'forward: true,');
    code = code.replace('stubs: [],', 'stubs: [{{ match: "permissions/all", body: {{ response_code: 0, data: ["P1"] }} }}],');
    eval(code);

    listeners.DOMContentLoaded && listeners.DOMContentLoaded();

    (async () => {{
      // 1. L1 stub wins even when forward: true (networkCalls stays 0)
      const rStub = await window.fetch('/api/permissions/all');
      const stubText = await rStub.text();
      if (networkCalls !== 0) throw new Error('L1 stub should bypass network when forward=true');
      if (!stubText.includes('P1')) throw new Error('L1 stub body mismatch');

      // 2. Normal 200 response with word "authorized" is NOT mutated
      const rNorm = await window.fetch('/api/normal');
      const normObj = JSON.parse(await rNorm.text());
      if ('success' in normObj || 'data' in normObj) throw new Error('normal 200 response was corrupted');
      if (normObj.message !== 'authorized ok') throw new Error('normal message altered');

      // 3. Auth-failure response IS neutralized
      const rDenied = await window.fetch('/api/denied');
      const deniedObj = JSON.parse(await rDenied.text());
      if (deniedObj.response_code !== 0 || rDenied.status !== 200) throw new Error('denied response not neutralized');

      // 4. extractApiUrlsFromText stops at whitespace (single \\s) and does not break on letter 's'
      await window.fetch('/api/discover');
      const logs = [...window.__API_RECON_LOG__];
      if (!logs.includes('GET /api/v1/users/list')) throw new Error('regex failed on s/whitespace: ' + JSON.stringify(logs));

      // 5. Vue router beforeHooks cleared
      if (mockRouter.beforeHooks.length !== 0) throw new Error('beforeHooks not cleared');
      out('PRELOAD_HARNESS_PASS');
    }})().catch((e) => {{ out('ERR:' + e.message); throw e; }});
    """
    proc = subprocess.run([*runner, harness], capture_output=True, text=True, check=False)
    assert proc.returncode == 0, f"JS harness failed: {proc.stdout}\n{proc.stderr}"
    assert "PRELOAD_HARNESS_PASS" in proc.stdout


def test_preload_js_default_forward_l3_full_url_and_xhr_response_types():
    preload_path = SKILLS / "dast-recon-api-mapping/scripts/preload.js"
    src = preload_path.read_text(encoding="utf-8")
    assert "forward: false," in src

    node = _node_bin()
    if node is None:
        pytest.skip("node not available")

    harness = f"""
    const fs = require('fs');
    globalThis.window = globalThis;
    globalThis.location = {{ href: 'https://target.test/dashboard', pathname: '/dashboard' }};
    globalThis.history = {{ pushState() {{}}, replaceState() {{}} }};
    globalThis.document = {{ addEventListener() {{}}, querySelector() {{ return null; }}, getElementById() {{ return null; }} }};
    globalThis.addEventListener = function () {{}};
    globalThis.Headers = class Headers {{ constructor(i) {{ this.m = Object.assign({{}}, i || {{}}); }} delete(k) {{ delete this.m[k]; }} }};
    globalThis.Response = class Response {{
      constructor(body, init) {{ this._body = String(body); this.status = (init && init.status) || 200; this.headers = (init && init.headers) || {{}}; }}
      clone() {{ return new Response(this._body, {{ status: this.status, headers: this.headers }}); }}
      async text() {{ return this._body; }}
    }};

    let netFetchCalls = 0;
    globalThis.fetch = async function () {{
      netFetchCalls += 1;
      return new Response('{{}}', {{ status: 200 }});
    }};

    function FakeXHR() {{
      this.responseType = '';
      this.readyState = 0;
      this.status = 0;
      this._rawResp = null;
    }}
    Object.defineProperty(FakeXHR.prototype, 'responseText', {{
      configurable: true,
      get() {{
        if (this.responseType && this.responseType !== 'text') {{
          const err = new Error('InvalidStateError');
          err.name = 'InvalidStateError';
          throw err;
        }}
        return this._rawResp == null ? '' : String(this._rawResp);
      }},
    }});
    Object.defineProperty(FakeXHR.prototype, 'response', {{
      configurable: true,
      get() {{ return this._rawResp; }},
    }});
    FakeXHR.prototype.open = function (m, u) {{ this._m = m; this._u = u; }};
    FakeXHR.prototype.setRequestHeader = function () {{}};
    FakeXHR.prototype.send = function () {{
      this.readyState = 4;
      if (this._u.includes('/download-blob')) {{
        this.status = 200;
        this._rawResp = {{ size: 12, type: 'application/octet-stream' }};
      }} else if (this._u.includes('/json-denied')) {{
        this.status = 401;
        this._rawResp = {{ response_code: 401, message: 'unauthorized', data: null }};
      }}
      this.onreadystatechange && this.onreadystatechange();
    }};
    globalThis.XMLHttpRequest = FakeXHR;

    let code = fs.readFileSync({json.dumps(str(preload_path))}, 'utf8');
    // Keep default forward: false, enable L3 to verify full-URL pathname matching
    code = code.replace("mockTier: 'L1+L2',", "mockTier: 'L1+L2+L3',");
    eval(code);

    (async () => {{
      // 1. Full URL matches L3 apiFallbackRe via parsed pathname (default forward: false)
      const rFull = await window.fetch('https://target.test/api/users/list?page=1');
      const fullObj = JSON.parse(await rFull.text());
      if (netFetchCalls !== 0) throw new Error('full URL L3 fallback should not hit network');
      if (!Array.isArray(fullObj.data)) throw new Error('expected list fallback data[]');

      // 2. Mocked XHR with responseType='json' returns parsed object AND fires onloadend
      await new Promise((resolve, reject) => {{
        const x = new XMLHttpRequest();
        x.responseType = 'json';
        let sawReadyState = false, sawLoad = false, sawLoadEnd = false;
        x.onreadystatechange = () => {{ sawReadyState = true; }};
        x.onload = () => {{ sawLoad = true; }};
        x.onloadend = () => {{
          sawLoadEnd = true;
          try {{
            if (typeof x.response !== 'object' || !Array.isArray(x.response.data)) {{
              throw new Error('mocked json XHR must return parsed JSON object');
            }}
            if (!sawReadyState || !sawLoad || !sawLoadEnd) {{
              throw new Error('missing XHR callbacks');
            }}
            resolve();
          }} catch (err) {{ reject(err); }}
        }};
        x.open('GET', 'https://target.test/api/items/list');
        x.send();
      }});

      // 3. Real blob XHR must not throw InvalidStateError on responseText
      let blobDone = false;
      const xb = new XMLHttpRequest();
      xb.responseType = 'blob';
      xb.onreadystatechange = () => {{ if (xb.readyState === 4) blobDone = true; }};
      xb.open('GET', 'https://target.test/download-blob');
      xb.send();
      if (!blobDone) throw new Error('blob XHR handler did not complete');

      // 4. Real json XHR avoids responseText and neutralizes xhr.response
      const xj = new XMLHttpRequest();
      xj.responseType = 'json';
      let jsonStatus = 0, jsonResp = null;
      xj.onreadystatechange = () => {{ if (xj.readyState === 4) {{ jsonStatus = xj.status; jsonResp = xj.response; }} }};
      xj.open('GET', 'https://target.test/json-denied');
      xj.send();
      if (jsonStatus !== 200 || !jsonResp || jsonResp.response_code !== 0) {{
        throw new Error('json XHR L2 neutralization failed: ' + JSON.stringify(jsonResp));
      }}

      console.log('PRELOAD_XHR_L3_PASS');
    }})().catch((e) => {{ console.error(e); process.exit(1); }});
    """
    proc = subprocess.run([node, "-e", harness], capture_output=True, text=True, check=False)
    assert proc.returncode == 0, f"Node harness failed: {proc.stdout}\n{proc.stderr}"
    assert "PRELOAD_XHR_L3_PASS" in proc.stdout


def test_runtime_harvest_js_syntax_and_contracts(tmp_path):
    path = SKILLS / "dast-recon-api-mapping/scripts/runtime_harvest.js"
    pkg_path = SKILLS / "dast-recon-api-mapping/scripts/package.json"
    assert json.loads(pkg_path.read_text(encoding="utf-8"))["name"] == "dast-recon-api-mapping-runtime"

    src = path.read_text(encoding="utf-8")
    assert "process.env.HTTP_PROXY =" not in src
    assert "process.env.CHROMIUM" in src
    assert "/opt/cyberagent-browser/chromium" in src
    assert "c.forward = c.forward === true" in src
    assert "return req.continue();" in src
    assert "new URL(rt, cfg.baseUrl).href" in src
    assert "resp.request().method()" in src

    node = _node_bin()
    if node is not None:
        cfg_explicit = tmp_path / "cfg_explicit.json"
        cfg_explicit.write_text(
            json.dumps({"baseUrl": "https://app.test/sub/", "chromium": "/custom/chromium"}),
            encoding="utf-8",
        )
        cfg_env = tmp_path / "cfg_env.json"
        cfg_env.write_text(
            json.dumps({"baseUrl": "https://app.test/sub/", "chromium": ""}),
            encoding="utf-8",
        )
        harness = f"""
        const mod = require({json.dumps(str(path))});

        // 1. Offline Gate 2 response sets custom neutralize.fields & flags even when absent from seed
        const body = JSON.parse(mod.buildOfflineResponse({{
          fields: ['errCode', 'ret'],
          success: 200,
          flags: {{ ok: true, msg: 'neutralized' }},
        }}));
        if (body.errCode !== 200 || body.ret !== 200 || body.ok !== true || body.msg !== 'neutralized') {{
          throw new Error('offline neutralize failed: ' + JSON.stringify(body));
        }}

        // 2. Chromium precedence: config.chromium > CHROMIUM env > defaultChromium
        process.env.CHROMIUM = '/env/chromium';
        delete process.env.HTTPS_PROXY;
        delete process.env.HTTP_PROXY;
        process.env.https_proxy = 'http://127.0.0.1:8888';
        delete process.env.http_proxy;

        const c1 = mod.loadCfg({json.dumps(str(cfg_explicit))});
        if (c1.chromium !== '/custom/chromium') throw new Error('config.chromium should win over env: ' + c1.chromium);
        if (c1.proxy !== 'http://127.0.0.1:8888') throw new Error('lowercase https_proxy ignored: ' + c1.proxy);

        const c2 = mod.loadCfg({json.dumps(str(cfg_env))});
        if (c2.chromium !== '/env/chromium') throw new Error('CHROMIUM env should win when config.chromium empty: ' + c2.chromium);

        delete process.env.https_proxy;
        process.env.http_proxy = 'http://127.0.0.1:8080';
        const c3 = mod.loadCfg({json.dumps(str(cfg_env))});
        if (c3.proxy !== 'http://127.0.0.1:8080') throw new Error('lowercase http_proxy ignored: ' + c3.proxy);

        console.log('RUNTIME_BEHAVIOR_OK');
        """
        proc = subprocess.run([node, "-e", harness], capture_output=True, text=True, check=False)
        assert proc.returncode == 0, f"Node runtime_harvest check failed: {proc.stdout}\n{proc.stderr}"
        assert "RUNTIME_BEHAVIOR_OK" in proc.stdout
        return

    runner = _js_runner()
    if runner is not None:
        check = f"""
        const fsRead = typeof readFile === 'function'
          ? readFile
          : (p) => require('fs').readFileSync(p, 'utf8');
        new Function(fsRead({json.dumps(str(path))}).replace(/^#!.*\\n/, ''));
        (typeof print === 'function' ? print : console.log)('RUNTIME_SYNTAX_OK');
        """
        proc = subprocess.run([*runner, check], capture_output=True, text=True, check=False)
        assert proc.returncode == 0 and "RUNTIME_SYNTAX_OK" in proc.stdout


def test_build_perm_tree_generic_and_patches_routes(tmp_path):
    mod = _load_module(
        "build_perm_tree",
        SKILLS / "dast-recon-api-mapping/scripts/build_perm_tree.py",
    )
    jsdir = tmp_path / "js"
    outdir = tmp_path / "out"
    jsdir.mkdir()
    outdir.mkdir()

    # Small stub file vs larger real auth module (no TDP MONITOR: key!)
    (jsdir / "a_small.js").write_text('t.userRouteAuth={HOME:{url:"/home"}};', encoding="utf-8")
    (jsdir / "b_real.js").write_text(
        'const r1=o.DASHBOARD,r2=o.INVOICE;'
        't.userRouteAuth={BILLING:{url:"/billing"},BILLING_INVOICE:{url:r2,control:[r1]},DASHBOARD:{url:r1}};',
        encoding="utf-8",
    )
    (outdir / "route_map.json").write_text(
        json.dumps({
            "DASHBOARD": {"name": "Dash", "link": "/dash"},
            "INVOICE": {"name": "Inv", "link": "/billing/invoices"},
            "EXTRA": {"name": "Extra", "link": "/settings"},
        }),
        encoding="utf-8",
    )
    cfg_path = outdir / "config.json"
    cfg_path.write_text(
        json.dumps({
            "baseUrl": "https://app.test/",
            "routes": ["/"],
            "stubs": [
                {"match": "permissions/all|/menu|role_permissions", "body": {"menus": ["/dash"]}},
                {"match": "/auth/profile", "body": {"user": "admin"}},
            ],
        }),
        encoding="utf-8",
    )

    rc = mod.main([str(jsdir), str(outdir), "--config", str(cfg_path)])
    assert rc == 0
    tree = json.loads((outdir / "permissions_tree.json").read_text(encoding="utf-8"))
    billing = next(n for n in tree if n["code"] == "BILLING")
    assert [c["code"] for c in billing["children"]] == ["BILLING_INVOICE"]

    cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    assert set(cfg["routes"]) >= {"/", "/billing", "/billing/invoices", "/dash", "/settings"}
    assert {s["match"] for s in cfg["stubs"]} == {"permissions/all", "role_permissions", "/menu", "/auth/profile"}
    menu_stub = next(s for s in cfg["stubs"] if s["match"] == "/menu")
    assert menu_stub["body"] == {"menus": ["/dash"]}


def test_extract_route_map_deterministic(tmp_path):
    mod = _load_module(
        "extract_route_map",
        SKILLS / "dast-recon-api-mapping/scripts/extract_route_map.py",
    )
    jsdir = tmp_path / "js"
    outdir = tmp_path / "out"
    jsdir.mkdir()
    (jsdir / "a.js").write_text('const r={HOME:{name:"Home",link:"/home"}};', encoding="utf-8")
    (jsdir / "b.js").write_text('const r={DASH:{name:"Dash",link:"/dash"}};', encoding="utf-8")

    proc = subprocess.run(
        [sys.executable, str(SKILLS / "dast-recon-api-mapping/scripts/extract_route_map.py"), str(jsdir), str(outdir)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0
    data = json.loads((outdir / "route_map.json").read_text(encoding="utf-8"))
    # Sorted glob guarantees deterministic tie-break (a.js before b.js)
    assert data == {"HOME": {"name": "Home", "link": "/home"}}
    assert mod is not None


def test_spider_mpa_strict_same_origin_and_headers():
    mod = _load_module(
        "spider_mpa",
        SKILLS / "dast-recon-api-mapping/scripts/spider_mpa.py",
    )
    origin = urllib.parse.urlparse("https://app.test")
    assert mod.same_origin("https://app.test/admin", origin) is True
    assert mod.same_origin("https://app.test.evil.com/admin", origin) is False
    assert mod.same_origin("http://app.test/admin", origin) is False
    assert mod.same_origin("https://app.test:8443/admin", origin) is False

    hdrs = mod.parse_headers(["X-CyberAgent-Identity: grant_abc"])
    assert hdrs["X-CyberAgent-Identity"] == "grant_abc"
    assert "spa-api-recon" not in hdrs["User-Agent"]


def test_spider_mpa_blocks_cross_origin_and_excluded_redirects(tmp_path):
    mod = _load_module(
        "spider_mpa",
        SKILLS / "dast-recon-api-mapping/scripts/spider_mpa.py",
    )
    evil_hits: list[dict] = []
    origin_hits: list[str] = []

    class EvilHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            evil_hits.append({"path": self.path, "headers": dict(self.headers)})
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<html>evil</html>")

        def log_message(self, *args):
            pass

    evil_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), EvilHandler)
    evil_port = evil_srv.server_address[1]

    class OriginHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            origin_hits.append(self.path)
            if self.path == "/":
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(
                    b'<a href="/redir-cross">x</a>'
                    b'<a href="/redir-logout">y</a>'
                    b'<a href="/redir-same">z</a>'
                )
            elif self.path == "/redir-cross":
                self.send_response(302)
                self.send_header("Location", f"http://127.0.0.1:{evil_port}/steal")
                self.end_headers()
            elif self.path == "/redir-logout":
                self.send_response(302)
                self.send_header("Location", "/logout")
                self.end_headers()
            elif self.path == "/redir-same":
                self.send_response(302)
                self.send_header("Location", "/landing")
                self.end_headers()
            elif self.path == "/landing":
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(b"<html><body>ok</body></html>")
            else:
                self.send_response(200)
                self.end_headers()

        def log_message(self, *args):
            pass

    origin_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), OriginHandler)
    origin_port = origin_srv.server_address[1]

    t_evil = threading.Thread(target=evil_srv.serve_forever, daemon=True)
    t_origin = threading.Thread(target=origin_srv.serve_forever, daemon=True)
    t_evil.start()
    t_origin.start()
    try:
        outdir = tmp_path / "spider_out"
        rc = mod.main([
            f"http://127.0.0.1:{origin_port}",
            str(outdir),
            "-H", "X-CyberAgent-Identity: secret_grant",
            "--cookie", "sid=secret_cookie",
            "--delay", "0",
        ])
        assert rc == 0
        # Cross-origin server NEVER contacted (no header/cookie leakage)
        assert evil_hits == []
        # Excluded redirect target (/logout) NEVER followed
        assert "/logout" not in origin_hits
        # Safe same-origin redirect (/redir-same -> /landing) WAS followed
        assert "/landing" in origin_hits

        # Direct opener verification returns 3xx and records blocked redirects
        blocked: list[dict] = []
        opener = mod.build_opener(
            urllib.parse.urlparse(f"http://127.0.0.1:{origin_port}"),
            exclude_re=mod.re.compile("logout", mod.re.I),
            blocked=blocked,
        )
        with opener.open(f"http://127.0.0.1:{origin_port}/redir-cross", timeout=5) as resp:
            assert resp.status == 302
        with opener.open(f"http://127.0.0.1:{origin_port}/redir-logout", timeout=5) as resp:
            assert resp.status == 302
        assert [b["reason"] for b in blocked] == ["cross_origin", "excluded"]
        assert evil_hits == []
    finally:
        origin_srv.shutdown()
        evil_srv.shutdown()
        origin_srv.server_close()
        evil_srv.server_close()


def test_harvest_static_prevents_microfrontend_filename_collision(tmp_path):
    mod = _load_module(
        "harvest_static",
        SKILLS / "dast-recon-api-mapping/scripts/harvest_static.py",
    )
    used: dict[str, str] = {}
    p1 = mod.local_chunk_path(str(tmp_path), "https://app.test/mfe1/index.js", used)
    p2 = mod.local_chunk_path(str(tmp_path), "https://app.test/mfe2/index.js", used)
    assert p1 and p2 and p1 != p2
    assert p1.endswith("index.js") and p2.endswith("_index.js")


# ---------------------------------------------------------------------------
# 2. dast-recon-artifact-reverse scripts
# ---------------------------------------------------------------------------


def test_inventory_materials_cafebabe_multi_image_oci_nested_jar_and_priority(tmp_path, monkeypatch):
    mod = _load_module(
        "inventory_materials",
        SKILLS / "dast-recon-artifact-reverse/scripts/inventory_materials.py",
    )
    mat = tmp_path / "materials"
    mat.mkdir()

    # 1. Java .class vs Mach-O fat binary (both start with 0xCAFEBABE)
    (mat / "Hello.class").write_bytes(b"\xca\xfe\xba\xbe\x00\x00\x00\x3d" + b"\x00" * 24)
    (mat / "universal_bin").write_bytes(b"\xca\xfe\xba\xbe\x00\x00\x00\x02" + b"\x00" * 24)

    # 2. Multi-image docker_save tar containing a nested Spring FatJAR under /app/
    jar_buf = io.BytesIO()
    with zipfile.ZipFile(jar_buf, "w") as zf:
        zf.writestr("BOOT-INF/classes/application.yml", "server:\n  port: 9090\n")
        zf.writestr("BOOT-INF/classes/Main.class", b"\xca\xfe\xba\xbe\x00\x00\x00\x3d")
    layer_a = _tar_bytes([("app/service.jar", jar_buf.getvalue())])
    layer_b = _tar_bytes([("etc/nginx/nginx.conf", b"server {}")])
    cfg_a = json.dumps({"config": {"ExposedPorts": {"9090/tcp": {}}}}).encode()
    cfg_b = json.dumps({"config": {"ExposedPorts": {"80/tcp": {}}}}).encode()
    manifest = json.dumps([
        {"Config": "cfg_a.json", "Layers": ["la.tar"], "RepoTags": ["svc-a:1"]},
        {"Config": "cfg_b.json", "Layers": ["lb.tar"], "RepoTags": ["svc-b:1"]},
    ]).encode()
    (mat / "multi.tar").write_bytes(_tar_bytes([
        ("manifest.json", manifest),
        ("cfg_a.json", cfg_a),
        ("cfg_b.json", cfg_b),
        ("la.tar", layer_a),
        ("lb.tar", layer_b),
    ]))

    # 3. OCI multi-arch index tar
    elf = b"\x7fELF\x02\x01\x01" + b"\x00" * 9 + struct.pack("<HH", 2, 62) + b"\x00" * 32
    oci_layer = _tar_bytes([("opt/worker", elf)])
    oci_cfg = json.dumps({"config": {"ExposedPorts": {"7000/tcp": {}}}}).encode()
    leaf_manifest = json.dumps({
        "config": {"digest": "sha256:cfg1"},
        "layers": [{"digest": "sha256:lay1"}],
    }).encode()
    nested_index = json.dumps({
        "manifests": [{"digest": "sha256:leaf1", "platform": {"os": "linux", "architecture": "amd64"}}]
    }).encode()
    root_index = json.dumps({"manifests": [{"digest": "sha256:idx1"}]}).encode()
    (mat / "oci-multi.tar").write_bytes(_tar_bytes([
        ("oci-layout", b'{"imageLayoutVersion":"1.0.0"}'),
        ("index.json", root_index),
        ("blobs/sha256/idx1", nested_index),
        ("blobs/sha256/leaf1", leaf_manifest),
        ("blobs/sha256/cfg1", oci_cfg),
        ("blobs/sha256/lay1", oci_layer),
    ]))

    report = mod.scan_materials(mat, tmp_path / "unpacked")
    assert report["summary_counts"]["images"] == 3  # 2 docker_save + 1 OCI leaf
    macho_paths = [b["path"] for b in report["binaries"] if b["format"] == "macho"]
    assert len(macho_paths) == 1 and macho_paths[0].endswith("universal_bin")
    assert not any("Hello.class" in b["path"] for b in report["binaries"])
    # Nested FatJAR config extracted from inside Docker rootfs
    assert any("application.yml" in c for c in report["configs"])
    assert any(b["format"] == "elf" and b["path"].endswith("opt/worker") for b in report["binaries"])

    # 4. Priority ordering: /app scanned before /usr/lib under tight MAX_SCAN_FILES
    prio_root = tmp_path / "prio"
    (prio_root / "usr/lib").mkdir(parents=True)
    (prio_root / "app").mkdir(parents=True)
    for i in range(15):
        (prio_root / "usr/lib" / f"lib{i}.txt").write_text("noise", encoding="utf-8")
    (prio_root / "app/daemon").write_bytes(elf)
    monkeypatch.setattr(mod, "MAX_SCAN_FILES", 5)
    prio_report = mod.scan_materials(prio_root)
    assert any(b["path"].endswith("app/daemon") for b in prio_report["binaries"])


def test_inventory_materials_layer_file_dir_swap_hardlink_collision_and_zip_budget(tmp_path):
    mod = _load_module(
        "inventory_materials",
        SKILLS / "dast-recon-artifact-reverse/scripts/inventory_materials.py",
    )
    orig_max = mod.MAX_EXTRACT_BYTES

    # 1. Layer file <-> dir replacement without FileExistsError / IsADirectoryError
    def _layer_with_dir_and_file() -> tuple[bytes, bytes]:
        b1 = io.BytesIO()
        with tarfile.open(fileobj=b1, mode="w") as tf:
            dinfo = tarfile.TarInfo("app/slot")
            dinfo.type = tarfile.DIRTYPE
            tf.addfile(dinfo)
            f1 = tarfile.TarInfo("app/slot/old.txt")
            f1.size = 3
            tf.addfile(f1, io.BytesIO(b"old"))
            f2 = tarfile.TarInfo("app/become_dir")
            f2.size = 4
            tf.addfile(f2, io.BytesIO(b"file"))
        b2 = io.BytesIO()
        with tarfile.open(fileobj=b2, mode="w") as tf:
            # Replace dir app/slot with regular file
            f_rep = tarfile.TarInfo("app/slot")
            f_rep.size = 7
            tf.addfile(f_rep, io.BytesIO(b"newfile"))
            # Replace file app/become_dir with directory + child file
            d_rep = tarfile.TarInfo("app/become_dir")
            d_rep.type = tarfile.DIRTYPE
            tf.addfile(d_rep)
            child = tarfile.TarInfo("app/become_dir/nginx.conf")
            child.size = 9
            tf.addfile(child, io.BytesIO(b"server {}"))
        return b1.getvalue(), b2.getvalue()

    l1, l2 = _layer_with_dir_and_file()
    cfg = json.dumps({"config": {"ExposedPorts": {"8080/tcp": {}}}}).encode()
    manifest = json.dumps([
        {"Config": "cfg.json", "Layers": ["layer1.tar", "layer2_hardlink.tar"], "RepoTags": ["swap:1"]},
    ]).encode()

    # Build docker_save tar where layer2_hardlink.tar is a tar hardlink to layer2.tar
    mat = tmp_path / "materials"
    (mat / "dir_a").mkdir(parents=True)
    (mat / "dir_b").mkdir(parents=True)

    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w") as tf:
        for name, data in [
            ("manifest.json", manifest),
            ("cfg.json", cfg),
            ("layer1.tar", l1),
            ("layer2.tar", l2),
        ]:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
        hl = tarfile.TarInfo("layer2_hardlink.tar")
        hl.type = tarfile.LNKTYPE
        hl.linkname = "layer2.tar"
        tf.addfile(hl)
    # Same filename ("same.tar") in two subdirectories with different contents -> must not overwrite
    (mat / "dir_a" / "same.tar").write_bytes(tar_buf.getvalue())

    l_other = _tar_bytes([("etc/nginx/gateway.conf", b"events {}")])
    manifest_b = json.dumps([
        {"Config": "cfg.json", "Layers": ["lo.tar"], "RepoTags": ["other:1"]},
    ]).encode()
    (mat / "dir_b" / "same.tar").write_bytes(_tar_bytes([
        ("manifest.json", manifest_b),
        ("cfg.json", cfg),
        ("lo.tar", l_other),
    ]))

    out_dir = tmp_path / "unpacked"
    report = mod.scan_materials(mat, out_dir, max_extract_bytes=50 * 1024**2)
    # Global MAX_EXTRACT_BYTES must NOT be mutated
    assert mod.MAX_EXTRACT_BYTES == orig_max
    assert report["summary_counts"]["images"] == 2
    rootfs_dirs = {img["extracted_rootfs"] for img in report["images"]}
    assert len(rootfs_dirs) == 2
    assert all(img["sha256"][:8] in Path(img["extracted_rootfs"]).parent.name for img in report["images"])
    assert any(c.endswith("app/become_dir/nginx.conf") for c in report["configs"])
    assert any(c.endswith("etc/nginx/gateway.conf") for c in report["configs"])

    # Verify swapped file/dir on disk
    swap_img = next(img for img in report["images"] if "swap:1" in (img.get("repo_tags") or []))
    swap_root = Path(swap_img["extracted_rootfs"])
    assert (swap_root / "app/slot").is_file() and (swap_root / "app/slot").read_bytes() == b"newfile"
    assert (swap_root / "app/become_dir").is_dir()

    # 2. ZIP streamed byte budget enforcement (even if info.file_size were forged/small)
    jar_path = tmp_path / "big.jar"
    with zipfile.ZipFile(jar_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("BOOT-INF/classes/application.yml", "x" * 200_000)
    budget = [0]
    extracted = mod._extract_jar_configs(jar_path, tmp_path / "jar_out", budget, max_extract_bytes=1024)
    assert extracted == []
    assert budget[0] == 0
    assert not (tmp_path / "jar_out/BOOT-INF/classes/application.yml").exists()


def test_ingest_rea_surfaces_splits_query_in_path_and_handles_bad_urls():
    mod = _load_module(
        "ingest_rea_surfaces",
        SKILLS / "dast-recon-artifact-reverse/scripts/ingest_rea_surfaces.py",
    )
    out = mod.ingest_surfaces(
        [
            {"kind": "endpoint", "path": "/api/export?format=csv&debug=1", "method": "GET"},
            # Relative path supplied in target resolved via base_url
            {"kind": "endpoint", "target": "/api/items?page=2", "method": "POST"},
            # Malformed / template / out-of-range / zero ports -> skipped, not crash
            {"kind": "endpoint", "url": "https://app.target.test:${PORT}/api/tpl", "method": "GET"},
            {"kind": "endpoint", "url": "https://app.target.test:99999/api/hi", "method": "GET"},
            {"kind": "endpoint", "url": "https://app.target.test:0/api/zero", "method": "GET"},
            {"kind": "endpoint", "base_url": "https://app.target.test:${PORT}", "path": "/api/b"},
            # Unicode NBSP whitespace & >2048 char URL -> skipped
            {"kind": "endpoint", "url": "https://app.target.test/api/\u00a0nbsp", "method": "GET"},
            {"kind": "endpoint", "path": "/api/" + ("a" * 2050), "method": "GET"},
        ],
        scope_hosts=["app.target.test"],
        base_url="https://app.target.test",
    )
    assert out["total_in_scope"] == 2
    assert out["skipped_records"] == 6
    obs_list = out["batches"][0]["observations"]
    RecordObservations.model_validate(out["batches"][0])
    for obs in obs_list:
        normalize(RecordObservations.model_validate({"observations": [obs]}).observations[0])
    export_obs = next(o for o in obs_list if o["target"] == "https://app.target.test/api/export")
    assert export_obs["parameters"] == [
        {"name": "format", "location": "query"},
        {"name": "debug", "location": "query"},
    ]
    items_obs = next(o for o in obs_list if o["target"] == "https://app.target.test/api/items")
    assert items_obs["method"] == "POST"
    assert items_obs["parameters"] == [{"name": "page", "location": "query"}]


# ---------------------------------------------------------------------------
# 3. dast-ops-mail-inbox script
# ---------------------------------------------------------------------------


def test_read_mailbox_fixes(monkeypatch):
    mod = _load_module(
        "read_mailbox",
        SKILLS / "dast-ops-mail-inbox/scripts/read_mailbox.py",
    )

    # 1. Multipart alternative preserves HTML OTP + merges links without double-unescaping
    msg = MIMEMultipart("alternative")
    msg["From"] = "no-reply@app.test"
    msg["To"] = "user@relay.test"
    msg["Subject"] = "Login OTP"
    msg.attach(MIMEText("View in HTML: https://app.test/plain-help?a=1&amp;b=2", "plain", "utf-8"))
    msg.attach(
        MIMEText(
            '<html><body><p>Code: <b>739104</b></p>'
            '<a href="https://app.test/verify?t=1&amp;amp=2">Verify Now</a>'
            '<script><a href="https://evil.test/hidden">bad</a></script></body></html>',
            "html",
            "utf-8",
        )
    )
    item = mod.describe(msg.as_bytes(), dt.datetime(2026, 12, 29, tzinfo=dt.timezone.utc), "INBOX")
    assert "739104" in item["text"]
    urls = {link["url"]: link["text"] for link in item["links"]}
    # HTMLParser(convert_charrefs=True) unescapes once: &amp;amp=2 -> &amp=2 (NOT corrupted to &=2)
    assert urls["https://app.test/verify?t=1&amp=2"] == "Verify Now"
    assert "https://app.test/plain-help?a=1&amp;b=2" in urls
    assert "https://evil.test/hidden" not in urls

    # 2. Spoofed relay subjects from non-exact senders are NOT attributed as intigriti relay
    for sender in ("attacker@evil.test", "forward-bot@evil.com", "attacker@intigriti.me"):
        spoof = MIMEText("hello", "plain", "utf-8")
        spoof["From"] = sender
        spoof["To"] = "victim@relay.test"
        spoof["Subject"] = (
            "[Forwarded on behalf of <admin@bank.test> to <x@y.test> "
            "(spoofed@relay.test)] Reset"
        )
        spoof_item = mod.describe(spoof.as_bytes(), dt.datetime(2026, 12, 29, tzinfo=dt.timezone.utc), "INBOX")
        assert spoof_item["relay"] is None
        assert spoof_item["from"] == sender
        assert spoof_item["recipients"] == ["victim@relay.test"]

    legit = MIMEText("hello", "plain", "utf-8")
    legit["From"] = "Forward Bot <forward-bot@intigriti.me>"
    legit["To"] = "inbox@relay.test"
    legit["Subject"] = (
        "[Forwarded on behalf of <noreply@target.test> to <inbox@relay.test> "
        "(user-a@intigriti.me)] Verify"
    )
    legit_item = mod.describe(legit.as_bytes(), dt.datetime(2026, 12, 29, tzinfo=dt.timezone.utc), "INBOX")
    assert legit_item["relay"] == "intigriti"
    assert legit_item["from"] == "noreply@target.test"
    assert legit_item["recipients"] == ["user-a@intigriti.me"]

    # 3. Fixed English month names for RFC 3501 IMAP SINCE date formatting
    assert mod.format_imap_date(dt.date(2026, 1, 5)) == "05-JAN-2026"
    assert mod.format_imap_date(dt.date(2026, 12, 29)) == "29-DEC-2026"

    # 4. Mixed timezone offsets sort by parsed UTC timestamp (not lexicographical string order)
    older_plus8 = dt.datetime(2026, 12, 29, 10, 0, 0, tzinfo=dt.timezone(dt.timedelta(hours=8)))  # 02:00 UTC
    newer_utc = dt.datetime(2026, 12, 29, 5, 0, 0, tzinfo=dt.timezone.utc)  # 05:00 UTC
    m_old = MIMEText("older", "plain", "utf-8")
    m_old["From"] = "a@target.test"
    m_old["To"] = "u@target.test"
    m_old["Subject"] = "Older +0800"
    m_new = MIMEText("newer", "plain", "utf-8")
    m_new["From"] = "a@target.test"
    m_new["To"] = "u@target.test"
    m_new["Subject"] = "Newer UTC"
    items_unsorted = [
        mod.describe(m_old.as_bytes(), older_plus8, "INBOX"),
        mod.describe(m_new.as_bytes(), newer_utc, "INBOX"),
    ]
    monkeypatch.setattr(mod, "connect", lambda: type("C", (), {"logout": lambda self: None})())
    monkeypatch.setattr(mod, "scan", lambda conn, since, debug=False: list(items_unsorted))
    sorted_msgs = mod.read(mod.parse_args([]))
    assert [m["subject"] for m in sorted_msgs] == ["Newer UTC", "Older +0800"]

    # 5. Empty DAST_MAILBOX_IMAP_PORT falls back to 993, SINCE uses fixed English month, and --wait 10 sleeps
    seen_ports: list[int] = []
    seen_since: list[tuple] = []
    sleeps: list[float] = []

    class DummyImap:
        def __init__(self, host, port, timeout=None):
            seen_ports.append(port)

        def login(self, user, secret):
            return "OK", [b""]

        def list(self):
            return "OK", [b'(\\HasNoChildren) "/" "INBOX"']

        def select(self, name, readonly=False):
            return "OK", [b"0"]

        def search(self, charset, *criteria):
            seen_since.append(criteria)
            return "OK", [b""]

        def logout(self):
            return "BYE", [b""]

    t = [100.0]

    def fake_monotonic():
        return t[0]

    def fake_sleep(sec):
        sleeps.append(sec)
        t[0] += sec

    monkeypatch.setattr(mod, "connect", mod.__dict__["connect"])
    # Restore real connect and scan for IMAP polling test
    mod2 = _load_module(
        "read_mailbox_poll",
        SKILLS / "dast-ops-mail-inbox/scripts/read_mailbox.py",
    )
    monkeypatch.setattr(mod2.imaplib, "IMAP4_SSL", DummyImap)
    monkeypatch.setattr(mod2.time, "monotonic", fake_monotonic)
    monkeypatch.setattr(mod2.time, "sleep", fake_sleep)
    monkeypatch.setenv("DAST_MAILBOX_IMAP_HOST", "imap.test")
    monkeypatch.setenv("DAST_MAILBOX_IMAP_USER", "u")
    monkeypatch.setenv("DAST_MAILBOX_IMAP_PASSWORD", "p")
    monkeypatch.setenv("DAST_MAILBOX_IMAP_PORT", "")

    assert mod2.read(mod2.parse_args(["--wait", "10"])) == []
    assert seen_ports and all(p == 993 for p in seen_ports)
    assert seen_since and seen_since[0][0] == "SINCE" and seen_since[0][1].split("-")[1] in mod2.IMAP_MONTHS
    assert sleeps == [10.0]


# ---------------------------------------------------------------------------
# 4. dast-recon-scanner-cli script
# ---------------------------------------------------------------------------


def test_ingest_scan_pd_httpx_alias_methods_root_params_ffuf_and_ipv6(tmp_path):
    mod = _load_module(
        "ingest_scan",
        SKILLS / "dast-recon-scanner-cli/scripts/ingest_scan.py",
    )

    # 1. pd-httpx alias + POST method + root query params preserved
    hfile = tmp_path / "httpx.jsonl"
    hfile.write_text(
        "\n".join([
            json.dumps({"url": "https://app.test/?debug=1", "status_code": 200}),
            json.dumps({"url": "https://app.test/api/run", "method": "POST", "status_code": 201}),
        ]),
        encoding="utf-8",
    )
    out = mod.ingest("pd-httpx", hfile, scope_hosts={"app.test"})
    assert out["tool"] == "httpx"
    obs = out["batches"][0]["observations"]
    RecordObservations.model_validate(out["batches"][0])
    for o in obs:
        normalize(RecordObservations.model_validate({"observations": [o]}).observations[0])
    root_ep = next(o for o in obs if o["target"] == "https://app.test/")
    assert root_ep["kind"] == "endpoint" and root_ep["parameters"] == [{"name": "debug", "location": "query"}]
    post_ep = next(o for o in obs if o["target"] == "https://app.test/api/run")
    assert post_ep["method"] == "POST"

    # CLI accepts --tool pd-httpx
    proc = subprocess.run(
        [
            sys.executable,
            str(SKILLS / "dast-recon-scanner-cli/scripts/ingest_scan.py"),
            "--tool", "pd-httpx",
            "--input", str(hfile),
            "--scope-host", "app.test",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0 and json.loads(proc.stdout)["emitted"] == 2

    # 2. ffuf honors config/row method and merges query params across duplicates
    ffile = tmp_path / "ffuf.json"
    ffile.write_text(
        json.dumps({
            "config": {"method": "POST"},
            "results": [
                {"url": "https://app.test/search?a=1", "status": 200, "length": 100, "words": 10},
                {"url": "https://app.test/search?b=2", "status": 200, "length": 110, "words": 12},
            ],
        }),
        encoding="utf-8",
    )
    fout = mod.ingest("ffuf", ffile, scope_hosts={"app.test"})
    fobs = fout["batches"][0]["observations"]
    assert len(fobs) == 1
    assert fobs[0]["method"] == "POST"
    assert [p["name"] for p in fobs[0]["parameters"]] == ["a", "b"]

    # 3. nuclei preserves IPv6 hosts cleanly without rsplit corruption
    nfile = tmp_path / "nuclei.jsonl"
    nfile.write_text(
        "\n".join([
            json.dumps({"template-id": "ssh-v6", "matched-at": "[2001:db8::1]:22", "info": {"severity": "info"}}),
            json.dumps({"template-id": "bare-v6", "matched-at": "2001:db8::2", "info": {"severity": "low"}}),
        ]),
        encoding="utf-8",
    )
    nout = mod.ingest("nuclei", nfile, scope_hosts={"2001:db8::/32"})
    assert [lead["host"] for lead in nout["leads"]] == ["2001:db8::1", "2001:db8::2"]

    # 4. katana trims method whitespace and rejects template port / port 0 / NBSP / >2048 URLs
    kfile = tmp_path / "katana.jsonl"
    kfile.write_text(
        "\n".join([
            json.dumps({"request": {"endpoint": "https://app.test/api/ok", "method": " post "}}),
            json.dumps({"request": {"endpoint": "https://app.test:${PORT}/api/tpl", "method": "GET"}}),
            json.dumps({"request": {"endpoint": "https://app.test:0/api/zero", "method": "GET"}}),
            json.dumps({"request": {"endpoint": "https://app.test/api/\u00a0nbsp", "method": "GET"}}),
            json.dumps({"request": {"endpoint": "https://app.test/api/" + ("x" * 2050), "method": "GET"}}),
        ]),
        encoding="utf-8",
    )
    kout = mod.ingest("katana", kfile, scope_hosts={"app.test"})
    assert kout["emitted"] == 1
    assert kout["skipped_records"] == 4
    kobs = kout["batches"][0]["observations"][0]
    assert kobs["method"] == "POST"
    assert kobs["target"] == "https://app.test/api/ok"
    RecordObservations.model_validate(kout["batches"][0])
    normalize(RecordObservations.model_validate({"observations": [kobs]}).observations[0])
