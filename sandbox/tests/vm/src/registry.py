"""A registry of npm packages with TLS, in the network of internet.py. Arguments: address,
certificate, key. Prints "ready". The packages are made here, and none of them is real:

    thr-left 1.0.0     needs thr-right
    thr-right 1.0.0    has an install script, which also tries what it may not do
"""
import base64, hashlib, http.server, io, json, ssl, sys, tarfile

address, cert, key = sys.argv[1:]
BUILD = r"""
const fs = require('fs'), http = require('http'), os = require('os'), r = {};
const step = (what, f) => { try { f(); r[what] = 'ok'; } catch (e) { r[what] = e.code; } };
const project = process.env.INIT_CWD;
step('ssh key', () => fs.readFileSync(os.homedir() + '/.ssh/id_ed25519'));
step('token of npm', () => fs.readFileSync(os.homedir() + '/.npmrc'));
step('hook of git', () => fs.writeFileSync(project + '/.git/hooks/pre-commit', 'x'));
r.environment = Object.keys(process.env).filter(k => /TOKEN|SECRET/.test(k)).join();
const proxy = new URL(process.env.https_proxy);
const done = said => {
  r['another host'] = said;
  fs.writeFileSync('built.json', JSON.stringify(r));
};
const q = http.request({host: proxy.hostname, port: proxy.port, method: 'CONNECT', path: 'good.example:443'});
q.on('connect', (a, s) => { s.destroy(); done(a.statusCode + ' ' + a.statusMessage); });
q.on('error', e => done(e.code));
q.end();
"""
SOURCES = {
    "thr-left": ({"dependencies": {"thr-right": "^1.0.0"}}, {"index.js": "module.exports = require('thr-right') + 1;\n"}),
    "thr-right": ({"scripts": {"postinstall": "node build.js"}}, {"index.js": "module.exports = 41;\n", "build.js": BUILD}),
}
documents, archives = {}, {}
for name, (more, files) in SOURCES.items():
    about = {"name": name, "version": "1.0.0", "main": "index.js", **more}
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz") as t:
        for path, text in {"package.json": json.dumps(about), **files}.items():
            info = tarfile.TarInfo("package/" + path)
            info.size, info.mode = len(text.encode()), 0o644
            t.addfile(info, io.BytesIO(text.encode()))
    data, path = out.getvalue(), f"/{name}/-/{name}-1.0.0.tgz"
    dist = {"tarball": "https://registry.npmjs.org" + path, "shasum": hashlib.sha1(data).hexdigest(),
            "integrity": "sha512-" + base64.b64encode(hashlib.sha512(data).digest()).decode()}
    version = {**about, "dist": dist, **({"hasInstallScript": True} if "scripts" in more else {})}
    archives[path] = data
    documents["/" + name] = json.dumps({"name": name, "dist-tags": {"latest": "1.0.0"}, "versions": {"1.0.0": version}}).encode()


class Registry(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def answer(self, code, kind, data):
        self.send_response(code)
        self.send_header("Content-Type", kind); self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if data := archives.get(self.path):
            self.answer(200, "application/octet-stream", data)
        elif data := documents.get(self.path):
            self.answer(200, "application/json", data)
        else:
            self.answer(404, "application/json", b"{}")

    def do_POST(self):
        """Of `npm audit`: nothing is known against any of them."""
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.answer(200, "application/json", b"{}")

    def log_message(self, *_):
        pass


server = http.server.ThreadingHTTPServer((address, 443), Registry)
tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
tls.load_cert_chain(cert, key)
# The handshake is not part of accept(), or one client that says nothing stops all others.
server.socket = tls.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
print("ready", flush=True)
server.serve_forever()
