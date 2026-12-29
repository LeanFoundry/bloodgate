#!/usr/bin/env python3
"""Loads bloodgate, nginx, lighttpd and Traefik with the same requests, one worker on one core each.

usage: sudo bench/run.py --bloodgate PATH [--only NAME,...] [--loads "NAME;..."] [--rounds N] [--seconds N] [--out FILE]
       sudo bench/run.py --http2 --bloodgate PATH ...    HTTP/2 and gRPC, encrypted. Needs h2load and Go too, and no wrk or lighttpd.

Needs Linux with 8 cores, Python 3.9, a C compiler, openssl, wrk, and the servers. Everything runs in a network of its own,
and what the servers write stays in memory. The servers get core 2, the applications 4 and 5, and wrk 6 and 7.
"""
import argparse, contextlib, gzip, http.client, json, os, random, re, resource, signal, socket, statistics, subprocess, sys, threading, time
from pathlib import Path

args = argparse.ArgumentParser()
args.add_argument("--bloodgate", required=True)
args.add_argument("--nginx", default="nginx")
args.add_argument("--lighttpd", default="lighttpd")
args.add_argument("--traefik", default="traefik")
args.add_argument("--wrk", default="wrk")
args.add_argument("--h2load", default="h2load")
args.add_argument("--go", default="go")
args.add_argument("--http2", action="store_true")
args.add_argument("--only", default="bloodgate,nginx,lighttpd,Traefik")
args.add_argument("--loads", default="")
args.add_argument("--rounds", type=int, default=5)
args.add_argument("--seconds", type=int, default=2)
args.add_argument("--out")
o = args.parse_args()

if "BENCH_ALONE" not in os.environ:
    os.environ["BENCH_ALONE"] = "1"
    os.execvp("unshare", ["unshare", "--net", "--mount", sys.executable, *sys.argv])
subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
subprocess.run(["mount", "-t", "tmpfs", "-o", "mode=755", "tmpfs", "/mnt"], check=True)
resource.setrlimit(resource.RLIMIT_NOFILE, (65536, 65536))
F = Path("/mnt/bench")
WWW = F / "www"
(WWW / "assets").mkdir(parents=True)

PORTS = {"bloodgate": 38301, "nginx": 38302, "lighttpd": 38303, "Traefik": 38304}
APPS, SECURE, RPC = (38311, 38312), 38321, 38331
ORIGIN = "https://app.example.com"
METHODS = "GET, POST, PUT, PATCH, DELETE, OPTIONS"
HEADERS = "Authorization, Content-Type, Accept, X-Requested-With"
HSTS = "max-age=31536000; includeSubDomains"
POLICY = "default-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
FOREVER = "public, max-age=31536000, immutable"


def write_files():
    """A small page and a style sheet of 53 KB, always the same, and a gzip file beside each."""
    r = random.Random(7)
    words = "panel table field label button menu list row cell card head foot note badge tab dialog form icon link chart".split()
    looks = [("display", "flex grid block none"), ("margin", "0 4px 8px 12px auto"), ("padding", "0 4px 8px 12px 16px"),
             ("color", "var(--text) var(--muted) var(--accent)"), ("border-radius", "4px 6px 8px"), ("font-weight", "400 500 600"),
             ("gap", "4px 8px 12px"), ("align-items", "center start end"), ("background", "var(--surface) var(--raised) transparent")]
    css = ":root{--text:#1c2024;--muted:#60646c;--accent:#0b68cb;--surface:#fff;--raised:#f7f8fa}\n"
    while len(css) < 53000:
        rules = "".join(f"{k}:{r.choice(v.split())};" for k, v in r.sample(looks, r.randint(3, 6)))
        css += f".{r.choice(words)}-{r.choice(words)}{r.choice(['', ':hover', ' > *', f'.is-{r.choice(words)}'])}{{{rules}width:{r.randint(1, 999)}px}}\n"
    links = "".join(f'<a href="/{a}/{b}">{a} {b}</a>' for a, b in zip(words, words[5:]))
    page = f'<!doctype html><html lang="en"><meta charset="utf-8"><title>App</title><link rel="stylesheet" href="/assets/app.css"><nav>{links}</nav><main id="app"></main></html>\n'
    for path, text in (("index.html", page), ("assets/app.css", css)):
        (WWW / path).write_text(text)
        (WWW / f"{path}.gz").write_bytes(gzip.compress(text.encode(), 9, mtime=0))


def bloodgate(port, d):
    (d / "site.conf").write_text(f"""workers 1
log-format json "{{\\"time\\":\\"{{time.iso}}\\",\\"client\\":\\"{{client}}\\",\\"method\\":\\"{{method}}\\",\\"host\\":\\"{{header.host}}\\",\\"path\\":\\"{{path}}\\",\\"status\\":{{status}},\\"bytes\\":{{sent.body}},\\"seconds\\":{{seconds}},\\"agent\\":\\"{{header.user-agent}}\\"}}"
map {{origin}} from {{header.origin}} {{ {ORIGIN} {ORIGIN}; else "" }}
group app {{ 127.0.0.1:{APPS[0]}; 127.0.0.1:{APPS[1]} }}
group secure {{ 127.0.0.1:{SECURE} }}
* {{
    listen 127.0.0.1:{port}
    log {d}/access.log json
    trust 127.0.0.0/8 from X-Forwarded-For
    upload 32MB
    timeout head 30s
    timeout body 30s
    timeout send 360s
    timeout idle 65s
    compress gzip over 256B
    header Strict-Transport-Security "{HSTS}"
    /api/*, /v1/* {{
        app app
        timeout connect 3s
        timeout answer 300s
        header +Vary Origin
        header Access-Control-Allow-Origin {{origin}}
        header Access-Control-Allow-Credentials true
        header Access-Control-Allow-Methods "{METHODS}"
        header Access-Control-Allow-Headers "{HEADERS}"
    }}
    = /v1/events {{ app app; timeout connect 3s; timeout answer 300s; buffer answers off; compress off }}
    /secure/* {{ app https://secure; app-certificate {F}/ca.pem as app.test }}
    /* {{
        files {WWW}
        ready-made on
        try {{path}} /index.html
        header Content-Security-Policy "{POLICY}"
        header Cache-Control no-cache
    }}
    /assets/* {{ files {WWW}/assets; ready-made on; header Cache-Control "{FOREVER}" }}
}}
""")
    return [o.bloodgate, str(d / "site.conf")]


def nginx(port, d):
    temporary = " ".join(f"{n}_temp_path {d}/{n};" for n in ("client_body", "proxy", "fastcgi", "uwsgi", "scgi"))
    # nginx drops the headers of the server where a location adds its own, so they are repeated.
    always = f'add_header Strict-Transport-Security "{HSTS}" always;'
    cors = (f"{always} add_header Vary Origin always; add_header Access-Control-Allow-Origin $origin always; add_header Access-Control-Allow-Credentials true always; "
            f'add_header Access-Control-Allow-Methods "{METHODS}" always; add_header Access-Control-Allow-Headers "{HEADERS}" always;')
    (d / "nginx.conf").write_text(f"""user root; worker_processes 1; worker_rlimit_nofile 65536; daemon off; pid {d}/pid; error_log {d}/error.log crit;
events {{ worker_connections 16384; }}
http {{
    {temporary}
    types {{ text/html html; text/css css; application/json json; }}
    log_format json escape=json '{{"time":"$time_iso8601","client":"$remote_addr","method":"$request_method","host":"$http_host","path":"$uri","status":$status,"bytes":$body_bytes_sent,"seconds":$request_time,"agent":"$http_user_agent"}}';
    access_log {d}/access.log json;
    map $http_origin $origin {{ {ORIGIN} {ORIGIN}; default ""; }}
    set_real_ip_from 127.0.0.0/8; real_ip_header X-Forwarded-For;
    sendfile on; tcp_nopush on; open_file_cache max=1000 inactive=60s;
    client_max_body_size 32m; client_header_timeout 30s; client_body_timeout 30s; send_timeout 360s;
    keepalive_timeout 65s; keepalive_requests 1000000;
    gzip on; gzip_min_length 256; gzip_proxied any; gzip_types application/json text/css;
    proxy_http_version 1.1; proxy_set_header Connection ""; proxy_set_header Host $http_host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for; proxy_set_header X-Forwarded-Proto $scheme;
    proxy_connect_timeout 3s; proxy_read_timeout 300s;
    upstream app {{ server 127.0.0.1:{APPS[0]}; server 127.0.0.1:{APPS[1]}; keepalive 1024; keepalive_requests 1000000; }}
    upstream secure {{ server 127.0.0.1:{SECURE}; keepalive 1024; keepalive_requests 1000000; }}
    server {{
        listen 127.0.0.1:{port} backlog=4096; root {WWW};
        location /api/ {{ proxy_pass http://app; {cors} }}
        location /v1/ {{ proxy_pass http://app; {cors} }}
        location = /v1/events {{ proxy_pass http://app; proxy_buffering off; gzip off; {always} }}
        location /secure/ {{ proxy_pass https://secure; proxy_ssl_name app.test; proxy_ssl_server_name on; proxy_ssl_verify on; proxy_ssl_trusted_certificate {F}/ca.pem; {always} }}
        location / {{ gzip_static on; try_files $uri /index.html; {always} add_header Content-Security-Policy "{POLICY}" always; add_header Cache-Control no-cache always; }}
        location /assets/ {{ gzip_static on; {always} add_header Cache-Control "{FOREVER}" always; }}
    }}
}}
""")
    return [o.nginx, "-e", "stderr", "-c", str(d / "nginx.conf")]


def lighttpd(port, d):
    (d / "cache").mkdir()
    q = json.dumps
    # It has no word for gzip files that lie there. With a cache it compresses a file once,
    # which comes to the same. The cache rests if "Vary" is set for files, so all servers set it for the application only.
    (d / "lighttpd.conf").write_text(f"""server.modules = ( "mod_extforward", "mod_rewrite", "mod_setenv", "mod_proxy", "mod_deflate", "mod_accesslog" )
server.port = {port}
server.bind = "127.0.0.1"
server.document-root = "{WWW}"
server.errorlog = "{d}/error.log"
server.upload-dirs = ( "{d}" )
server.max-fds = 65536
server.max-connections = 16384
server.listen-backlog = 4096
server.max-request-size = 32768
server.max-read-idle = 30
server.max-write-idle = 360
server.max-keep-alive-idle = 65
server.max-keep-alive-requests = 65535
server.stat-cache-engine = "simple"
server.feature-flags = ( "server.h2proto" => "disable" )
index-file.names = ( "index.html" )
mimetype.assign = ( ".html" => "text/html", ".css" => "text/css", ".json" => "application/json" )
extforward.forwarder = ( "127.0.0.0/8" => "trust" )
extforward.headers = ( "X-Forwarded-For" )
accesslog.filename = "{d}/access.log"
accesslog.escaping = "json"
accesslog.format = "{{\\"time\\":\\"%{{%Y-%m-%dT%H:%M:%S%z}}t\\",\\"client\\":\\"%h\\",\\"method\\":\\"%m\\",\\"host\\":\\"%V\\",\\"path\\":\\"%U\\",\\"status\\":%>s,\\"bytes\\":%B,\\"microseconds\\":%D,\\"agent\\":\\"%{{User-Agent}}i\\"}}"
deflate.mimetypes = ( "application/json", "text/" )
deflate.allowed-encodings = ( "gzip" )
deflate.min-compress-size = 256
setenv.set-response-header = ( "Strict-Transport-Security" => {q(HSTS)} )
$HTTP["url"] =~ "^/(api|v1)/" {{
    proxy.server = ( "" => ( ( "host" => "127.0.0.1", "port" => {APPS[0]} ), ( "host" => "127.0.0.1", "port" => {APPS[1]} ) ) )
    server.stream-response-body = 0
    setenv.add-response-header = ( "Vary" => "Origin" )
    setenv.set-response-header += ( "Access-Control-Allow-Credentials" => "true", "Access-Control-Allow-Methods" => {q(METHODS)}, "Access-Control-Allow-Headers" => {q(HEADERS)} )
    $REQUEST_HEADER["Origin"] == "{ORIGIN}" {{ setenv.set-response-header += ( "Access-Control-Allow-Origin" => "{ORIGIN}" ) }}
}}
$HTTP["url"] == "/v1/events" {{ server.stream-response-body = 2 deflate.mimetypes = () }}
$HTTP["url"] !~ "^/(api|v1)/" {{ deflate.cache-dir = "{d}/cache" }}
$HTTP["url"] !~ "^/(api|v1|assets)/" {{
    url.rewrite-if-not-file = ( "" => "/index.html" )
    setenv.set-response-header += ( "Content-Security-Policy" => {q(POLICY)}, "Cache-Control" => "no-cache" )
}}
$HTTP["url"] =~ "^/assets/" {{ setenv.set-response-header += ( "Cache-Control" => {q(FOREVER)} ) }}
""")
    return [o.lighttpd, "-D", "-f", str(d / "lighttpd.conf")]


def traefik(port, d):
    cors = {"accessControlAllowOriginList": [ORIGIN], "accessControlAllowCredentials": True, "accessControlAllowMethods": METHODS.split(", "),
            "accessControlAllowHeaders": HEADERS.split(", "), "addVaryHeader": True}
    hsts = {"stsSeconds": 31536000, "stsIncludeSubdomains": True, "forceSTSHeader": True}
    route = lambda rule, service: {"rule": rule, "service": service, "middlewares": ["heads"]}
    (d / "routes.yaml").write_text(json.dumps({"http": {
        "routers": {"app": route("PathPrefix(`/api/`) || PathPrefix(`/v1/`)", "app"), "secure": route("PathPrefix(`/secure/`)", "secure")},
        "middlewares": {"heads": {"headers": {**cors, **hsts}}},
        "services": {"app": {"loadBalancer": {"serversTransport": "app", "servers": [{"url": f"http://127.0.0.1:{p}"} for p in APPS]}},
                     "secure": {"loadBalancer": {"serversTransport": "secure", "servers": [{"url": f"https://127.0.0.1:{SECURE}"}]}}},
        "serversTransports": {"app": {"maxIdleConnsPerHost": 1024, "forwardingTimeouts": {"dialTimeout": "3s", "responseHeaderTimeout": "300s"}},
                              "secure": {"maxIdleConnsPerHost": 1024, "serverName": "app.test", "rootCAs": [str(F / "ca.pem")]}}}}))
    say = {"entrypoints.web.address": f"127.0.0.1:{port}", "entrypoints.web.forwardedheaders.trustedips": "127.0.0.0/8",
           "entrypoints.web.transport.respondingtimeouts.readtimeout": "0", "providers.file.filename": d / "routes.yaml",
           "experimental.fastproxy": "true", "global.checknewversion": "false", "global.sendanonymoususage": "false",
           "log.level": "ERROR", "accesslog": "true", "accesslog.format": "json", "accesslog.filepath": d / "access.log"}
    return [o.traefik, *(f"--{k}={v}" for k, v in say.items())]


MAKE = {"bloodgate": bloodgate, "nginx": nginx, "lighttpd": lighttpd, "Traefik": traefik}
BROWSER = {"Host": "app.example.com", "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) Firefox/145.0", "X-Forwarded-For": "203.0.113.9"}
ZIPPED = {**BROWSER, "Accept-Encoding": "gzip"}
CLIENT = {**BROWSER, "Authorization": "Bearer 0123456789abcdef0123456789abcdef", "Origin": ORIGIN}
BODY = json.dumps({"stream": True, "text": "Tell me about a gate. " * 20})
# Name: method, path, headers, body, type of the answer, whether it has to be compressed.
ASK = {
    "page": ("GET", "/users/list", ZIPPED, None, "text/html", True),
    "css": ("GET", "/assets/app.css", ZIPPED, None, "text/css", True),
    "plain": ("GET", "/assets/app.css", BROWSER, None, "text/css", False),
    "api": ("GET", "/v1/items", CLIENT, None, "application/json", False),
    "data": ("GET", "/api/rows", ZIPPED, None, "application/json", True),
    "events": ("POST", "/v1/events", {**CLIENT, "Content-Type": "application/json"}, BODY, "text/event-stream", False),
    "secure": ("GET", "/secure/1k", CLIENT, None, "application/json", False),
}
# Name: connections, and the share of each request.
LOADS = {
    "page": (64, {"page": 1}), "style sheet": (64, {"css": 1}), "style sheet, not compressed": (64, {"plain": 1}), "API": (64, {"api": 1}),
    "JSON, compressed on the way": (64, {"data": 1}), "events": (256, {"events": 1}),
    "mix": (512, {"page": 5, "css": 5, "data": 10, "api": 60, "events": 20}), "API over HTTPS": (64, {"secure": 1}),
}
# Traefik serves no files. lighttpd cannot check the certificate of an application.
MISSING = {"Traefik": {"page", "css", "plain", "data"}, "lighttpd": {"secure"}}
if o.loads:
    LOADS = {k: LOADS[k] for k in o.loads.split(";")}


def script(share):
    """The same order of requests for everyone, well mixed."""
    q, all_ = json.dumps, []
    for name, times in share.items():
        way, path, heads, body, *_ = ASK[name]
        heads = ",".join(f"[{q(k)}]={q(v)}" for k, v in heads.items())
        all_.append(f"{{{times},wrk.format({q(way)},{q(path)},{{{heads}}},{q(body) if body else 'nil'})}}")
    return f"""function init()
  seq = {{}} at = 0
  for _, x in ipairs({{{",".join(all_)}}}) do for i = 1, x[1] do seq[#seq + 1] = x[2] end end
  math.randomseed(7)
  for i = #seq, 2, -1 do local j = math.random(i) seq[i], seq[j] = seq[j], seq[i] end
end
function request() at = at % #seq + 1 return seq[at] end
"""


started = []


def start(cores, command):
    p = subprocess.Popen(["taskset", "-c", cores, *map(str, command)], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, start_new_session=True)
    started.append(p)
    return p.pid


def ready(port):
    for _ in range(200):
        with contextlib.suppress(OSError):
            socket.create_connection(("127.0.0.1", port), 1).close()
            return
        time.sleep(0.05)
    sys.exit(f"nobody listens on port {port}")


def family(pid):
    children = Path(f"/proc/{pid}/task/{pid}/children").read_text().split()
    return [pid] + [p for c in children for p in family(int(c))]


def memory(pids):
    """Megabytes of these processes. Pages that several processes share count in parts (PSS)."""
    return sum(int(re.search(r"\nPss:\s+(\d+)", Path(f"/proc/{p}/smaps_rollup").read_text())[1]) for p in pids) / 1024


def cpu(pids):
    fields = [Path(f"/proc/{p}/stat").read_text().rsplit(")", 1)[1].split() for p in pids]
    return sum(int(f[11]) + int(f[12]) for f in fields) / os.sysconf("SC_CLK_TCK")


def ask(name, what):
    way, path, heads, body, kind, is_small = ASK[what]
    c = http.client.HTTPConnection("127.0.0.1", PORTS[name], timeout=5)
    c.request(way, path, body, heads)
    r = c.getresponse()
    size = len(r.read())
    got = {k.lower(): v for k, v in r.getheaders()}
    want = ["strict-transport-security"] + ["access-control-allow-origin"] * (what == "api") + ["content-security-policy"] * (what == "page") + ["cache-control"] * (what in ("page", "css"))
    lacks = [h for h in want if h not in got]
    if r.status != 200 or kind not in got.get("content-type", "") or lacks or (got.get("content-encoding") == "gzip") != is_small:
        sys.exit(f"{name} answers {what} with {r.status}, {size} bytes, {got}. Missing: {lacks}")
    return size


def load(name, pids, connections, sizes, share):
    log = F / name / "access.log"
    os.truncate(log, 0)
    before, seen, is_over = cpu(pids), [], threading.Event()

    def watch():
        while not is_over.wait(0.1):
            seen.append(memory(pids))

    watcher = threading.Thread(target=watch)
    watcher.start()
    said = subprocess.run(["taskset", "-c", "6,7", o.wrk, "-t2", f"-c{connections}", f"-d{o.seconds}s", "--timeout", "20s", "--latency", "-s", F / "load.lua", f"http://127.0.0.1:{PORTS[name]}/"], capture_output=True, text=True).stdout
    is_over.set()
    watcher.join()
    used = cpu(pids) - before
    count, size, unit = re.search(r"(\d+) requests in \S+, ([\d.]+)([KMG]?)B read", said).groups()
    count = int(count)
    failed = sum(map(int, re.findall(r"(?:responses: |connect |read |write |timeout )(\d+)", said)))
    # Whoever answers with less is fast for nothing.
    least = sum(n * sizes[k] for k, n in share.items()) / sum(share.values())
    if failed or float(size) * 1024 ** " KMG".index(unit or " ") < 0.95 * least * count:
        sys.exit(f"{name}: failed or short answers\n{said}")
    slow, unit = re.search(r"99%\s+([\d.]+)(us|ms|s)", said).groups()
    time.sleep(1.1)
    if log.read_bytes().count(b"\n") < 0.99 * count:
        sys.exit(f"{name} has not logged every request")
    return {"rate": float(re.search(r"Requests/sec:\s+([\d.]+)", said)[1]), "p99_ms": float(slow) * {"us": 0.001, "ms": 1, "s": 1000}[unit], "cpu_us": used / count * 1e6, "memory_mb": max(seen)}


def make_certificates():
    say = lambda *a: subprocess.run(["openssl", *map(str, a)], check=True, capture_output=True)
    say("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "2", "-subj", "/CN=bench", "-keyout", F / "ca.key", "-out", F / "ca.pem")
    say("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-subj", "/CN=app.test", "-keyout", F / "app.key", "-out", F / "app.csr")
    (F / "names").write_text("subjectAltName=DNS:app.test\n")
    say("x509", "-req", "-in", F / "app.csr", "-CA", F / "ca.pem", "-CAkey", F / "ca.key", "-CAcreateserial", "-days", "2", "-extfile", F / "names", "-out", F / "app.pem")


def secure_app():
    """The application with HTTPS is nginx on two cores, so that nobody waits for it."""
    d = F / "secure"
    (d / "www/secure").mkdir(parents=True)
    (d / "www/secure/1k").write_text("a" * 1024)
    temporary = " ".join(f"{n}_temp_path {d}/{n};" for n in ("client_body", "proxy", "fastcgi", "uwsgi", "scgi"))
    (d / "nginx.conf").write_text(f"""user root; worker_processes 2; daemon off; pid {d}/pid; error_log {d}/error.log crit; events {{ worker_connections 8192; }}
http {{ {temporary} access_log off; default_type application/json; open_file_cache max=10; keepalive_requests 1000000; ssl_certificate {F}/app.pem; ssl_certificate_key {F}/app.key;
server {{ listen 127.0.0.1:{SECURE} ssl; root {d}/www; }} }}
""")
    return [o.nginx, "-e", "stderr", "-c", d / "nginx.conf"]


def main():
    write_files()
    make_certificates()
    subprocess.run([os.environ.get("CC", "cc"), "-O2", "-o", F / "app", Path(__file__).resolve().with_name("app.c")], check=True)
    for core, port in zip("45", APPS):
        start(core, [F / "app", port])
    start("4,5", secure_app())
    for port in (*APPS, SECURE):
        ready(port)
    if o.http2:
        return main_http2()
    pids, rest, sizes, rows = {}, {}, {}, []
    for name in o.only.split(","):
        (F / name).mkdir()
        pid = start("2", MAKE[name](PORTS[name], F / name))
        ready(PORTS[name])
        time.sleep(2)
        pids[name] = family(pid)
        rest[name] = round(memory(pids[name]), 2)
        sizes[name] = {k: ask(name, k) for k in ASK if k not in MISSING.get(name, ())}
        print(f"{name:10} {rest[name]:6.1f} MB at rest, sizes {sizes[name]}")
    for title, (connections, share) in LOADS.items():
        (F / "load.lua").write_text(script(share))
        names = [n for n in pids if not MISSING.get(n, set()) & set(share)]
        runs = {n: [] for n in names}
        for i in range(o.rounds):
            for n in names[i % len(names):] + names[:i % len(names)]:
                runs[n].append(load(n, pids[n], connections, sizes[n], share))
        print(f"\n{title:30}{'requests/s':>12}{'spread':>8}{'99% within':>13}{'CPU/request':>13}{'memory':>11}")
        for n, r in runs.items():
            middle = {k: statistics.median(x[k] for x in r) for k in ("rate", "p99_ms", "cpu_us")}
            rates = [x["rate"] for x in r]
            row = {"load": title, "server": n, "connections": connections, "rate": round(middle["rate"]), "spread": round(100 * (max(rates) - min(rates)) / middle["rate"]),
                   "p99_ms": round(middle["p99_ms"], 2), "cpu_us": round(middle["cpu_us"], 1), "memory_mb": round(max(x["memory_mb"] for x in r), 1)}
            rows.append(row)
            print(f"{n:30}{row['rate']:12,}{row['spread']:7}%{row['p99_ms']:10.2f} ms{row['cpu_us']:10.1f} us{row['memory_mb']:8.1f} MB", flush=True)
    if o.out:
        say = lambda *a: subprocess.run(a, capture_output=True, text=True, stdin=subprocess.DEVNULL)
        text = lambda r: re.search(r"\d+\.\d+\.\d+", r.stdout + r.stderr)[0]
        versions = {n: text(say(p, w)) for n, p, w in (("bloodgate", o.bloodgate, "version"), ("nginx", o.nginx, "-v"), ("lighttpd", o.lighttpd, "-v"), ("Traefik", o.traefik, "version")) if n in pids}
        result = {"date": time.strftime("%Y-%m-%d"), "versions": versions, "rounds": o.rounds, "seconds": o.seconds, "rest_mb": rest, "rows": rows}
        Path(o.out).write_text(json.dumps(result, indent=1) + "\n")


def http2_servers():
    """The same three routes for everyone, without an access log."""
    cert, key = F / "app.pem", F / "app.key"
    (F / "bloodgate.conf").write_text(f"""workers 1
group app {{ 127.0.0.1:{APPS[0]}; 127.0.0.1:{APPS[1]} }}
https://127.0.0.1:{PORTS["bloodgate"]} {{
    certificate {cert} {key}
    /assets/* {{ files {WWW}/assets; ready-made on }}
    /v1/* app app
    /rpc.Test/* app grpc://127.0.0.1:{RPC}
}}
""")
    temporary = " ".join(f"{n}_temp_path {F}/{n};" for n in ("client_body", "proxy", "fastcgi", "uwsgi", "scgi"))
    (F / "nginx.conf").write_text(f"""user root; worker_processes 1; worker_rlimit_nofile 65536; daemon off; pid {F}/pid; error_log {F}/error.log crit; events {{ worker_connections 16384; }}
http {{
    {temporary}
    access_log off; types {{ text/css css; }} sendfile on; tcp_nopush on; open_file_cache max=1000 inactive=60s; keepalive_requests 100000000;
    upstream app {{ server 127.0.0.1:{APPS[0]}; server 127.0.0.1:{APPS[1]}; keepalive 1024; keepalive_requests 1000000; }}
    upstream rpc {{ server 127.0.0.1:{RPC}; keepalive 1024; keepalive_requests 1000000; }}
    server {{
        listen 127.0.0.1:{PORTS["nginx"]} ssl; http2 on; ssl_certificate {cert}; ssl_certificate_key {key}; root {WWW};
        location /assets/ {{ gzip_static on; }}
        location /v1/ {{ proxy_http_version 1.1; proxy_set_header Connection ""; proxy_pass http://app; }}
        location /rpc.Test/ {{ grpc_pass grpc://rpc; }}
    }}
}}
""")
    route = lambda rule, service: {"rule": rule, "service": service, "tls": {}}
    (F / "routes.yaml").write_text(json.dumps({"http": {
        "routers": {"app": route("PathPrefix(`/v1/`)", "app"), "rpc": route("PathPrefix(`/rpc.Test/`)", "rpc")},
        "services": {"app": {"loadBalancer": {"serversTransport": "app", "servers": [{"url": f"http://127.0.0.1:{p}"} for p in APPS]}},
                     "rpc": {"loadBalancer": {"servers": [{"url": f"h2c://127.0.0.1:{RPC}"}]}}},
        "serversTransports": {"app": {"maxIdleConnsPerHost": 1024}}}, "tls": {"certificates": [{"certFile": str(cert), "keyFile": str(key)}]}}))
    say = {"entrypoints.web.address": f"127.0.0.1:{PORTS['Traefik']}", "entrypoints.web.transport.respondingtimeouts.readtimeout": "0", "providers.file.filename": F / "routes.yaml",
           "experimental.fastproxy": "true", "global.checknewversion": "false", "global.sendanonymoususage": "false", "log.level": "ERROR"}
    return {"bloodgate": [o.bloodgate, F / "bloodgate.conf"], "nginx": [o.nginx, "-e", "stderr", "-c", F / "nginx.conf"], "Traefik": [o.traefik, *(f"--{k}={v}" for k, v in say.items())]}


def load_http2(name, pids, path, more, size):
    said = subprocess.run(["taskset", "-c", "6,7", o.h2load, "-t2", "-c64", "-m10", f"-D{o.seconds}", "--warm-up-time=1", *more, f"https://127.0.0.1:{PORTS[name]}{path}"], capture_output=True, text=True).stdout
    good, failed = map(int, re.search(r"(\d+) succeeded, (\d+) failed", said).groups())
    others = sum(map(int, re.findall(r"(\d+) [345]xx", said)))
    # Only the total leaves out the warm-up. It includes the headers and frames.
    each = int(re.search(r"\((\d+)\) total", said)[1]) / max(good, 1)
    if failed or others or not 0.95 * size < each < 1.1 * size + 400 or "Application protocol: h2" not in said:
        sys.exit(f"{name}: failed or wrong answers\n{said}")
    return {"rate": float(re.search(r"([\d.]+) req/s", said)[1]), "memory_mb": memory(pids)}


def main_http2():
    subprocess.run([o.go, "build", "-o", F / "rpc", Path(__file__).resolve().with_name("rpc.go")], check=True, env={**os.environ, "GOCACHE": str(F / "go"), "GOFLAGS": "-p=4"})
    start("4,5", [F / "rpc", RPC])
    ready(RPC)
    (F / "call").write_bytes(bytes([0, 0, 0, 0, 50]) + b"x" * 50)
    servers, pids, rows = http2_servers(), {}, []
    for name in o.only.split(","):
        if name in servers:
            pid = start("2", servers[name])
            ready(PORTS[name])
            time.sleep(1)
            pids[name] = family(pid)
    loads = {
        "style sheet": ("/assets/app.css", ["-H", "accept-encoding: gzip"], (WWW / "assets/app.css.gz").stat().st_size),
        "API": ("/v1/items", [], 1024),
        "gRPC call": ("/rpc.Test/Ask", ["-d", F / "call", "-H", "content-type: application/grpc", "-H", "te: trailers"], 105),
    }
    for title, (path, more, size) in loads.items():
        names = [n for n in pids if n != "Traefik" or title != "style sheet"]
        runs = {n: [] for n in names}
        for i in range(o.rounds):
            for n in names[i % len(names):] + names[:i % len(names)]:
                runs[n].append(load_http2(n, pids[n], path, more, size))
        for n, r in runs.items():
            rates = [x["rate"] for x in r]
            middle = statistics.median(rates)
            rows.append({"load": title, "server": n, "rate": round(middle), "spread": round(100 * (max(rates) - min(rates)) / middle), "memory_mb": round(max(x["memory_mb"] for x in r), 1)})
            print(f"{title:14}{n:12}{round(middle):10,}/s, spread {rows[-1]['spread']}%, {rows[-1]['memory_mb']} MB", flush=True)
    if o.out:
        Path(o.out).write_text(json.dumps({"date": time.strftime("%Y-%m-%d"), "rounds": o.rounds, "seconds": o.seconds, "rows": rows}, indent=1) + "\n")


try:
    main()
finally:
    for how in (signal.SIGTERM, signal.SIGKILL):
        for p in started:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(p.pid, how)
        for p in started:
            with contextlib.suppress(subprocess.TimeoutExpired):
                p.wait(3)
