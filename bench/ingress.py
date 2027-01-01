#!/usr/bin/env python3
"""Loads three ingress controllers with the same requests, each with all its processes on one core: bloodgate, F5's NGINX Ingress Controller and Traefik.

usage: sudo bench/ingress.py --bloodgate PATH --nginx-ingress FOLDER [--only NAME,...] [--rounds N] [--seconds N] [--out FILE]

FOLDER is the unpacked image nginx/nginx-ingress. A small Kubernetes API inside this script gives all of them the same Ingress,
service, endpoints and certificate. Needs Linux with 8 cores, Python 3.9, a C compiler, openssl, wrk, h2load and Traefik.
The controllers get core 2, the applications 4 and 5, and wrk and h2load 6 and 7.
"""
import argparse, base64, contextlib, http.client, http.server, json, os, re, resource, signal, ssl, statistics, subprocess, sys, threading, time
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

args = argparse.ArgumentParser()
args.add_argument("--bloodgate", required=True)
args.add_argument("--nginx-ingress", required=True)
args.add_argument("--traefik", default="traefik")
args.add_argument("--wrk", default="wrk")
args.add_argument("--h2load", default="h2load")
args.add_argument("--only", default="bloodgate,NGINX Ingress Controller,Traefik")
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
os.sched_setaffinity(0, {0, 1})
# Otherwise Traefik follows the cluster of whoever starts this.
os.environ.pop("KUBECONFIG", None)
F = Path("/mnt/bench")
F.mkdir()
HOST, API, SAFE_API, APP = "app.example.com", 38401, 38402, 38411
(F / "hosts").write_text(f"127.0.0.1 localhost {HOST}\n")
# In WSL it is a link into /mnt, which is empty here.
names = Path("/etc/hosts").resolve()
names.parent.mkdir(parents=True, exist_ok=True)
names.touch()
subprocess.run(["mount", "--bind", F / "hosts", names], check=True)

# Name: port for HTTP, port for HTTPS.
PORTS = {"bloodgate": (38421, 38422), "NGINX Ingress Controller": (80, 443), "Traefik": (38441, 38442)}
CLASSES = {"bloodgate": "leanfoundry.github.io/bloodgate", "nginx": "nginx.org/ingress-controller", "traefik": "traefik.io/ingress-controller"}


def make_certificates():
    say = lambda *a: subprocess.run(["openssl", *map(str, a)], check=True, capture_output=True)
    ec = ("-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes")
    say("req", "-x509", *ec, "-days", "2", "-subj", "/CN=bench", "-keyout", F / "ca.key", "-out", F / "ca.pem")
    for name, also in (("api", "IP:127.0.0.1"), ("site", f"DNS:{HOST}")):
        say("req", *ec, "-subj", f"/CN={name}", "-keyout", F / f"{name}.key", "-out", F / f"{name}.csr")
        (F / "names").write_text(f"subjectAltName={also}\n")
        say("x509", "-req", "-in", F / f"{name}.csr", "-CA", F / "ca.pem", "-CAkey", F / "ca.key", "-CAcreateserial", "-days", "2", "-extfile", F / "names", "-out", F / f"{name}.pem")


def objects():
    thing = lambda name, where="shop", **more: {"metadata": {"name": name, "namespace": where, "uid": f"{where}-{name}", "resourceVersion": "1", "creationTimestamp": "2027-01-01T00:00:00Z", **more}}
    backend = {"service": {"name": "app", "port": {"number": 80}}}
    encoded = lambda f: base64.b64encode((F / f).read_bytes()).decode()
    return {
        "ingressclasses": ("IngressClass", [{"metadata": {"name": n, "uid": n, "resourceVersion": "1"}, "spec": {"controller": c}} for n, c in CLASSES.items()]),
        "ingresses": ("Ingress", [{**thing(f"shop-{n}"), "spec": {"ingressClassName": n, "tls": [{"hosts": [HOST], "secretName": "site"}],
            "rules": [{"host": HOST, "http": {"paths": [{"path": "/", "pathType": "Prefix", "backend": backend}]}}]}} for n in CLASSES]),
        "services": ("Service", [{**thing("app"), "spec": {"type": "ClusterIP", "clusterIP": "10.0.0.9", "selector": {"app": "app"}, "ports": [{"name": "http", "port": 80, "targetPort": APP, "protocol": "TCP"}]}}]),
        "endpointslices": ("EndpointSlice", [{**thing("app-1", labels={"kubernetes.io/service-name": "app"}), "addressType": "IPv4", "ports": [{"name": "http", "port": APP, "protocol": "TCP"}],
            "endpoints": [{"addresses": [f"127.0.0.{n}"], "conditions": {"ready": True, "serving": True, "terminating": False}} for n in (1, 2)]}]),
        "secrets": ("Secret", [{**thing("site"), "type": "kubernetes.io/tls", "data": {"tls.crt": encoded("site.pem"), "tls.key": encoded("site.key")}}]),
        # One worker, connections to the application that stay open, HTTP/2, and no redirect to HTTPS: as the others do here.
        "configmaps": ("ConfigMap", [{**thing("nginx", "nginx-ingress"), "data": {"worker-processes": "1", "worker-connections": "16384", "keepalive": "1024", "keepalive-requests": "1000000", "http2": "True", "ssl-redirect": "False"}}]),
        "pods": ("Pod", [{**thing("nginx", "nginx-ingress", labels={"app": "nginx"}, ownerReferences=[{"apiVersion": "apps/v1", "kind": "DaemonSet", "name": "nginx", "uid": "nginx"}]), "spec": {"containers": []}, "status": {"phase": "Running"}}]),
        "namespaces": ("Namespace", [{"metadata": {"name": n, "uid": n, "resourceVersion": "1"}} for n in ("shop", "nginx-ingress")]),
        "nodes": ("Node", []),
    }


def serve_api():
    store = objects()

    class Api(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def say(self, status, body, kind="application/json"):
            body = body if isinstance(body, bytes) else json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def no(self, status, reason):
            self.say(status, {"kind": "Status", "apiVersion": "v1", "status": "Failure", "reason": reason, "message": reason, "code": status})

        def do_GET(self):
            at = urlsplit(self.path)
            ask = {k: v[0] for k, v in parse_qs(at.query).items()}
            parts = at.path.strip("/").split("/")
            if parts == ["version"]:
                return self.say(200, {"major": "1", "minor": "35", "gitVersion": "v1.35.0"})
            version = "/".join(parts[1:3]) if parts[0] == "apis" else "v1"
            rest = parts[3:] if parts[0] == "apis" else parts[2:]
            where = rest[1] if len(rest) > 2 and rest[0] == "namespaces" else None
            rest = rest[2:] if where else rest
            if not rest or rest[0] not in store or version not in ("v1", "networking.k8s.io/v1", "discovery.k8s.io/v1"):
                return self.no(404, "NotFound")
            kind, items = store[rest[0]]
            items = [{"apiVersion": version, "kind": kind, **i} for i in items if where in (None, i["metadata"].get("namespace"))]
            if len(rest) > 1:
                found = [i for i in items if i["metadata"]["name"] == rest[1]]
                return self.say(200, found[0]) if found else self.no(404, "NotFound")
            if "sendInitialEvents" in ask:
                return self.no(422, "Invalid")
            if ask.get("watch") in ("1", "true"):
                # Nothing changes during the test.
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Transfer-Encoding", "chunked")
                self.end_headers()
                return time.sleep(3600)
            if "login" in ask.get("labelSelector", ""):
                items = []
            self.say(200, {"kind": f"{kind}List", "apiVersion": version, "metadata": {"resourceVersion": "1"}, "items": items})

        def do_POST(self):
            self.say(200, self.rfile.read(int(self.headers["Content-Length"])), self.headers["Content-Type"])

        do_PUT = do_PATCH = do_POST

        def log_message(self, *a):
            pass

    for port in (API, SAFE_API):
        s = http.server.ThreadingHTTPServer(("127.0.0.1", port), Api)
        if port == SAFE_API:
            tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls.load_cert_chain(F / "api.pem", F / "api.key")
            s.socket = tls.wrap_socket(s.socket, server_side=True)
        threading.Thread(target=s.serve_forever, daemon=True).start()


started = []


def start(cores, command, out=subprocess.DEVNULL, **more):
    p = subprocess.Popen(["taskset", "-c", cores, *map(str, command)], stdin=subprocess.DEVNULL, stdout=out, stderr=out, start_new_session=True, **more)
    started.append(p)
    return p.pid


def bloodgate(d, log, plain, safe):
    """Two processes, as in the pod: one follows the cluster, one serves."""
    (d / "site.conf").write_text(f"workers 1\nuser root\nlog {log}\ntemporary-files {d}\ninclude {d}/routes/routes.conf\n")
    follow = [o.bloodgate, "ingress", "--api", f"http://127.0.0.1:{API}", "--folder", d / "routes", "--http-port", plain, "--https-port", safe]
    subprocess.run([*map(str, follow), "--once"], check=True, timeout=20, stdout=subprocess.DEVNULL)
    return [start("2", [o.bloodgate, d / "site.conf"], env={**os.environ, "BLOODGATE_STATE": str(d)}), start("2", follow)]


def nginx(d, log, plain, safe):
    """The image as it is, in a folder that takes the changes."""
    root = d / "root"
    for name in ("root", "up", "work"):
        (d / name).mkdir(mode=0o755)
    subprocess.run(["mount", "-t", "overlay", "-o", f"lowerdir={Path(o.nginx_ingress).resolve()},upperdir={d}/up,workdir={d}/work", "overlay", root], check=True)
    for name in ("proc", "dev"):
        subprocess.run(["mount", "--rbind", f"/{name}", root / name], check=True)
    account = root / "run/secrets/kubernetes.io/serviceaccount"
    account.mkdir(parents=True)
    (account / "token").write_text("bench")
    (account / "namespace").write_text("nginx-ingress")
    (account / "ca.crt").write_bytes((F / "ca.pem").read_bytes())
    log.chmod(0o666)
    Path("/proc/sys/net/ipv4/ip_unprivileged_port_start").write_text("0")
    env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "KUBERNETES_SERVICE_HOST": "127.0.0.1", "KUBERNETES_SERVICE_PORT": str(SAFE_API), "POD_NAMESPACE": "nginx-ingress", "POD_NAME": "nginx"}
    return [start("2", ["chroot", "--userspec=101:101", root, "/nginx-ingress", "-ingress-class=nginx", "-nginx-configmaps=nginx-ingress/nginx", "-enable-custom-resources=false", "-enable-leader-election=false",
                        "-enable-telemetry-reporting=false"], out=log.open("ab"), env=env)]


def traefik(d, log, plain, safe):
    (d / "token").write_text("bench")
    say = {"entrypoints.web.address": f":{plain}", "entrypoints.websecure.address": f":{safe}", "entrypoints.websecure.http.tls": "true", "providers.kubernetesingress.endpoint": f"http://127.0.0.1:{API}", "providers.kubernetesingress.token": d / "token",
           "providers.kubernetesingress.ingressclass": "traefik", "experimental.fastproxy": "true", "global.checknewversion": "false", "global.sendanonymoususage": "false", "log.level": "ERROR",
           "accesslog": "true", "accesslog.filepath": log}
    return [start("2", [o.traefik, *(f"--{k}={v}" for k, v in say.items())])]


MAKE = {"bloodgate": bloodgate, "NGINX Ingress Controller": nginx, "Traefik": traefik}


def family(pid):
    children = Path(f"/proc/{pid}/task/{pid}/children").read_text().split()
    return [pid] + [p for c in children for p in family(int(c))]


def memory(name):
    """Megabytes of all processes of a controller. Pages that several processes share count in parts (PSS)."""
    return sum(int(re.search(r"\nPss:\s+(\d+)", Path(f"/proc/{p}/smaps_rollup").read_text())[1]) for top in pids[name] for p in family(top)) / 1024


def ready(name):
    """Waits until it serves the Ingress on both ports."""
    trust = ssl.create_default_context(cafile=str(F / "ca.pem"))
    trust.verify_flags &= ~ssl.VERIFY_X509_STRICT
    why = ""
    for _ in range(300):
        try:
            sizes = []
            for c in (http.client.HTTPConnection(HOST, PORTS[name][0], timeout=2), http.client.HTTPSConnection(HOST, PORTS[name][1], timeout=2, context=trust)):
                c.request("GET", "/v1/items", headers={"Host": HOST})
                r = c.getresponse()
                sizes.append(len(r.read()) if r.status == 200 else 0)
            if all(sizes):
                return
            why = f"sizes {sizes}"
        except (OSError, http.client.HTTPException) as e:
            why = repr(e)
        time.sleep(0.1)
    sys.exit(f"{name} does not serve the Ingress: {why}\n{(F / name / 'access.log').read_text()[:6000]}")


def load(name, title):
    log, seen, is_over = F / name / "access.log", [], threading.Event()
    os.truncate(log, 0)

    def watch():
        while not is_over.wait(0.1):
            seen.append(memory(name))

    watcher = threading.Thread(target=watch)
    watcher.start()
    if title == "HTTP/1.1":
        command = [o.wrk, "-t2", "-c64", f"-d{o.seconds}s", "-s", F / "load.lua", f"http://{HOST}:{PORTS[name][0]}/v1/items"]
    else:
        command = [o.h2load, "-t2", "-c64", "-m10", f"-D{o.seconds}", "--warm-up-time=1", f"https://{HOST}:{PORTS[name][1]}/v1/items"]
    said = subprocess.run(["taskset", "-c", "6,7", *map(str, command)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True).stdout
    is_over.set()
    watcher.join()
    if title == "HTTP/1.1":
        count, rate = int(re.search(r"(\d+) requests in", said)[1]), float(re.search(r"Requests/sec:\s+([\d.]+)", said)[1])
        failed = sum(map(int, re.findall(r"(?:responses: |connect |read |write |timeout )(\d+)", said)))
    else:
        found = re.search(r"(\d+) succeeded, (\d+) failed", said)
        count, failed = map(int, found.groups()) if found else (0, 0)
        failed += sum(map(int, re.findall(r"(\d+) [345]xx", said))) + ("Application protocol: h2" not in said)
        rate = float((re.search(r"([\d.]+) req/s", said) or [0, 0])[1])
    time.sleep(1.1)
    if failed or not count or log.read_bytes().count(b"\n") < 0.99 * count:
        sys.exit(f"{name}: failed requests, or not every request in the log\n{said}")
    return rate, max(seen)


def main():
    make_certificates()
    subprocess.run([os.environ.get("CC", "cc"), "-O2", "-o", F / "app", Path(__file__).resolve().with_name("app.c")], check=True)
    for core, address in (("4", "127.0.0.1"), ("5", "127.0.0.2")):
        start(core, [F / "app", APP, address])
    serve_api()
    (F / "load.lua").write_text(f'wrk.headers["Host"] = "{HOST}"\n')
    rest, rows = {}, []
    for name in o.only.split(","):
        d = F / name
        d.mkdir()
        (d / "access.log").touch()
        pids[name] = MAKE[name](d, d / "access.log", *PORTS[name])
        ready(name)
        time.sleep(2)
        rest[name] = round(memory(name), 1)
        print(f"{name:26}{rest[name]:7.1f} MB at rest", flush=True)
    for title in ("HTTP/1.1", "HTTP/2, encrypted"):
        names, runs = list(pids), {n: [] for n in pids}
        for i in range(o.rounds):
            for n in names[i % len(names):] + names[:i % len(names)]:
                runs[n].append(load(n, title))
        for n, r in runs.items():
            rates = [x[0] for x in r]
            middle = statistics.median(rates)
            rows.append({"load": title, "server": n, "rate": round(middle), "spread": round(100 * (max(rates) - min(rates)) / middle), "memory_mb": round(max(x[1] for x in r), 1)})
            print(f"{title:20}{n:26}{round(middle):9,}/s, spread {rows[-1]['spread']}%, {rows[-1]['memory_mb']} MB", flush=True)
    if o.out:
        text = lambda *a: re.search(r"\d+\.\d+\.\d+", (r := subprocess.run(a, capture_output=True, text=True, stdin=subprocess.DEVNULL)).stdout + r.stderr)[0]
        versions = {"bloodgate": text(o.bloodgate, "version"), "NGINX Ingress Controller": text("chroot", o.nginx_ingress, "/nginx-ingress", "-version"), "Traefik": text(o.traefik, "version")}
        Path(o.out).write_text(json.dumps({"date": time.strftime("%Y-%m-%d"), "versions": versions, "rounds": o.rounds, "seconds": o.seconds, "rest_mb": rest, "rows": rows}, indent=1) + "\n")


pids = {}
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
