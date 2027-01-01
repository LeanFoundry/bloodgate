# Benchmark

`run.py` starts bloodgate, nginx, lighttpd and Traefik on one core each, with the
same routes, headers, time limits and a JSON access log, and sends all of them
the same requests. The numbers on the [website](https://leanfoundry.github.io/bloodgate/)
come from `results.json`, `results-http2.json` and `results-ingress.json`.

```sh
sudo bench/run.py --bloodgate build/bloodgate --out results.json
```

It needs Linux with 8 cores, Python 3.9 or newer, a C compiler, openssl, wrk and
the servers. `--nginx`, `--lighttpd`, `--traefik` and `--wrk` name programs that
are not in `PATH`, `--only nginx,bloodgate` leaves servers out, and
`--loads "API;mix"` picks loads. A full run
takes about 6 minutes. Nothing else should run on the machine.

```sh
sudo bench/run.py --http2 --bloodgate build/bloodgate --out results-http2.json
```

This measures HTTP/2 and gRPC with TLS 1.3, without an access log: 64 connections
with 10 requests at a time each. It needs h2load and Go instead of wrk and
lighttpd. `results-http2.json` holds a run with `--rounds 11`.

```sh
id=$(docker create nginx/nginx-ingress:5.8.2)
mkdir nginx-ingress && docker export $id | sudo tar -x -C nginx-ingress
sudo bench/ingress.py --bloodgate build/bloodgate --nginx-ingress nginx-ingress --out results-ingress.json
```

This compares bloodgate with F5's NGINX Ingress Controller and Traefik as ingress
controllers, over HTTP/1.1 and HTTP/2, in about 2 minutes. A small Kubernetes API
inside the script gives all of them the same Ingress, so it needs no cluster.
All processes of a controller count, also those that follow the cluster. NGINX
gets one worker, HTTP/2, open connections to the application and no redirect to
HTTPS, which are not its defaults.

- A server that answers with an error, too few bytes or without a wanted header, or that does not log a request, ends the run.
- Each number is the median of 5 rounds of 2 seconds. The style sheet that is not compressed got 15, because its rounds differ the most. `spread` is the distance between the slowest and the fastest round, in percent of it.
- Memory is the proportional set size of all processes of a server, at its highest.
- lighttpd has no word for ready-made gzip files. It keeps what it has compressed in its cache instead.
- Traefik serves no files, and lighttpd does not check the certificate of an application, so those numbers are missing.
