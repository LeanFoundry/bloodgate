# Gate

A small, fast web server and reverse proxy for Linux, written in
[Blood](https://blood-lang.org). It serves files, passes requests on to
applications, and is one 5.5 MB program.

**Inspired by [jetgate](https://github.com/blackshrub/jetgate).** Gate
speaks jetgate's configuration language, and much of its code is translated from
jetgate's Rust. It is an independent project with fewer functions; see
[jetgate and Gate](#jetgate-and-gate).

[Website and benchmarks](https://leanfoundry.github.io/gate/)

> **Not for production yet.** Gate is new, and Blood itself is an early
> pre-alpha that asks people not to use it in production.

## Speed and memory

Static files, and an API behind the proxy. Every server ran with one worker on
one core, with the same routes, headers, limits and access log.

| | Gate 0.4.0 | nginx 1.28.3 | lighttpd 1.4.85 | Traefik 3.7.17 |
| --- | ---: | ---: | ---: | ---: |
| API, streams and files mixed | 10,853/s | 9,701/s | 7,547/s | |
| Style sheet, 53 KB, gzip file ready | 55,884/s | 37,388/s | 59,574/s | |
| API answer, 1 KB of JSON | 24,093/s | 17,029/s | 10,358/s | 6,401/s |
| Streamed answer, 256 at a time | 2,123/s | 2,206/s | 2,187/s | 1,993/s |
| Memory at rest | 5.4 MB | 11.2 MB | 5.6 MB | 88.3 MB |

AMD Ryzen 7 9700X, Linux 6.18 in WSL 2, 2026-12-30, the median of 5 rounds of
2 seconds, no failed requests. Traefik serves no files. The API has two
applications behind it. Gate prefers the less busy one by default, and nginx
takes turns; with `least_conn`, nginx answers 20,021/s. The
[website](https://leanfoundry.github.io/gate/#benchmarks) has all loads,
and [bench](bench/README.md) has the scripts.

## Install

You need Linux on x86-64 (Intel Haswell, AMD Zen or newer) with glibc 2.36 or
newer: Debian 12, Ubuntu 24.04 and later. Download
`gate_v0.5.0_linux_amd64.tar.gz` and `SHA256SUMS` from the
[latest release](https://github.com/LeanFoundry/gate/releases/latest), then:

```sh
sha256sum -c SHA256SUMS
tar -xzf gate_v0.5.0_linux_amd64.tar.gz
sudo install -m755 gate_v0.5.0_linux_amd64/gate /usr/local/bin/
```

### Coming from bloodgate

Until version 0.4.0, Gate was called bloodgate. What you have keeps working, so nothing has to move:

- Without `/etc/gate`, `/var/lib/gate` or `/run/gate`, the folder with the old name counts. So do `bloodgate.conf`, `BLOODGATE_STATE`
  and the user `bloodgate`.
- In a cluster, the Ingress class `bloodgate` and a GatewayClass with the controller `leanfoundry.github.io/bloodgate` still
  count. Do not run both programs in one cluster: both would write the status of the same Gateways.

Services and scripts that start `bloodgate` need a link. With it, a running bloodgate 0.4.0 hands over to Gate without a stop:

```sh
sudo ln -sfn gate /usr/local/bin/bloodgate
sudo gate restart
```

Only the names in `metrics` are different: `bloodgate_…` is now `gate_…`, so change your dashboards and alerts.

## Use

Save this as `site.conf`:

```
http://example.com {
    files /var/www/app
    ready-made on
    compress gzip brotli

    /api/* {
        app 127.0.0.1:3000
    }
}
```

`ready-made` sends `style.css.gz` or `style.css.br` if it lies next to `style.css`.

For HTTPS, say who issues the certificate, and leave out `http://`:

```
certificates letsencrypt me@example.com

example.com {
    files /var/www/app
}
```

The server orders the certificate, renews it in time, and sends visitors from HTTP to HTTPS. The name has to lead to this
server, and ports 80 and 443 have to be open. `zerossl`, `google` and the address of any ACME directory work too. To try it
out, use `letsencrypt-staging`: its limits are wide, and no browser trusts its certificates. `gate status` says what
went wrong with an order.

```sh
gate check site.conf                              # finds mistakes, and says what to write instead
gate explain http://example.com/api/users site.conf  # says what answers an address
gate site.conf                                    # serves it
gate reload site.conf                             # takes over a changed configuration
gate restart site.conf                            # has a newly installed version take over
gate status site.conf                             # says how the running server is
gate words                                        # lists every line of the language, with examples
gate help pause                                   # explains one command
```

## What it does

- Files: ranges, conditional requests, folder listings, ready-made and live gzip and Brotli.
- `replace` changes texts in files and in answers of applications. Files longer than 8 MB stay as they are.
- Reverse proxy: several addresses per application, retries, time limits, kept
  connections, WebSocket, streamed answers, HTTPS to the application.
- HTTP/2 for visitors, with priorities and WebSocket.
- gRPC to applications (`app grpc://` and `grpcs://`). Many calls share a connection, and faults have a status of gRPC.
- HTTPS for visitors: TLS 1.2 and 1.3, client certificates, session resumption, X25519MLKEM768.
- Certificates from Let's Encrypt and other ACME issuers, ordered and renewed by the server, or your own.
- Access: address lists, htpasswd logins, signed links, questions to a login
  service, limits for requests and connections.
- Groups of applications: the one with the fewest active requests is next, health checks, limits per application, queues,
  sticky sessions, and `gate apps`, `pause` and `resume` to take one out while visitors go on with the others.
- Kubernetes: a controller for Ingress and the Gateway API (Gateway, HTTPRoute, ReferenceGrant). It understands the annotations of
  ingress-nginx, F5 NGINX and Traefik, and can order certificates, which outlive the namespace they are for: see
  [kubernetes](kubernetes/README.md). On 2026-12-29 it passed the official conformance tests of Gateway API 1.7.1 for HTTP: all
  40 core tests, and the 14 for the optional features that it has.
- Operation: own access log formats, reload without dropping running requests
  or kept HTTP connections, graceful stop, and `metrics` for Prometheus: requests, times, applications,
  TLS and certificates, and what is active in all, in each worker and on each application.
- `restart` for a new version of the program: it takes over in the same process, so systemd and containers see no
  change, and counters, limits and sessions go on. First it has to show that it starts with the configuration. If not,
  the command says why, and the running server goes on.

## What is missing

- HTTP/3.
- Certificates for names with a star. They need an order through DNS, and Gate only knows the one through port 80.
- zstd for texts that are made smaller while they are sent. The server does not start with a line it cannot follow.
- A public container image. For Kubernetes you build it yourself, from [kubernetes/Dockerfile](kubernetes/Dockerfile).
- A reload or restart cannot hand connections with TLS to the new workers. With HTTP/1.1 they get 5 seconds for one more
  request, which the old configuration answers. With HTTP/2 they end after their running requests.
- Limits and logins are tested by the package tests, but nobody has audited the code.

## Build

You need clang 16 or newer, g++, cmake, ninja, git and curl.

```sh
git clone https://github.com/LeanFoundry/gate
cd gate
BLOOD_CC=clang-16 ./build.sh      # writes build/gate
build/blood/blood test
```

The script fetches the Blood 0.0.29 compiler and builds
[BoringSSL](https://boringssl.googlesource.com/boringssl). `BLOOD_CC` names your clang.

## jetgate and Gate

jetgate came first and does far more: HTTP/3, a cache, a web application firewall, FastCGI and clusters. If you need
those, use [jetgate](https://jetgate.io).

Gate takes over its configuration language, its way to explain mistakes and
many of its parsers. The server around them is a new design: one process per
worker, restarted by a keeper that holds the listening sockets. The code was
translated from jetgate as of 2026-12-28, when it was under the Apache License
2.0. Later versions of jetgate have another license, and nothing here comes from
them.

## License

[Apache License 2.0](LICENSE). [NOTICE](NOTICE) names what comes from jetgate.
