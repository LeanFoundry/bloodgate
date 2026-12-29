# Benchmark

`run.py` starts bloodgate, nginx, lighttpd and Traefik on one core each, with the
same routes, headers, time limits and a JSON access log, and sends all of them
the same requests. The numbers on the [website](https://leanfoundry.github.io/bloodgate/)
come from `results.json`.

```sh
sudo bench/run.py --bloodgate build/bloodgate --out results.json
```

It needs Linux with 8 cores, Python 3.9 or newer, a C compiler, openssl, wrk and
the servers. `--nginx`, `--lighttpd`, `--traefik` and `--wrk` name programs that
are not in `PATH`, and `--only nginx,bloodgate` leaves servers out. A full run
takes about 6 minutes. Nothing else should run on the machine.

- A server that answers with an error, too few bytes or without a wanted header, or that does not log a request, ends the run.
- Each number is the median of 5 rounds of 2 seconds. `spread` is the distance between the slowest and the fastest round, in percent of it.
- Memory is the proportional set size of all processes of a server, at its highest.
- lighttpd has no word for ready-made gzip files. It keeps what it has compressed in its cache instead.
- Traefik serves no files, and lighttpd does not check the certificate of an application, so those numbers are missing.
