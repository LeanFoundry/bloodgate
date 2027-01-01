# bloodgate in Kubernetes

| File | What it is for |
| --- | --- |
| [Dockerfile](Dockerfile) | The image. There is no public one yet, so build it first |
| [bloodgate.yaml](bloodgate.yaml) | The server, with a controller for Ingress and the Gateway API beside it |
| [gateway-class.yaml](gateway-class.yaml) | The class for Gateways |
| [certificates.yaml](certificates.yaml) | Orders certificates and keeps them. Optional |

The [website](https://leanfoundry.github.io/bloodgate/#deploy) goes through the steps.

## An Ingress

```yaml
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: shop
  namespace: shop
  annotations:
    leanfoundry.github.io/https-redirect: "true"
    leanfoundry.github.io/upload: 20m
spec:
  ingressClassName: bloodgate
  tls: [{hosts: [shop.example.com]}]
  rules:
    - host: shop.example.com
      http:
        paths:
          - path: /
            pathType: Prefix
            backend: {service: {name: frontend, port: {number: 80}}}
```

`tls` names no Secret here. With [certificates.yaml](#certificates) the host gets an ordered certificate. Without it, name a Secret of your own.

## Certificates

`bloodgate certificates` orders certificates from Let's Encrypt or another ACME issuer, renews them, and keeps each as a Secret in
the namespace `blood-certs`. Every server finds them there.

1. Apply [certificates.yaml](certificates.yaml), with your image.
2. In [bloodgate.yaml](bloodgate.yaml), add `--certificates, blood-certs` to `args` of both containers with `ingress`.

| Who asks | How |
| --- | --- |
| Ingress | A host under `tls` whose Secret is not there, or without `secretName` |
| HTTPS listener of a Gateway | `tls: {options: {leanfoundry.github.io/certificate: order}}`, and no `certificateRefs`. The Gateway also needs a listener with HTTP at port 80 |

- **They outlive the application.** Delete a namespace and create it again: its hosts have the same certificates at once, and nothing
  is ordered. Nobody deletes a certificate by itself. One that no host wants any more is no longer renewed.
- **Keys stay in one place.** Only `bloodgate certificates` may write Secrets, and only in `blood-certs`. Applications do not see them.
- **Your own come first.** An existing Secret is used as it is, and an Ingress with an annotation of cert-manager is left to that.
- The issuer asks at port 80 of the host, so its name has to lead to this cluster. Names with a star cannot be ordered.
- Back up the namespace `blood-certs` if you move to another cluster.

## Annotations of an Ingress

bloodgate reads four kinds, so an Ingress for another controller often needs only another `ingressClassName`:

| Start of the name | Whose |
| --- | --- |
| `leanfoundry.github.io/` | bloodgate. These win over the others |
| `nginx.ingress.kubernetes.io/` | [ingress-nginx](https://github.com/kubernetes/ingress-nginx) of the Kubernetes project, retired in March 2026 |
| `nginx.org/`, `nginx.com/` | [NGINX Ingress Controller](https://github.com/nginx/kubernetes-ingress) by F5 |
| `traefik.ingress.kubernetes.io/` | [Traefik](https://doc.traefik.io/traefik/), at an Ingress and at a service |

An annotation that is not supported is named in the log of the controller. If it may be about who gets in, such as a snippet, a
middleware or a policy, its paths answer 503 until it is gone: better closed than open by mistake.

Values are those of the lines that `bloodgate words` explains.

| `leanfoundry.github.io/…` | Example | What it does |
| --- | --- | --- |
| `https-redirect`, `https-redirect-code` | `"true"`, `"301"` | Sends visitors to HTTPS if the host has a certificate; `always` does so in any case |
| `schemes` | `https` | Answers only HTTP or only HTTPS |
| `redirect` | `301 https://example.com{uri}` | Sends visitors elsewhere |
| `app-root` | `/shop` | Sends visitors of `/` there |
| `www` | `"true"` | Sends `www.example.com` to `example.com`, or the other way round |
| `aliases` | `a.example.com, b.example.com` | More hosts for the same paths |
| `rewrite` | `/` | Puts this in place of the path of the rule |
| `rewrite-whole` | `/index.php` | Puts this in place of the whole path |
| `path-regex` | `"true"`, `any-case`, `exact` | Reads the paths as regular expressions, or only as the whole path |
| `upload` | `20m`, `unlimited` | The largest body of a request |
| `timeout-connect`, `timeout-answer`, `timeout-send` | `60s` | How long an application may take |
| `app-protocol` | `https`, `grpc`, `grpcs` | How the application is asked |
| `app-certificate` | `checked`, `any` | Whether the certificate of the application has to be right |
| `app-host` | `internal.example.com` | The host that the application sees |
| `app-headers`, `headers` | `X-From: gate` | Headers for the application and for the visitor, one in each line |
| `hide` | `Server, X-Powered-By` | Headers of the application that visitors do not get |
| `cors`, `cors-methods`, `cors-headers`, `cors-expose`, `cors-credentials`, `cors-max-age` | `https://app.example.com` | Lets pages of other sites use the answers |
| `allow`, `deny` | `10.0.0.0/8, 192.0.2.7` | Who gets in, by address |
| `login`, `login-title`, `login-map` | `shop-users` | Names and passwords from a [Secret](#secrets-with-passwords) |
| `ask`, `ask-pass`, `login-page` | `http://auth.sso.svc.cluster.local/verify` | Asks a login service first, and passes on headers of its answer |
| `need` | `any` | One of the rules above is enough; `all` is usual |
| `limit-requests`, `limit-connections`, `limit-status` | `10/s burst 20` | How much one visitor may ask for |
| `speed` | `500KB after 1MB` | How fast an answer is sent |
| `sticky` | `shop-server 1h` | A visitor stays with the pod that answered first |
| `pick` | `turns`, `random`, `by {client}` | Which pod is next. Usually the least busy one |
| `member` | `limit 100 slow-start 30s` | Settings for each pod |
| `buffer-requests`, `buffer-answers` | `off` | Passes on each part as it comes |
| `canary`, `canary-weight`, `canary-weight-total` | `"true"`, `"10"` | This Ingress gets a share of the visitors of another one with the same host and path |
| `canary-header`, `canary-header-value`, `canary-cookie` | `X-Canary` | This Ingress gets the visitors with this header or cookie |

### Secrets with passwords

The Secret lies in the namespace of the Ingress and has the label `leanfoundry.github.io/login=true`. Without the label bloodgate
does not read it, and the path answers 503. It has the lines of a htpasswd file under `auth` or `htpasswd`. With `login-map: "true"`,
each name is a key of its own.

### Services of the type ExternalName

They count only with `--external-names` at `bloodgate ingress`: whoever may create such a service can then have the server ask any
address that it reaches.

## Not there yet

- Of the Gateway API: HTTPS and gRPC to applications, rewrites, timeouts, mirrors and CORS in a route, changes to response headers, services of
  the type ExternalName, and routes other than HTTPRoute. A route that asks for one of these says so in its status.
- Connections with TCP or UDP that are not HTTP.
- Snippets of nginx configuration, and middlewares of Traefik.
- `blood-certs` for other controllers, such as Traefik and NGINX. This is planned.
