# clickhouse-postquantum

One-shot bash recipe: install **Altinity clickhouse-operator** + a **ClickHouseInstallation**
(`clickhouse/clickhouse-server:latest`) in namespace `postquantum` where **every connection
is post-quantum TLS only** — TLS 1.3 with `X25519MLKEM768` (ML-KEM-768 hybrid),
classical key exchange (X25519) and TLS 1.2 disabled.

## What it does

1. Creates namespace `postquantum` and installs clickhouse-operator `0.28.0`
   (from the official Altinity install template).
2. Generates an internal CA + ECDSA P-256 leaf certificate (SANs for all
   in-cluster service/pod DNS names) into Secret `pq-tls-certs`.
3. Mounts an `openssl.cnf` (`OPENSSL_CONF`) enforcing:
   - `MinProtocol = MaxProtocol = TLSv1.3`
   - `Groups = X25519MLKEM768` (profile B: PQ-only)
   - `Ciphersuites = TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256`
4. Repoints the operator's own management access to ClickHouse over
   **PQ-HTTPS** (`access.scheme=https`, port 8443, rootCA from `pq-tls-certs`).
5. Deploys the CHI: secure native TCP **9440** + HTTPS **8443**; plaintext
   9000/8123 closed by default; TLS-only headless replica service
   `chi-postquantum-cluster-0-0`.
6. Verifies end-to-end with `openssl s_client`: positive PQ negotiation,
   `key_share` trace (ML-KEM-768), and negative tests (classical-only client
   rejected, TLS 1.2 rejected).

## Usage

```bash
./postquantum-clickhouse.sh            # needs: kubectl, openssl >= 3.5 on host, python3
```

Then connect (host OpenSSL must support X25519MLKEM768, i.e. >= 3.5):

```bash
kubectl -n postquantum port-forward --address 127.0.0.1 pod/chi-postquantum-cluster-0-0-0 19440:9440
openssl s_client -connect 127.0.0.1:19440 -groups X25519MLKEM768 -tls1_3 -brief </dev/null
```

Client certs inside the pod use the bundled OpenSSL 3.0.2 (`clickhouse/clickhouse-server:latest`)
which cannot offer ML-KEM yet — test from the host.

## Environment overrides

| Variable | Default | Meaning |
|---|---|---|
| `NAMESPACE` | `postquantum` | target namespace |
| `OPERATOR_VERSION` | `0.28.0` | clickhouse-operator version |
| `CHI_NAME` / `CLUSTER_NAME` | `postquantum` / `cluster` | CHI and cluster names |
| `CH_IMAGE` | `clickhouse/clickhouse-server:latest` | server image |
| `TLS_GROUPS` | `X25519MLKEM768` | PQ-only; `X25519MLKEM768:X25519` = profile A (PQ-preferred) |
| `DISABLE_PLAINTEXT` | `1` | `0` keeps 9000/8123 open (operator PQ-HTTPS patch & TLS-only svc skipped) |
| `STORAGE_SIZE` | `10Gi` | PVC size |
| `FORCE_CERTS` | `0` | `1` regenerates CA/certs and restarts the statefulset |
| `SKIP_VERIFY` | `0` | `1` skips the s_client verification step |

## Caveats

- ClickHouse 26.x binds `tcp_port: 0`/`http_port: 0` to random ephemeral ports instead of
  fully disabling listeners; standard plaintext ports 9000/8123 stay closed.
- The default cluster-wide LB service (`clickhouse-postquantum`) keeps endpoints empty
  (its template references named ports absent when plaintext is off) — client traffic goes
  through the TLS-only replica service instead.
- Certificates use classical ECDSA signatures on purpose: TLS 1.3 ML-DSA signature
  algorithms are not yet widely supported by clients.

## References

- Altinity ClickHouse TLS docs, ClickHouse `secure` settings, OpenSSL 3.5 `Groups`
  configuration.
