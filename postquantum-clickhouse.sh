#!/usr/bin/env bash
#===============================================================================
# postquantum-clickhouse.sh
#
# One-shot recipe: installs Altinity clickhouse-operator and deploys a
# ClickHouseInstallation (CHI) whose TLS connections are post-quantum ONLY:
#
#   * TLS 1.3 only (TLS 1.2 and below disabled)
#   * Key exchange: X25519MLKEM768 - hybrid post-quantum (X25519 + ML-KEM-768)
#   * Certificate signatures stay classical (ECDSA P-256): PQ protects the key
#     exchange; ClickHouse clients cannot validate ML-DSA signatures yet.
#
# How it works:
#   1. Creates the namespace and installs clickhouse-operator there (CRDs +
#      RBAC + Deployment). The operator watches its own namespace by default.
#   2. Generates an internal CA + ECDSA P-256 server certificate with SANs
#      covering the in-cluster DNS names (reuses the Secret on re-runs).
#   3. Deploys openssl-pq.cnf (OpenSSL 3.5 policy: MinProtocol=MaxProtocol=
#      TLSv1.3, Groups=X25519MLKEM768) as a ConfigMap, wired through the
#      OPENSSL_CONF env var of the clickhouse container. ClickHouse/Poco has
#      no TLS-groups setting, so the PQ policy must come from the OpenSSL
#      config. NOTE: the server image must link OpenSSL >= 3.5 statically
#      (ClickHouse 26.x ships 3.5.8; older builds silently ignore the group).
#   4. Deploys the CHI on clickhouse/clickhouse-server:latest with secure
#      native TCP 9440 + HTTPS 8443. Plaintext ports (9000/8123) are closed
#      by default so every connection goes through PQ-TLS
#      (DISABLE_PLAINTEXT=0 to keep them). With plaintext closed the operator
#      itself talks PQ-HTTPS to the servers (access.scheme=https, port 8443,
#      rootCA from pq-tls-certs) and the per-replica Service is rendered from
#      a TLS-only template (the default one would emit invalid port 0 entries).
#   5. Verifies from the host: positive test (X25519MLKEM768 negotiated on
#      both ports), negative tests (classical-only client rejected under
#      profile B, TLS 1.2 rejected), optional curl /ping over PQ-TLS.
#
# Requirements:
#   - kubectl pointed at the target cluster (rights: CRDs + cluster RBAC)
#   - curl, openssl on the host (cert generation works with any modern openssl)
#   - host openssl >= 3.5 for the PQ verification steps (skipped otherwise)
#
# Usage:
#   ./postquantum-clickhouse.sh
#
# Environment overrides:
#   NAMESPACE           namespace for operator + CHI        (postquantum)
#   OPERATOR_VERSION    clickhouse-operator version         (0.28.0)
#   CH_IMAGE            ClickHouse server image             (clickhouse/clickhouse-server:latest)
#   CHI_NAME            ClickHouseInstallation name         (postquantum)
#   CLUSTER_NAME        cluster name inside the CHI         (cluster)
#   TLS_GROUPS          "X25519MLKEM768"       = profile B, PQ required
#                       "X25519MLKEM768:X25519" = profile A, classical fallback
#                                                (X25519MLKEM768)
#   DISABLE_PLAINTEXT   1 = close tcp 9000 / http 8123      (1)
#   STORAGE_SIZE        data PVC size                       (10Gi)
#   FORCE_CERTS         1 = regenerate CA/leaf if secret exists, restart pods (0)
#   SKIP_VERIFY         1 = skip TLS negotiation checks     (0)
#===============================================================================
set -euo pipefail

NAMESPACE="${NAMESPACE:-postquantum}"
OPERATOR_VERSION="${OPERATOR_VERSION:-0.28.0}"
OPERATOR_IMAGE="${OPERATOR_IMAGE:-altinity/clickhouse-operator:${OPERATOR_VERSION}}"
METRICS_EXPORTER_IMAGE="${METRICS_EXPORTER_IMAGE:-altinity/metrics-exporter:${OPERATOR_VERSION}}"
IMAGE_PULL_POLICY="${IMAGE_PULL_POLICY:-IfNotPresent}"
CH_IMAGE="${CH_IMAGE:-clickhouse/clickhouse-server:latest}"
CHI_NAME="${CHI_NAME:-postquantum}"
CLUSTER_NAME="${CLUSTER_NAME:-cluster}"
TLS_GROUPS="${TLS_GROUPS:-X25519MLKEM768}"
DISABLE_PLAINTEXT="${DISABLE_PLAINTEXT:-1}"
STORAGE_SIZE="${STORAGE_SIZE:-10Gi}"
FORCE_CERTS="${FORCE_CERTS:-0}"
SKIP_VERIFY="${SKIP_VERIFY:-0}"

REPLICA_SERVICE="chi-${CHI_NAME}-${CLUSTER_NAME}-0-0"   # headless svc / sts (shard 0, replica 0)
POD_NAME="${REPLICA_SERVICE}-0"                          # first pod of that statefulset
STATEFULSET="${REPLICA_SERVICE}"

log()  { printf '\n==> %s\n' "$*"; }
warn() { printf 'WARNING: %s\n' "$*" >&2; }
die()  { printf '\nERROR: %s\n' "$*" >&2; exit 1; }

command -v kubectl >/dev/null 2>&1 || die "kubectl not found"
command -v curl    >/dev/null 2>&1 || die "curl not found"
command -v openssl >/dev/null 2>&1 || die "openssl not found"
kubectl cluster-info >/dev/null 2>&1 || die "cannot reach the cluster (kubectl context?)"

WORKDIR="$(mktemp -d)"
trap 'rm -rf "$WORKDIR"' EXIT

#-------------------------------------------------------------------------------
log "1/6 Namespace '${NAMESPACE}'"
#-------------------------------------------------------------------------------
kubectl get namespace "$NAMESPACE" >/dev/null 2>&1 || kubectl create namespace "$NAMESPACE"

#-------------------------------------------------------------------------------
log "2/6 Install clickhouse-operator ${OPERATOR_VERSION} into '${NAMESPACE}'"
#-------------------------------------------------------------------------------
OPERATOR_TEMPLATE_URL="https://raw.githubusercontent.com/Altinity/clickhouse-operator/${OPERATOR_VERSION}/deploy/operator/clickhouse-operator-install-template.yaml"
curl -fsSL "$OPERATOR_TEMPLATE_URL" -o "$WORKDIR/operator-template.yaml"

# Fill the template placeholders (no envsubst/gettext dependency).
sed \
  -e "s|\${OPERATOR_NAMESPACE}|${NAMESPACE}|g" \
  -e "s|\${OPERATOR_IMAGE}|${OPERATOR_IMAGE}|g" \
  -e "s|\${METRICS_EXPORTER_IMAGE}|${METRICS_EXPORTER_IMAGE}|g" \
  -e "s|\${OPERATOR_IMAGE_PULL_POLICY}|${IMAGE_PULL_POLICY}|g" \
  -e "s|\${METRICS_EXPORTER_IMAGE_PULL_POLICY}|${IMAGE_PULL_POLICY}|g" \
  "$WORKDIR/operator-template.yaml" > "$WORKDIR/operator.yaml"

if grep -qE '[$][{](OPERATOR_NAMESPACE|OPERATOR_IMAGE|METRICS_EXPORTER_IMAGE|OPERATOR_IMAGE_PULL_POLICY|METRICS_EXPORTER_IMAGE_PULL_POLICY)[}]' "$WORKDIR/operator.yaml"; then
  die "operator template still contains unsubstituted placeholders"
fi

# Idempotent: re-applying CRDs/RBAC/Deployment is a no-op when unchanged.
kubectl apply -f "$WORKDIR/operator.yaml"
kubectl -n "$NAMESPACE" rollout status deployment/clickhouse-operator --timeout=300s

#-------------------------------------------------------------------------------
log "3/6 Certificates (internal CA + ECDSA P-256 leaf)"
#-------------------------------------------------------------------------------
CERTDIR="$WORKDIR/certs"
mkdir -p "$CERTDIR"

if kubectl -n "$NAMESPACE" get secret pq-tls-certs >/dev/null 2>&1 && [ "$FORCE_CERTS" != "1" ]; then
  log "Reusing existing secret 'pq-tls-certs' (FORCE_CERTS=1 to regenerate)"
  kubectl -n "$NAMESPACE" get secret pq-tls-certs -o jsonpath='{.data.ca\.crt}'     | openssl base64 -d -A > "$CERTDIR/ca.crt"
  kubectl -n "$NAMESPACE" get secret pq-tls-certs -o jsonpath='{.data.server\.crt}' | openssl base64 -d -A > "$CERTDIR/server.crt"
else
  # SANs must cover every name clients use. Wildcards match a single label,
  # so per-replica pod FQDNs (two labels deep) get their own wildcard entry.
  SAN="DNS:localhost,IP:127.0.0.1"
  SAN="$SAN,DNS:*.${NAMESPACE}.svc.cluster.local,DNS:*.${NAMESPACE}.svc,DNS:*.${NAMESPACE}"
  SAN="$SAN,DNS:${REPLICA_SERVICE}.${NAMESPACE}.svc.cluster.local"
  SAN="$SAN,DNS:*.${REPLICA_SERVICE}.${NAMESPACE}.svc.cluster.local"
  SAN="$SAN,DNS:clickhouse-${CHI_NAME}.${NAMESPACE}.svc.cluster.local"
  SAN="$SAN,DNS:clickhouse-${CHI_NAME}-${CLUSTER_NAME}.${NAMESPACE}.svc.cluster.local"

  # CA
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -days 3650 -keyout "$CERTDIR/ca.key" -out "$CERTDIR/ca.crt" \
    -subj "/CN=ClickHouse PostQuantum Internal CA" 2>/dev/null

  # Leaf
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -keyout "$CERTDIR/server.key" -out "$CERTDIR/server.csr" \
    -subj "/CN=pq-clickhouse" 2>/dev/null
  printf 'subjectAltName=%s\nextendedKeyUsage=serverAuth\n' "$SAN" > "$CERTDIR/san.cnf"
  openssl x509 -req -in "$CERTDIR/server.csr" -CA "$CERTDIR/ca.crt" -CAkey "$CERTDIR/ca.key" \
    -CAcreateserial -days 825 -out "$CERTDIR/server.crt" -extfile "$CERTDIR/san.cnf" 2>/dev/null

  openssl verify -CAfile "$CERTDIR/ca.crt" "$CERTDIR/server.crt" >/dev/null \
    || die "generated leaf certificate does not verify against the CA"

  kubectl -n "$NAMESPACE" create secret generic pq-tls-certs \
    --from-file=ca.crt="$CERTDIR/ca.crt" \
    --from-file=server.crt="$CERTDIR/server.crt" \
    --from-file=server.key="$CERTDIR/server.key" \
    --dry-run=client -o yaml | kubectl apply -f -
  log "CA private key stays in this run's temp dir only (deleted on exit)"

  if [ "$FORCE_CERTS" = "1" ]; then
    # Secrets propagate to running pods, but ClickHouse loads certs at startup
    log "FORCE_CERTS=1: restarting statefulset to load the fresh certificate"
    kubectl -n "$NAMESPACE" rollout restart "statefulset/$STATEFULSET" 2>/dev/null || true
  fi
fi

#-------------------------------------------------------------------------------
log "4/6 openssl-pq.cnf ConfigMap (Groups = ${TLS_GROUPS}, TLS 1.3 only)"
#-------------------------------------------------------------------------------
cat > "$CERTDIR/openssl-pq.cnf" <<EOF
# Post-quantum TLS policy for clickhouse-server (OpenSSL >= 3.5).
# Loaded via OPENSSL_CONF - replaces the system openssl.cnf for this process.
openssl_conf = openssl_init

[openssl_init]
ssl_conf = ssl_sect

[ssl_sect]
system_default = system_default_sect

[system_default_sect]
# TLS 1.3 only: ML-KEM groups do not exist in TLS 1.2
MinProtocol = TLSv1.3
MaxProtocol = TLSv1.3

# Profile B (PQ required): X25519MLKEM768 only.
# Profile A (PQ preferred, classical fallback): X25519MLKEM768:X25519
Groups = ${TLS_GROUPS}

# TLS 1.3 cipher suites (drops AES-128-GCM)
Ciphersuites = TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256
EOF

# Best-effort parse check with the host openssl (informational, 3.5+ only).
if OPENSSL_CONF="$CERTDIR/openssl-pq.cnf" openssl list -tls-groups >/dev/null 2>&1; then
  log "openssl-pq.cnf parses OK on the host openssl"
fi

kubectl -n "$NAMESPACE" create configmap pq-openssl-conf \
  --from-file=openssl-pq.cnf="$CERTDIR/openssl-pq.cnf" \
  --dry-run=client -o yaml | kubectl apply -f -

if [ "$DISABLE_PLAINTEXT" = "1" ]; then
  # Operator -> ClickHouse management queries (version, liveness, metrics)
  # must also travel over PQ-TLS: force HTTPS on 8443 and give the operator
  # our CA. Credentials: the operator-generated 'clickhouse_operator' user
  # (its password lives in Secret 'clickhouse-operator', picked up by default).
  log "Operator -> ClickHouse access: PQ-HTTPS (scheme=https, port 8443, rootCA pq-tls-certs)"
  kubectl -n "$NAMESPACE" get configmap etc-clickhouse-operator-files -o json > "$WORKDIR/choc.json"
  python3 - "$WORKDIR/choc.json" <<'PYEOF'
import json, sys
path = sys.argv[1]
d = json.load(open(path))
cfg = d["data"]["config.yaml"]
new = (cfg
  .replace('scheme: "Auto"', 'scheme: "https"')
  .replace('port: 8123', 'port: 8443')
  .replace('rootCASecretRef:\n      name: ""\n      key: ""',
           'rootCASecretRef:\n      name: "pq-tls-certs"\n      key: "ca.crt"'))
if new == cfg and 'scheme: "https"' not in cfg:
    sys.exit("CHOC config.yaml: expected access patterns not found - upstream template changed?")
d["data"]["config.yaml"] = new
for k in ("resourceVersion", "creationTimestamp", "uid", "managedFields"):
    d["metadata"].pop(k, None)
json.dump(d, open(path, "w"))
PYEOF
  kubectl apply -f "$WORKDIR/choc.json"
  kubectl -n "$NAMESPACE" rollout restart deployment/clickhouse-operator
  kubectl -n "$NAMESPACE" rollout status deployment/clickhouse-operator --timeout=300s
fi

#-------------------------------------------------------------------------------
log "5/6 ClickHouseInstallation '${CHI_NAME}' on ${CH_IMAGE}"
#-------------------------------------------------------------------------------
PLAINTEXT_SETTINGS=""
if [ "$DISABLE_PLAINTEXT" = "1" ]; then
  PLAINTEXT_SETTINGS="      # close the standard plaintext ports (9000/8123): client connections go
      # through PQ-TLS. Quirk: ClickHouse 26.x binds port 0 to a random
      # ephemeral port instead of fully disabling the listener.
      tcp_port: 0
      http_port: 0"
fi

# With tcp_port/http_port closed, the operator's default per-replica Service
# renders invalid 'port: 0' entries and its creation fails forever (CHI stays
# InProgress, pod never gets ready=yes). Define an explicit TLS-only Service
# template and link it via defaults.templates.replicaServiceTemplate.
SVC_TMPL_BLOCK=""
REPLICA_SVC_LINK=""
if [ "$DISABLE_PLAINTEXT" = "1" ]; then
  SVC_TMPL_BLOCK='    serviceTemplates:
      - name: pq-tls-svc
        spec:
          clusterIP: "None"
          publishNotReadyAddresses: true
          ports:
            - name: secureclient
              port: 9440
              targetPort: secureclient
            - name: https
              port: 8443
              targetPort: https
            - name: interserver
              port: 9009
              targetPort: interserver'
  REPLICA_SVC_LINK="      replicaServiceTemplate: pq-tls-svc"
fi

cat <<EOF | kubectl apply -f -
apiVersion: clickhouse.altinity.com/v1
kind: ClickHouseInstallation
metadata:
  name: ${CHI_NAME}
  namespace: ${NAMESPACE}
  labels:
    app.kubernetes.io/name: clickhouse
    security.postquantum: pq-tls
spec:
  defaults:
    templates:
      podTemplate: pq-pod
      dataVolumeClaimTemplate: pq-data
${REPLICA_SVC_LINK}
  configuration:
    clusters:
      - name: ${CLUSTER_NAME}
        secure: "yes"
        layout:
          shardsCount: 1
          replicasCount: 1
    settings:
      # Secure native TCP (clickhouse-client --secure) and HTTPS (/ping, Prometheus)
      tcp_port_secure: 9440
      https_port: 8443
${PLAINTEXT_SETTINGS}
    files:
      # TLS drop-in merged over the operator-generated config (config.d/).
      # Traps from the PQ guide:
      #   - "tlsv1_3" in disableProtocols is a NO-OP in the Poco parser:
      #     TLS 1.3 is enforced by disabling 1.2 and everything below.
      #   - do NOT set requireTLSv1_2 (it overrides disableProtocols)
      #   - do NOT set ecdhCurve (legacy TLS<=1.2 ECDH; the PQ policy comes
      #     from openssl-pq.cnf via OPENSSL_CONF, not from ClickHouse)
      tls-pq.xml: |
        <yandex>
          <openSSL>
            <server>
              <certificateFile>/etc/clickhouse-server/certs/server.crt</certificateFile>
              <privateKeyFile>/etc/clickhouse-server/certs/server.key</privateKeyFile>
              <caConfig>/etc/clickhouse-server/certs/ca.crt</caConfig>
              <loadDefaultCAFile>true</loadDefaultCAFile>
              <verificationMode>relaxed</verificationMode>
              <verificationDepth>9</verificationDepth>
              <cacheSessions>true</cacheSessions>
              <disableProtocols>sslv2,sslv3,tlsv1,tlsv1_1,tlsv1_2</disableProtocols>
              <cipherSuites>TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256</cipherSuites>
              <preferServerCiphers>true</preferServerCiphers>
            </server>
            <client>
              <caConfig>/etc/clickhouse-server/certs/ca.crt</caConfig>
              <loadDefaultCAFile>true</loadDefaultCAFile>
              <verificationMode>relaxed</verificationMode>
              <disableProtocols>sslv2,sslv3,tlsv1,tlsv1_1,tlsv1_2</disableProtocols>
              <cipherSuites>TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256</cipherSuites>
            </client>
          </openSSL>
        </yandex>
  templates:
    podTemplates:
      - name: pq-pod
        spec:
          containers:
            - name: clickhouse
              image: ${CH_IMAGE}
              env:
                # OpenSSL reads its policy from here instead of the system
                # config. Process env only - SYSTEM RELOAD CONFIG does not
                # re-read it.
                - name: OPENSSL_CONF
                  value: /etc/clickhouse-server/pq/openssl-pq.cnf
              volumeMounts:
                - name: pq-openssl-conf
                  mountPath: /etc/clickhouse-server/pq
                  readOnly: true
                - name: pq-tls-certs
                  mountPath: /etc/clickhouse-server/certs
                  readOnly: true
              # The operator injects default liveness/readiness probes on the
              # named port "http" (/ping). With http_port: 0 that port does not
              # exist and the probes fail with 'strconv.Atoi: parsing "http"',
              # so the pod never becomes Ready. Point the probes at the HTTPS
              # port instead (kubelet probe requests do not verify certs).
              livenessProbe:
                httpGet:
                  path: /ping
                  port: https
                  scheme: HTTPS
                initialDelaySeconds: 60
                periodSeconds: 10
                timeoutSeconds: 3
                failureThreshold: 6
              readinessProbe:
                httpGet:
                  path: /ping
                  port: https
                  scheme: HTTPS
                initialDelaySeconds: 10
                periodSeconds: 5
                timeoutSeconds: 3
                failureThreshold: 3
          volumes:
            - name: pq-openssl-conf
              configMap:
                name: pq-openssl-conf
            - name: pq-tls-certs
              secret:
                secretName: pq-tls-certs
    volumeClaimTemplates:
      - name: pq-data
        spec:
          accessModes: ["ReadWriteOnce"]
          resources:
            requests:
              storage: ${STORAGE_SIZE}
${SVC_TMPL_BLOCK}
EOF

log "Waiting for pod ${POD_NAME} to become Ready ..."
READY=""
for _ in $(seq 1 90); do
  if kubectl -n "$NAMESPACE" get pod "$POD_NAME" >/dev/null 2>&1; then
    if kubectl -n "$NAMESPACE" wait --for=condition=Ready "pod/$POD_NAME" --timeout=10s >/dev/null 2>&1; then
      READY=1; break
    fi
  fi
  sleep 5
done
if [ -z "$READY" ]; then
  kubectl -n "$NAMESPACE" describe pod "$POD_NAME" 2>/dev/null | tail -30 || true
  die "pod $POD_NAME did not become Ready in time"
fi
kubectl -n "$NAMESPACE" get pod "$POD_NAME" -o wide

#-------------------------------------------------------------------------------
log "6/6 Verify post-quantum TLS negotiation"
#-------------------------------------------------------------------------------
if [ "$SKIP_VERIFY" = "1" ]; then
  warn "SKIP_VERIFY=1 - verification skipped"
elif ! openssl list -tls-groups 2>/dev/null | grep -qi 'X25519MLKEM768'; then
  warn "host openssl is too old for X25519MLKEM768 (need >= 3.5) - verification skipped."
  warn "Verify from any OpenSSL 3.5+ host instead:"
  warn "  kubectl -n $NAMESPACE port-forward --address 127.0.0.1 pod/$POD_NAME 19440:9440"
  warn "  openssl s_client -connect 127.0.0.1:19440 -groups X25519MLKEM768 -tls1_3 -brief"
else
  PF_LOG="$WORKDIR/port-forward.log"
  kubectl -n "$NAMESPACE" port-forward --address 127.0.0.1 "pod/$POD_NAME" \
    19440:9440 18443:8443 >"$PF_LOG" 2>&1 &
  PF_PID=$!
  trap 'kill "$PF_PID" 2>/dev/null || true; rm -rf "$WORKDIR"' EXIT
  sleep 4

  # --- positive: PQ group must be negotiated on 9440 -------------------------
  # "Can't use SSL_get_servername" and EOF after the handshake on 9440 are
  # NORMAL: s_client speaks TLS only, ClickHouse then waits for a native-
  # protocol Hello that never arrives.
  OUT="$(openssl s_client -connect 127.0.0.1:19440 -groups X25519MLKEM768 -tls1_3 -brief </dev/null 2>&1 || true)"
  echo "$OUT" | grep -E 'Protocol version|Ciphersuite|Negotiated' || true
  echo "$OUT" | grep -q 'Negotiated TLS1.3 group: X25519MLKEM768' \
    || die "X25519MLKEM768 was NOT negotiated on port 9440"
  log "PASS: native TCP 9440 negotiates X25519MLKEM768 (TLS 1.3)"

  # --- proof on the wire: ~1.2 KB ML-KEM-768 encapsulation key ---------------
  openssl s_client -connect 127.0.0.1:19440 -groups X25519MLKEM768 -trace </dev/null 2>&1 \
    | grep -m1 -A1 'extension_type=key_share' || true

  # --- negative 1: classical-only client must be rejected (profile B) --------
  if [ "$TLS_GROUPS" = "X25519MLKEM768" ]; then
    if openssl s_client -connect 127.0.0.1:19440 -groups X25519 -tls1_3 -brief </dev/null >/dev/null 2>&1; then
      die "classical-only client (X25519) was NOT rejected!"
    fi
    log "PASS: classical-only client rejected (handshake failure)"
  fi

  # --- negative 2: TLS 1.2 must be rejected -----------------------------------
  if openssl s_client -connect 127.0.0.1:19440 -tls1_2 -brief </dev/null >/dev/null 2>&1; then
    die "TLS 1.2 was NOT rejected!"
  fi
  log "PASS: TLS 1.2 rejected (protocol version alert)"

  # --- HTTPS 8443 --------------------------------------------------------------
  OUT="$(openssl s_client -connect 127.0.0.1:18443 -groups X25519MLKEM768 -tls1_3 -brief </dev/null 2>&1 || true)"
  echo "$OUT" | grep -q 'Negotiated TLS1.3 group: X25519MLKEM768' \
    || die "X25519MLKEM768 was NOT negotiated on HTTPS port 8443"
  log "PASS: HTTPS 8443 negotiates X25519MLKEM768 (TLS 1.3)"

  # --- optional: real HTTP over PQ-TLS (host curl needs ML-KEM support) --------
  PING="$(curl -s --tlsv1.3 --curves X25519MLKEM768 --cacert "$CERTDIR/ca.crt" "https://127.0.0.1:18443/ping" 2>/dev/null || true)"
  if [ "$PING" = "Ok." ]; then
    log "PASS: GET https://127.0.0.1:18443/ping -> Ok. over X25519MLKEM768"
  else
    warn "host curl could not complete PQ-TLS (likely no ML-KEM support) - the s_client checks above are authoritative"
  fi

  kill "$PF_PID" 2>/dev/null || true
fi

PLAINTEXT_NOTE=""
if [ "$DISABLE_PLAINTEXT" = "1" ]; then
  PLAINTEXT_NOTE="  plaintext:   9000/8123 closed (tcp_port/http_port=0; note: 26.x binds 0 to random ephemeral ports)"
fi
OPS_NOTE=""
if [ "$DISABLE_PLAINTEXT" = "1" ]; then
  OPS_NOTE="  operator->CH:  https 8443 over PQ-TLS (rootCA pq-tls-certs); replica svc ${REPLICA_SERVICE} (headless, TLS-only ports)"
fi

cat <<EOF

===============================================================================
DONE. Post-quantum ClickHouse is running in namespace '${NAMESPACE}'.

  pod:         ${POD_NAME}  (image: ${CH_IMAGE})
  secure TCP:  9440    HTTPS: 8443    TLS groups: ${TLS_GROUPS} (TLS 1.3 only)
${PLAINTEXT_NOTE}
${OPS_NOTE}
Try it (host needs OpenSSL >= 3.5):
  kubectl -n ${NAMESPACE} port-forward --address 127.0.0.1 pod/${POD_NAME} 19440:9440
  openssl s_client -connect 127.0.0.1:19440 -groups X25519MLKEM768 -tls1_3 -brief </dev/null

In-cluster client (CA is mounted at /etc/clickhouse-server/certs/ca.crt):
  clickhouse-client -h ${REPLICA_SERVICE} --secure --port 9440

NOTE: clients running INSIDE the server pod use its bundled OpenSSL
  (3.0.2 in clickhouse/clickhouse-server:latest) which cannot offer
  X25519MLKEM768 - test from a host with OpenSSL >= 3.5 (port-forward above).

Cleanup:
  kubectl -n ${NAMESPACE} delete chi ${CHI_NAME}
  kubectl delete namespace ${NAMESPACE}   # drops operator, CRD objects' instances
===============================================================================
EOF
