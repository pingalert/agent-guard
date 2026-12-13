#!/usr/bin/env bash
set -euo pipefail

if [[ "${1:-}" != '--versions' || "${2:-}" != '1.35,1.36,1.37' || $# -ne 2 ]]; then
  printf 'usage: %s --versions 1.35,1.36,1.37\n' "$0" >&2
  exit 2
fi

if ! command -v kubeconform >/dev/null 2>&1; then
  printf 'Kubernetes compatibility blocked: kubeconform is not installed\n' >&2
  exit 1
fi
if [[ "$(kubeconform -v 2>&1)" != v0.8.0 ]]; then
  printf 'Kubernetes compatibility blocked: kubeconform 0.8.0 required\n' >&2
  exit 1
fi
for version in 1.35 1.36 1.37; do
  minor=${version#1.}
  printf 'Validating T01 Deployment API fixture against Kubernetes %s.0 (not chart conformance)\n' "$version"
  kubeconform -strict -summary -kubernetes-version "$version.0" - <<EOF
apiVersion: apps/v1
kind: Deployment
metadata:
  name: version-contract-k8s-${minor}
  namespace: default
  labels:
    app.kubernetes.io/name: version-contract
spec:
  replicas: 1
  selector:
    matchLabels:
      app.kubernetes.io/name: version-contract
  template:
    metadata:
      labels:
        app.kubernetes.io/name: version-contract
    spec:
      containers:
        - name: fixture
          image: docker.io/library/postgres:18.6@sha256:4ef4dbc939d61acea57712655ddb4b4ab27419c913f94cca0cd57cb3ea3c2280
          ports:
            - containerPort: 5432
EOF
done
