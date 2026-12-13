.PHONY: test-version-contract test-k8s-compat test-p0-toolchain test-minio-fixture test-repo-kernel test-int test-isolation test-opa helm-lint up down seed-dev smoke-local

# The version report goes to an ignored local path; pass VERSION_REPORT to write it elsewhere.
VERSION_REPORT ?= .local/version-contract/version-report.json

test-version-contract:
	go test ./ci/version-check -count=1
	go run ./ci/version-check --contract docs/toolchain_versions.md --report $(VERSION_REPORT)

test-k8s-compat:
	./scripts/test_k8s_compat.sh --versions 1.35,1.36,1.37

test-p0-toolchain: test-version-contract test-k8s-compat

# The build and smoke records go next to the quickstart's ignored archive (python3 scripts/local_compose.py
# build-minio); pass MINIO_FIXTURE_DIR to write them elsewhere.
MINIO_FIXTURE_DIR ?= deploy/local/generated/minio

test-minio-fixture:
	go test ./ci/minio-fixture -count=1
	./scripts/build_minio_fixture.sh --source https://github.com/minio/minio.git --tag RELEASE.2025-09-07T16-13-09Z --platforms linux/amd64,linux/arm64 --lock deploy/fixtures/minio/source.lock --evidence $(MINIO_FIXTURE_DIR)/build.json
	./scripts/test_minio_fixture.sh --lock deploy/fixtures/minio/source.lock --platforms linux/amd64,linux/arm64 --evidence $(MINIO_FIXTURE_DIR)/smoke.json
	@printf '%s\n' 'Fixture build and smoke complete: $(MINIO_FIXTURE_DIR)/build.json and smoke.json; they count as evidence only after an independent review.'

test-repo-kernel:
	go test ./internal/shared/kernel -run 'TestRegistry(DisabledPackRegistersNothing|EnabledPackRegistersOnce|RejectsCycle|RejectsUnknownDependency)$$' -count=1
	go test ./tools/importcheck -run TestImportBoundaries -count=1
	go run ./tools/importcheck ./...
	go test ./...

# Requires a local Docker Unix socket; Testcontainers owns Compose startup and teardown.
test-int:
	go test ./internal/shared/testkit -run 'Test(FakeClockAdvance|GoldenLoaderRejectsTraversal)$$' -count=1
	go test -tags=integration ./internal/shared/testkit -run 'Test(TestDBCreatesTwoIsolatedTenants|IntegrationStackStartsUnder90Seconds)$$' -count=1

# The isolation record goes to an ignored local path; a gate run passes its own ISOLATION_EVIDENCE.
ISOLATION_EVIDENCE ?= .local/isolation/results.json

test-isolation:
	./scripts/test_isolation.sh --run 'Test(RLSRoleCannotSelectOtherTenant|TenantStoreRequiresContext|CrossTenantGETReturns404|CrossTenantTimingEnvelope|AppRoleOwnWritesAndForeignWrites|AppRoleForeignInsertsFailRLS|RLSDisabledMutationIsDetected)$$' --evidence $(ISOLATION_EVIDENCE)

test-opa:
	go test ./internal/shared/policy -run 'Test(DecisionIncludesBundle|RegoFixturesAllowDenyRequireApproval)$$' -count=1
	go test -tags=integration ./internal/shared/policy -run TestDeniedCallWritesPolicyBundleAudit -count=1
	GOSUMDB=sum.golang.org GOPROXY=https://proxy.golang.org go mod download -json github.com/open-policy-agent/opa@v1.20.2 | jq -e '.Version == "v1.20.2" and .Sum == "h1:dlX5VEGA5M62W8+X1nRPEaQIh/CMRn5FcD1mebpKWKg=" and .Origin.URL == "https://github.com/open-policy-agent/opa" and .Origin.Hash == "b2c26708e9d55645d7f837db495031f7e4152594" and .Origin.Ref == "refs/tags/v1.20.2"'
	GOSUMDB=sum.golang.org GOPROXY=https://proxy.golang.org go run github.com/open-policy-agent/opa@v1.20.2 test ./policies -v

helm-lint:
	@helm version --short | grep -qF 'v4.3.0+' || { printf '%s\n' 'Helm 4.3.0 required' >&2; exit 1; }
	helm lint --strict deploy/helm/platform -f deploy/helm/platform/values-local.yaml
	helm lint --strict deploy/helm/platform -f deploy/helm/platform/values-ci.yaml
	helm lint --strict deploy/helm/platform -f deploy/helm/platform/values-staging.yaml
	helm lint --strict deploy/helm/platform -f deploy/helm/platform/values-prod-saas.yaml
	helm lint --strict deploy/helm/platform -f deploy/helm/platform/values-dedicated.yaml
	helm lint --strict deploy/helm/platform -f deploy/helm/platform/values-hybrid-control.yaml
	helm lint --strict deploy/helm/platform -f deploy/helm/platform/values-hybrid-dp.yaml
	helm lint --strict deploy/helm/platform -f deploy/helm/platform/values-airgap.yaml

# The wrapper hashes the canonical worktree path; down retains only this project's volume.
up:
	@python3 scripts/local_compose.py init-env
	@python3 scripts/local_compose.py up

down:
	@python3 scripts/local_compose.py down

seed-dev:
	@./scripts/seed_dev.sh

# Empty writes the run record to .local/smoke/smoke.json; a gate run names its own file.
SMOKE_EVIDENCE ?=

smoke-local:
	@SMOKE_EVIDENCE='$(SMOKE_EVIDENCE)' ./scripts/smoke_local.sh
