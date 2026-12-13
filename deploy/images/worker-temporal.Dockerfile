# Production image for cmd/worker-temporal. Build context: repository root.
# Built locally by ci/supply-chain/test_supply_chain.sh --case local-release; never pushed.
FROM docker.io/library/golang:1.27.5@sha256:69a66737734b5ce5a8fd0d5f4a6f2cfa052d4c5771d9617947b0603680551deb AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/worker-temporal ./cmd/worker-temporal
COPY gen ./gen
COPY internal ./internal
RUN CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /out/worker-temporal ./cmd/worker-temporal

FROM gcr.io/distroless/static-debian13:nonroot@sha256:e2e927ec666bae08560abb3c55d0659eceabb657f56b6782ab500a9fc7f555e3
COPY --from=build --chown=10001:10001 /out/worker-temporal /worker-temporal
USER 10001:10001
ENTRYPOINT ["/worker-temporal"]
