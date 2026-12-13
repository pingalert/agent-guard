# Production image for cmd/tool-gw. Build context: repository root.
# Built locally by ci/supply-chain/test_supply_chain.sh --case local-release; never pushed.
FROM docker.io/library/golang:1.27.5@sha256:69a66737734b5ce5a8fd0d5f4a6f2cfa052d4c5771d9617947b0603680551deb AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/tool-gw ./cmd/tool-gw
COPY gen ./gen
COPY internal ./internal
RUN CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /out/tool-gw ./cmd/tool-gw

FROM gcr.io/distroless/static-debian13:nonroot@sha256:e2e927ec666bae08560abb3c55d0659eceabb657f56b6782ab500a9fc7f555e3
COPY --from=build --chown=10001:10001 /out/tool-gw /tool-gw
USER 10001:10001
EXPOSE 8080 8443
ENTRYPOINT ["/tool-gw"]
