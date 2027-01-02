FROM docker.io/library/golang:1.27.5@sha256:69a66737734b5ce5a8fd0d5f4a6f2cfa052d4c5771d9617947b0603680551deb AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/control-api ./cmd/control-api
COPY cmd/internal ./cmd/internal
COPY ee/inventory ./ee/inventory
COPY gen ./gen
COPY internal ./internal
RUN CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /out/control-api ./cmd/control-api

FROM scratch
COPY --from=build --chown=10001:10001 /out/control-api /control-api
# Public CA roots, so the OIDC discovery check and sign-in can reach an https issuer.
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
ENV CONTROL_API_ADDR=0.0.0.0:8080
USER 10001:10001
EXPOSE 8080
ENTRYPOINT ["/control-api"]
