# Build from the repository root: docker build -f deploy/Dockerfile -t yamori .
FROM golang:1.27 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /yamori ./cmd/yamori && mkdir /data

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /yamori /yamori
COPY --from=build --chown=nonroot:nonroot /data /data
VOLUME /data
EXPOSE 8787
ENTRYPOINT ["/yamori"]
# Expects a TLS proxy in front. To serve TLS directly, pass -tls-cert and -tls-key instead.
CMD ["serve", "-addr", "0.0.0.0:8787", "-data", "/data", "-secure-cookies"]
