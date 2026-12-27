FROM golang:1.24-alpine AS builder
ARG TARGETARCH=amd64
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
RUN mkdir -p /data/drafts && chown -R 1000:1000 /data && \
    CGO_ENABLED=0 GOOS=linux GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w" -o /out/crakit ./cmd/crakit

FROM scratch
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=builder --chown=1000:1000 /data /data
COPY --from=builder /out/crakit /crakit
USER 1000:1000
EXPOSE 8090 9108
ENTRYPOINT ["/crakit"]
CMD ["serve"]
