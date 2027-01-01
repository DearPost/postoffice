# Build from the directory that holds both repositories:
#   docker build -f postoffice/Dockerfile -t ghcr.io/dearpost/postoffice .
# Until github.com/DearPost/protocol is published, go.mod points to ../protocol/go.
FROM golang:1.27-alpine AS build
WORKDIR /src
COPY protocol/go ./protocol/go
COPY postoffice ./postoffice
WORKDIR /src/postoffice
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/postoffice ./cmd/postoffice && mkdir -p /out/data

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/postoffice /postoffice
COPY --from=build --chown=65532:65532 --chmod=700 /out/data /var/lib/dearpost
VOLUME /var/lib/dearpost
EXPOSE 8080 2424 2525 2526 2527 2528
USER nonroot:nonroot
ENTRYPOINT ["/postoffice"]
