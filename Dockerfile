# Build from the directory that holds both repositories:
#   docker build -f postoffice/Dockerfile -t dearpost/postoffice .
# Until github.com/DearPost/protocol is published, go.mod points to ../protocol/go.
FROM golang:1.26-alpine AS build
WORKDIR /src
COPY protocol/go ./protocol/go
COPY postoffice ./postoffice
WORKDIR /src/postoffice
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/postoffice ./cmd/postoffice

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/postoffice /postoffice
VOLUME /var/lib/dearpost
EXPOSE 8080
USER nonroot:nonroot
ENTRYPOINT ["/postoffice"]
