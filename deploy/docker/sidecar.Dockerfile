FROM golang:1.26-alpine AS builder

WORKDIR /src

COPY go.mod ./

COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/sidecar ./cmd/sidecar

FROM gcr.io/distroless/static-debian12

COPY --from=builder /out/sidecar /sidecar

# Inside a container the sidecar has to listen on every interface to be
# reachable at all; the binary's own default is localhost only.
ENV SIDECAR_ADDR=:8888
EXPOSE 8888

ENTRYPOINT ["/sidecar"]
