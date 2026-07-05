FROM golang:1.26-alpine AS builder

WORKDIR /src

COPY go.mod ./

COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/sidecar ./cmd/sidecar

FROM gcr.io/distroless/static-debian12

COPY --from=builder /out/sidecar /sidecar

EXPOSE 8888

ENTRYPOINT ["/sidecar"]
