MODULE      := github.com/o7k7/stoplog
BUILD_DIR   := ./bin
DOCKER_NS   := stoplog
DOCKER_TAG  := latest
DOCKERFILES := deploy/docker
VERSION     ?= dev

.PHONY: build build-sidecar run-sidecar \
        test fmt vet tidy lint clean \
        docker-build-sidecar release-build

build: build-sidecar

build-sidecar:
	CGO_ENABLED=0 go build -trimpath -ldflags "-X main.version=$(VERSION)" -o $(BUILD_DIR)/stoplog ./cmd/stoplog

run-sidecar: build-sidecar
	$(BUILD_DIR)/stoplog

test:
	go test ./...

fmt:
	gofmt -l -w cmd detect proxy telemetry transport

vet:
	go vet ./...

tidy:
	go mod tidy

lint: fmt vet

clean:
	rm -rf $(BUILD_DIR) ./dist

docker-build-sidecar:
	docker build -f $(DOCKERFILES)/sidecar.Dockerfile --build-arg VERSION=$(VERSION) -t $(DOCKER_NS)-sidecar:$(DOCKER_TAG) .

# Cross-compiles every release archive into ./dist, with checksums. The
# release workflow runs exactly this, so a release can be rehearsed locally:
#   make release-build VERSION=v0.1.0
release-build:
	./scripts/build-release.sh $(VERSION)
