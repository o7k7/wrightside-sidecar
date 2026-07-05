MODULE      := github.com/o7k7/wrightside-sidecar
BUILD_DIR   := ./bin
DOCKER_NS   := wrightside
DOCKER_TAG  := latest
DOCKERFILES := deploy/docker

export GOTOOLCHAIN := go1.26.0

.PHONY: build build-sidecar run-sidecar \
        test fmt vet tidy lint clean \
        docker-build-sidecar

build: build-sidecar

build-sidecar:
	CGO_ENABLED=0 go build -trimpath -o $(BUILD_DIR)/sidecar ./cmd/sidecar

run-sidecar: build-sidecar
	$(BUILD_DIR)/sidecar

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
	rm -rf $(BUILD_DIR)

docker-build-sidecar:
	docker build -f $(DOCKERFILES)/sidecar.Dockerfile -t $(DOCKER_NS)-sidecar:$(DOCKER_TAG) .
