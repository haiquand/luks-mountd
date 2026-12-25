BINARY_NAME := luks-mountd
IMAGE_NAME  ?= ghcr.io/haiquand/luks-mountd:latest
BUILD_DIR   := bin

.PHONY: build test vet clean docker-build

build:
	@mkdir -p $(BUILD_DIR)
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o $(BUILD_DIR)/$(BINARY_NAME) ./cmd/luks-mountd

test:
	CGO_ENABLED=1 go test -race ./...

vet:
	go vet ./...

clean:
	rm -rf $(BUILD_DIR)

docker-build:
	docker build -t $(IMAGE_NAME) .
