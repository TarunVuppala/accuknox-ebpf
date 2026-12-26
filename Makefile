build:            ## build both programs (needs Go only, the compiled eBPF is in the repository)
	go build -o bin/ ./cmd/...

generate:         ## compile the eBPF C code again (needs clang and libbpf-dev)
	go generate ./...

test: build       ## unit tests and the end-to-end test, needs root
	go test ./...
	./test.sh

.PHONY: build generate test
