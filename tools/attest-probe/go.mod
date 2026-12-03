module github.com/sch0tten/spire-nvidia-gpu-attestor/tools/attest-probe

go 1.27.3

toolchain go1.27.4

replace github.com/sch0tten/spire-nvidia-gpu-attestor => ../..

require (
	github.com/sch0tten/spire-nvidia-gpu-attestor v0.0.0
	github.com/spiffe/spire-api-sdk v1.16.0
	google.golang.org/grpc v1.85.0
)

require (
	github.com/NVIDIA/go-nvml v0.13.4-1 // indirect
	github.com/fxamacker/cbor/v2 v2.9.6 // indirect
	github.com/google/go-configfs-tsm v0.3.2 // indirect
	github.com/google/go-sev-guest v0.15.0 // indirect
	github.com/google/go-tdx-guest v0.3.2-0.20261126170015-6df265d7c30a // indirect
	github.com/google/logger v1.1.1 // indirect
	github.com/google/uuid v1.6.0 // indirect
	github.com/veraison/go-cose v1.1.0 // indirect
	github.com/x448/float16 v0.8.4 // indirect
	go.uber.org/multierr v1.11.0 // indirect
	golang.org/x/crypto v0.59.0 // indirect
	golang.org/x/net v0.63.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
	golang.org/x/text v0.44.0 // indirect
	google.golang.org/genproto/googleapis/rpc v0.0.0-20260817212433-ac3dfec99bb1 // indirect
	google.golang.org/protobuf v1.36.12 // indirect
)
