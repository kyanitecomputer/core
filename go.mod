module src.kyanite.computer/core

go 1.27.0

require (
	connectrpc.com/connect/v2 v2.2.0
	github.com/nats-io/jwt/v2 v2.9.1
	github.com/nats-io/nats-server/v2 v2.12.1
	github.com/nats-io/nats.go v1.56.0
	github.com/nats-io/nkeys v0.5.1
	github.com/nats-io/nuid v1.0.1
	github.com/soypat/lneto v0.4.1-0.20261222195253-4a1a0a057bc1
	go.opentelemetry.io/otel v1.48.0
	go.opentelemetry.io/otel/sdk v1.48.0
	go.opentelemetry.io/otel/trace v1.48.0
	go.opentelemetry.io/proto/otlp v1.12.0
	golang.org/x/crypto v0.62.0
	google.golang.org/protobuf v1.36.12
	src.kyanite.computer/schema/gen/go v0.0.0-20261215205830-f073ae29b865
	src.kyanite.computer/scree v0.0.0-20261224221030-096490ba59d0
	src.kyanite.computer/scree/jetstream v0.0.0-20261224221030-096490ba59d0
)

require (
	buf.build/gen/go/bufbuild/protovalidate/protocolbuffers/go v1.36.11-20260415201107-50325440f8f2.1 // indirect
	github.com/antithesishq/antithesis-sdk-go v0.9.0-default-no-op // indirect
	github.com/cespare/xxhash/v2 v2.3.0 // indirect
	github.com/coder/websocket v1.8.15 // indirect
	github.com/go-logr/logr v1.4.4 // indirect
	github.com/go-logr/stdr v1.2.2 // indirect
	github.com/google/go-tpm v0.9.8 // indirect
	github.com/google/uuid v1.6.0 // indirect
	github.com/klauspost/compress v1.20.4 // indirect
	github.com/minio/highwayhash v1.0.4 // indirect
	github.com/planetscale/vtprotobuf v0.6.0 // indirect
	go.opentelemetry.io/auto/sdk v1.2.2 // indirect
	go.opentelemetry.io/otel/log v1.48.0 // indirect
	go.opentelemetry.io/otel/metric v1.48.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
	golang.org/x/time v0.16.0 // indirect
)

replace github.com/nats-io/nats-server/v2 => github.com/kyanitecomputer/nats-server/v2 v2.0.0-20261217133753-9d4ff6715d84
