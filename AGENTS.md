# Agent guide — core

Context for LLM agents working in this repository. Keep it accurate and generic.

## What this is

The shared device microkernel of the Kyanite stack (supervision tree, NATS bus,
auth, telemetry, state machines, config store), used by cairn and vein. It runs
bare-metal under TamaGo and on a host, so packages stay free of OS assumptions.
See `README.md` for the package list.

## Checks

CI runs the org's reusable Go workflow with `GOWORK=off`. Run the same before
pushing:

```sh
gofmt -l . && go fix -diff ./... && go vet ./...
go run ./cmd/gostmt -allow .gostmt-allow ./...
go run ./cmd/commentcheck ./...
golangci-lint run --config <kyanitecomputer/.github>/golangci.yml ./...
go test -race -shuffle=on ./...
```

`internal/proptest` is a separate module; run the same inside it.

## Comments

Follow the [Comments section of the org contributing guide](https://github.com/kyanitecomputer/.github/blob/main/CONTRIBUTING.md#comments).
In short: say why, not what; doc comments in godoc form starting with the
name; at most three lines inside a function; no commented-out code, narration
or change history; `TODO(#123)` only with an issue. When a change makes a
nearby comment untrue, fix or delete the comment in the same commit.
