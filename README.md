# core

The part of [Cairn](https://github.com/kyanitecomputer/cairn) and [Vein](https://github.com/kyanitecomputer/vein) that is the same: what a device
needs to run many services in one Go program without an operating system. It runs bare
metal under [TamaGo](https://github.com/usbarmory/tamago) and on Linux.

> **Experimental.** Expect breaking changes.

A device is a list of services. The operator starts them, contains their panics and
restarts them:

```go
cfg := operator.DefaultConfig()
cfg.Name = "bmc"
cfg.Services = []operator.Service{
	operator.PermanentFunc("sensors", pollSensors), // func(context.Context) error
	operator.Permanent(sshServer),                  // a service.Service
}
op, err := operator.New(cfg)
if err != nil {
	panic(err)
}
err = op.Run(ctx)
```

```sh
go get src.kyanite.computer/core
```

The packages `mgmt` and `natscore` need [our nats-server fork](https://github.com/kyanitecomputer/nats-server). Copy the
`replace` line from core's `go.mod` into yours if you use them.

## Packages

| Package | Purpose |
| ------- | ------- |
| `supervise` | Actor-model supervision tree (OneForOne/OneForAll/RestForOne, live add/stop, hold or replace for children that ignore cancellation) |
| `service` | Supervised-service contract |
| `operator` | Assembles the device microkernel on top of `supervise` |
| `watchdog` | Feeds a hardware watchdog only while the supervisor's root loop is alive |
| `bus` | Auth-aware managed NATS connection, micro-service helpers, JetStream streams |
| `bus/natsrpc` | Unary ConnectRPC over NATS: serve a `connect.Server` on the bus, and a client transport for generated clients |
| `natscore` | Embedded NATS core configuration |
| `auth` | Capability-to-permission policy, per-boot NKey registry, JWT issuance, callout |
| `mgmt` | Management-plane bootstrap |
| `telemetry` | slog console, in-process ring buffer, trace-correlated logging |
| `crashrec` | Crash record and reset reason in RAM that survives a warm reset, reported to the logger after the next boot |
| `telemetry/otlp` | Allocation-free OTLP protobuf encoder for logs, traces and metrics, and a slog bridge (`otlpslog`) |
| `fsm` | Generic compiled hierarchical state machine with snapshot/restore and DOT/Mermaid export |
| `cfgstore` | Scree-backed typed configuration store |
| `identity` | The one account store of a device: roles, argon2id passwords, login backoff, audit events; one Scree record per account |
| `session` | The one table of the open sessions of a device, for Redfish and the web UI: limits, timeouts, end with a change of the account |
| `passhash` | argon2id password hashing at a cost sized for a BMC |
| `ramnor` | RAM-backed block device for Scree |
| `netstack` | lneto TCP/IP stack on an Ethernet device: TCP and UDP sockets for `net.SocketFunc`, DHCP |
| `console` | Shared interactive console |
| `sshd` | Shared SSH management server |
| `rpc` | The node's transport-agnostic ConnectRPC server: service registrars, interceptor chain, call timeout cap |
| `webui` | ConnectRPC management UI mux, HTTPS serving, SPA hosting |
| `webui/static` | Files of the SPA and the redirect to HTTPS, without ConnectRPC and protobuf |

Test helpers are in `testkit`; the [testing guide](https://github.com/kyanitecomputer/.github/blob/main/TESTING.md) shows how to use them.

## Design notes

[Supervision](supervise-architecture.md), [state machines](fsm-embedded-architecture.md),
[NATS and authorization](nats-auth-architecture.md),
[telemetry](otel-embedded-go-architecture.md), [roadmap](ROADMAP.md).

## Contributing

The [contributing guide](https://github.com/kyanitecomputer/.github/blob/main/CONTRIBUTING.md) applies to all Kyanite repositories.
Working with an LLM? [AGENTS.md](AGENTS.md) is written for it, and
[Using LLMs](https://github.com/kyanitecomputer/.github/blob/main/CONTRIBUTING.md#using-llms) has the
rules. Please report vulnerabilities [in private](https://github.com/kyanitecomputer/.github/blob/main/SECURITY.md).

## License

[Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option.
