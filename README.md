# core

The shared device microkernel for the [Kyanite](https://github.com/kyanitecomputer)
stack.

> **Status:** experimental — expect breaking changes.

## Overview

`core` provides the common runtime that Kyanite device firmware (such as
[cairn](https://github.com/kyanitecomputer/cairn) and
[vein](https://github.com/kyanitecomputer/vein)) is assembled from: an
actor-style supervision tree, an embedded NATS message bus with capability-based
auth, telemetry, a compiled state-machine engine, configuration storage, and the
management/web surfaces. It is designed to run bare-metal under TamaGo as well as
on a host.

## Import

```sh
go get src.kyanite.computer/core
```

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

## Architecture

See the design notes in this repository:

- `supervise-architecture.md`
- `nats-auth-architecture.md`
- `otel-embedded-go-architecture.md`
- `fsm-embedded-architecture.md`
- `ROADMAP.md`

## Contributing

See the org-wide [CONTRIBUTING guide](https://github.com/kyanitecomputer/.github/blob/main/CONTRIBUTING.md).
Contributions are dual-licensed.

## Security

See the org-wide [SECURITY policy](https://github.com/kyanitecomputer/.github/blob/main/SECURITY.md).

## License

Dual-licensed under either of Apache-2.0 ([LICENSE-APACHE](LICENSE-APACHE)) or
MIT ([LICENSE-MIT](LICENSE-MIT)) at your option.
