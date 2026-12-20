# Burrow server documentation

Burrow is a self-hosted, multi-user photo sync server. Devices authenticate with mutual TLS (a client certificate issued by the admin), each user's photos are stored as plain files in that user's own folder on the server host, and only the admin, working on the host itself, can see everything. This folder documents the server (`burrow-server`). The mobile clients are not documented here yet.

For what the product does and the shortest path to a running server, start with the Quickstart in the [top-level README](../README.md).

## Pages

| Page | What it covers |
|---|---|
| [architecture.md](architecture.md) | Components, the path of a request from socket to handler, module map, data model, trust boundaries, and how future Android and iOS clients fit. |
| [security.md](security.md) | The security model: goals and non-goals, threat model, mTLS design, per-user isolation, data at rest, resource limits, privacy, supply chain and known limits. |
| [configuration.md](configuration.md) | Every key of the TOML configuration file, with defaults, ranges and the relations between keys. |
| [cli.md](cli.md) | Every `burrow-server` command and option, with examples. |
| [enrollment.md](enrollment.md) | How a new device gets its first certificate, offline, and how certificates expire and are replaced. |
| [storage.md](storage.md) | Share layout on disk, file and folder modes, the share marker, naming rules and how the registry tables relate to the files. |
| [api.md](api.md) | The HTTP API: routes, headers, status codes and what each one means. |
| [operations.md](operations.md) | Running the server day to day: deployment, backups, revoking devices and users, monitoring and upgrades. |
| [admin-ui.md](admin-ui.md) | The optional admin web UI (`burrow-admin`): install (its admin CA and client certificate, then the password), first login, a tour of every page with screenshots, and its security model and limits. |
| [troubleshooting.md](troubleshooting.md) | Symptoms, causes and fixes for the errors an admin is most likely to meet. |
| [development.md](development.md) | Building, testing and checking the code with mise, CI, and how the documentation diagrams are produced. |

## Suggested reading order

For an admin who wants to run a server:

1. The [top-level README](../README.md) (Quickstart).
2. [architecture.md](architecture.md), to know the moving parts.
3. [security.md](security.md), to know what the server protects and what it leaves to you (read "Data at rest" and "Known limits" in particular).
4. [configuration.md](configuration.md) and [cli.md](cli.md).
5. [enrollment.md](enrollment.md) and [storage.md](storage.md).
6. [operations.md](operations.md), then [troubleshooting.md](troubleshooting.md) when something goes wrong.
7. [admin-ui.md](admin-ui.md), if you prefer a browser to the command line for administration. Read its security model before you run it.

For a contributor:

1. [architecture.md](architecture.md).
2. [security.md](security.md): the rules there are hard requirements for any change.
3. [development.md](development.md).
4. [api.md](api.md) and [storage.md](storage.md), then the code and its tests.

## Conventions used in these pages

- Every page is written from the code and its tests. Where a fact could not be checked it is marked "not verified".
- Examples use `alice`, `bob`, `example.org`, `192.0.2.10` and `photos/alice`. None of them is real.
- Diagrams are PlantUML sources in `diagrams/`, rendered to SVG files in `img/`.
