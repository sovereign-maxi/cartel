# Cartel

Federation orchestration for threshold-signed distributed systems.

A layer above Hydra (crypto primitives) and below product applications. The product decides which messages get signed; cartel runs the orchestration: clustering, key storage, mesh verification, quorum tracking.

## Installation

Add `cartel` to your dependencies in `mix.exs`:

```elixir
def deps do
  [
    {:cartel, path: "../cartel"}
  ]
end
```

## Overview

```
┌─────────────────────────────────────────────────────────────────┐
│                              cartel                             │
│                                                                 │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────────────┐   │
│  │    Config    │  │   Cluster    │  │      Product         │   │
│  │ (validation) │  │(BEAM distrib)│  │    (behaviour)       │   │
│  └──────────────┘  └──────────────┘  └──────────────────────┘   │
│                                                                 │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────────────┐   │
│  │  Bootstrap   │  │   KeyStore   │  │   HealthMonitor      │   │
│  │(mesh verify) │  │ (AES-256-GCM)│  │   (heartbeat)        │   │
│  └──────────────┘  └──────────────┘  └──────────────────────┘   │
│                                                                 │
│  ┌──────────────┐  ┌──────────────┐                             │
│  │   Adapters   │  │    Events    │                             │
│  │(Store+Trans) │  │   (bridge)   │                             │
│  └──────────────┘  └──────────────┘                             │
└─────────────────────────────────────────────────────────────────┘
```

## Modules

| Module | Purpose |
|--------|---------|
| `Cartel` | Public API facade: `status/0`, `connected_peers/0`, `quorum?/0`, `broadcast/2`, `send_to/3` |
| `Cartel.Config` | Runtime configuration struct, validation, PBKDF2 key derivation from passphrase |
| `Cartel.Product` | Behaviour for product integration (`use Cartel.Product` for defaults) |
| `Cartel.Supervisor` | `rest_for_one` supervisor for the federation runtime |
| `Cartel.Cluster` | BEAM cluster formation; connects to peer nodes via `Node.connect/1` |
| `Cartel.Bootstrap` | Mesh connectivity verification, sets federation status to operational |
| `Cartel.KeyStore` | Encrypted key share persistence (AES-256-GCM, PBKDF2) |
| `Cartel.KeyStore.Crypto` | Encryption primitives: AES-256-GCM + PBKDF2 key derivation |
| `Cartel.Adapters.Transport` | Implements `Hydra.Transport` via BEAM distribution |
| `Cartel.Adapters.Store` | Implements `Hydra.Store` via ETS + KeyStore delegation |
| `Cartel.Events.Bridge` | Hydra PubSub to product EventBus translation |
| `Cartel.Health.HealthMonitor` | Heartbeat-based node liveness, quorum tracking, and status events |

## Usage

### Configuration

Products configure Cartel through `:cartel` application environment:

```elixir
config :cartel,
  product_module: MyApp.FederationHandler,
  n: 3,
  t: 2,
  node_id: 1,
  node_passphrase: System.get_env("NODE_PASSPHRASE"),
  data_dir: "/home/app/data",
  signing_timeout_ms: 10_000,
  peers: [:app_g2@hostname, :app_g3@hostname]
```

### Product Behaviour

Products implement `Cartel.Product` to define domain-specific federation logic:

```elixir
defmodule MyApp.FederationHandler do
  use Cartel.Product

  @impl Cartel.Product
  def handle_signing_request(%{message: msg}, _ctx) do
    {:sign, msg}
  end

  @impl Cartel.Product
  def on_signature_complete(_request, signature, _meta) do
    MyApp.SigningService.deliver(signature)
  end

  @impl Cartel.Product
  def event_bus, do: MyApp.Events.EventBus
end
```

### Supervisor

Products start Cartel in their supervision tree:

```elixir
children = [
  {Cartel.Supervisor, Application.get_all_env(:cartel)},
  # ... product supervisors that depend on federation
]
```

The `rest_for_one` supervisor starts children in order:

1. **Config** agent: validated runtime configuration
2. **Cluster**: connects to BEAM peer nodes
3. **KeyStore**: encrypted key share persistence
4. **Adapters.Store**: ETS-backed Hydra.Store
5. **Hydra.Supervisor**: ThresholdSigner, PubSub
6. **HealthMonitor**: heartbeat-based node liveness and quorum tracking
7. **Events.Bridge**: Hydra PubSub to product events

### Public API

```elixir
alias Cartel

# Query cluster status
Cartel.connected_peers()  # [:app_g2@host, :app_g3@host]
Cartel.connected_count()  # 2
Cartel.quorum?()          # true
Cartel.status()           # %{node_id: 1, connected: 2, quorum: true, ...}

# Send messages via BEAM distribution
Cartel.broadcast(:type, payload)
Cartel.send_to(2, :type, payload)
```

### Key Derivation

Each node derives its own authentication keypair from its
node-specific passphrase. Peer public keys are exchanged out-of-band
during initial setup; a node never derives peer private keys.

```elixir
alias Cartel.Config

# Deterministic key derivation via PBKDF2
{priv, pub} = Config.derive_signing_key(passphrase, node_id)
```

### Encrypted Key Storage

```elixir
alias Cartel.KeyStore

# Store an encrypted key share
KeyStore.store("keyset-abc", key_share_bytes)

# Load and decrypt
{:ok, key_share} = KeyStore.load("keyset-abc")

# Secure delete (overwrite before removal)
KeyStore.delete("keyset-abc")
```

### Events

Cartel bridges Hydra events to product applications via `Events.Bridge`.
Products implement `translate_event/1` to map Hydra events (e.g.,
`Cartel.Events.QuorumLost`, `Cartel.Events.PeerDown`) into
product-specific event structs published on the product's EventBus.

## Behaviours

### Product

The product app implements `Cartel.Product`:

```elixir
defmodule MyApp.FederationHandler do
  use Cartel.Product

  # Required
  @impl Cartel.Product
  def handle_signing_request(request, context), do: ...
  def on_signature_complete(request, signature, metadata), do: ...
  def event_bus, do: ...

  # Optional (defaults provided by `use Cartel.Product`)
  def on_signature_failed(request, reason), do: :ok
  def translate_event(event), do: []
  def health_check, do: :healthy
  def on_membership_change(change, details), do: :ok
  def handle_mesh_message(type, payload, from), do: :ok
end
```

## Architecture

Cartel is the orchestration layer between Hydra and product applications:

* **BEAM distribution**: native Erlang clustering via `Node.connect/1` and a shared cookie
* **Per-node passphrase auth**: each node has its own passphrase; signing and encryption keys are derived from it via PBKDF2. Peer public keys are exchanged out-of-band, so a compromised node reveals only its own keys.
* **Bootstrap**: mesh connectivity verification; keys are pre-generated offline
* **Product callbacks**: the product defines the domain logic the federation runs; cartel handles the orchestration underneath
* **Config via application env**: all configuration under `:cartel`
* **Hydra owned internally**: cartel starts and manages `Hydra.Supervisor`
* **Encrypted persistence**: key shares encrypted at rest with AES-256-GCM

## Development

### Pre-commit Hook

```bash
# Enable pre-commit hooks (format, credo, tests)
git config core.hooksPath hooks
```

### Testing

```bash
# Run all tests
mix test

# Unit tests (pure functions)
mix test test/unit/

# Integration tests (stateful GenServers)
mix test test/integration/

# Check code style
mix credo --strict
```

## Dependencies

```elixir
defp deps do
  [
    {:hydra, path: "../hydra"},
    {:jason, "~> 1.4"},
    {:plug, "~> 1.16"}
  ]
end
```

## License

MIT
