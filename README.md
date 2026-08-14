# Cartel

BEAM federation orchestration for distributed Elixir applications.

Cluster mesh, signed inter-node transport, encrypted key-share storage,
peer health monitoring, federation event bus. Chain-agnostic — products
plug their own signing backend on top (FROST, Monero multisig, or any
other threshold/multisig protocol).

Source: [github.com/sovereign-maxi/cartel](https://github.com/sovereign-maxi/cartel)

## Installation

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
│  │  Bootstrap   │  │   Key.Store  │  │   Health.Monitor     │   │
│  │(mesh verify) │  │ (AES-256-GCM)│  │   (heartbeat)        │   │
│  └──────────────┘  └──────────────┘  └──────────────────────┘   │
│                                                                 │
│  ┌──────────────┐  ┌──────────────────────────────────────┐     │
│  │  Transport   │  │            Events.Bus                │     │
│  │   (signed)   │  │   (Registry-based pub/sub)           │     │
│  └──────────────┘  └──────────────────────────────────────┘     │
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
| `Cartel.Key.Store` | Encrypted key share persistence (AES-256-GCM, PBKDF2) |
| `Cartel.Key.Crypto` | Encryption primitives: AES-256-GCM + PBKDF2 key derivation |
| `Cartel.Transport` | Behaviour for the inter-node message transport |
| `Cartel.Adapters.Transport` | Default `Cartel.Transport` impl: BEAM distribution + Ed25519-signed messages |
| `Cartel.Adapters.Transport.Nonce` | Owns the named ETS table for transport-message replay protection |
| `Cartel.Events.Bus` | Registry-based pub/sub for federation events |
| `Cartel.Events` | Event structs (`PeerDown`, `PeerRecovered`, `QuorumLost`, `QuorumRestored`) |
| `Cartel.Health.Monitor` | Heartbeat-based node liveness, quorum tracking, event publication |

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
  peers: [:app_g2@hostname, :app_g3@hostname]
```

### Product Behaviour

Products implement `Cartel.Product` to handle mesh messages. The only
required callback is `handle_mesh_message/3`:

```elixir
defmodule MyApp.FederationHandler do
  use Cartel.Product

  @impl Cartel.Product
  def handle_mesh_message(type, payload, from_peer) do
    # Product-specific message dispatch
    :ok
  end
end
```

`use Cartel.Product` provides a default no-op implementation; products
without product-level mesh messages can drop the `@impl` override.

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
3. **Key.Store**: encrypted key share persistence
4. **Adapters.Transport.Nonce**: ETS table for replay protection
5. **Events.Bus**: registry-based pub/sub for federation events
6. **Bootstrap**: mesh-readiness check (idle until product calls `initiate/2`)
7. **Health.Monitor**: heartbeat-based node liveness and quorum tracking

### Public API

```elixir
alias Cartel

Cartel.connected_peers()  # [:app_g2@host, :app_g3@host]
Cartel.connected_count()  # 2
Cartel.quorum?()          # true
Cartel.status()           # :active

# Send messages via the signed BEAM-distribution transport
Cartel.broadcast(:type, payload)
Cartel.send_to(2, :type, payload)
```

### Key Derivation

Each node derives its own authentication keypair from its node-specific
passphrase. Peer public keys are exchanged out-of-band during initial
setup; a node never derives peer private keys.

```elixir
alias Cartel.Config

# Deterministic key derivation via PBKDF2
{priv, pub} = Config.derive_signing_key(passphrase, node_id)
```

### Encrypted Key Storage

```elixir
alias Cartel.Key.Store

Store.store("keyset-abc", key_share_bytes)
{:ok, key_share} = Store.load("keyset-abc")
Store.delete("keyset-abc")
```

### Federation Events

`Cartel.Health.Monitor` publishes `PeerDown`, `PeerRecovered`,
`QuorumLost`, and `QuorumRestored` events on the `Cartel.Events.Bus`
registry. Subscribe and consume from the product:

```elixir
def init(_) do
  Cartel.Events.Bus.subscribe(Cartel.Events.Bus.Registry, :peer)
  Cartel.Events.Bus.subscribe(Cartel.Events.Bus.Registry, :quorum)
  {:ok, %{}}
end

def handle_info({Cartel.Events.Bus, :peer, %Cartel.Events.PeerDown{}}, state) do
  # ...
  {:noreply, state}
end
```

## Architecture

* **BEAM distribution**: native Erlang clustering via `Node.connect/1` + shared cookie.
* **Per-node passphrase auth**: each node has its own passphrase; signing and encryption keys derive from it via PBKDF2. Peer public keys are exchanged out-of-band, so a compromised node reveals only its own keys.
* **Signed transport**: every inter-node message carries an Ed25519 signature over a canonical, deterministic message envelope. Receivers verify the signature, check timestamp freshness (30s window), and reject replayed nonces before dispatch.
* **Bootstrap**: mesh-connectivity verification; keys are pre-generated offline.
* **Encrypted persistence**: key shares encrypted at rest with AES-256-GCM.
* **Chain-agnostic**: cartel does not bundle a signing protocol. Products wire their own (FROST, Monero multisig, etc.) on top.

## Development

### Pre-commit Hook

```bash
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
    {:jason, "~> 1.4"},
    {:plug, "~> 1.16"}
  ]
end
```

## License

MIT. See [LICENSE](LICENSE).
