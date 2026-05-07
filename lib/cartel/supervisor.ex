defmodule Cartel.Supervisor do
  @moduledoc """
  Top-level supervisor for the Cartel federation runtime.

  Products start this supervisor in their application tree:

      {Cartel.Supervisor, Application.get_all_env(:cartel)}

  Uses BEAM distribution for inter-node communication.
  No custom mesh — Erlang handles clustering natively.

  ## Signing backends

  Cartel ships with a Hydra/FROST integration but the federation
  runtime (cluster mesh, encrypted key store, peer health monitoring)
  is signing-protocol-agnostic. Products that use a different signing
  primitive — e.g. a Monero-only product calling `Darks.Multisig`
  directly — opt out of the Hydra integration via:

      {Cartel.Supervisor, opts ++ [signing_backend: :none]}

  When `signing_backend: :none`:
  - The `Hydra.Supervisor` (ThresholdSigner) child is skipped.
  - The Hydra `Adapters.Store`, `Events.Bridge`, and `Bootstrap` children
    are skipped (they exist to mediate Hydra's signing flow).
  - A bare PubSub registry is started in their place so `HealthMonitor`
    has a topic bus.
  - Cluster, KeyStore, HealthMonitor, and the Adapters.Transport module
    all keep working — those primitives are curve-agnostic.

  Default is `signing_backend: :hydra`, preserving the previous
  behaviour for products built on FROST.

  ## Supervision tree (rest_for_one)

  Always:
    1. Config Agent — validated runtime configuration
    2. Cluster — BEAM distribution peer connector
    3. KeyStore — encrypted key share persistence
    4. PubSub registry — topic bus (started by Hydra.Supervisor in
       `:hydra` mode, started directly here in `:none` mode)
    5. Health.HealthMonitor — heartbeat-based liveness + quorum tracking

  Hydra-specific (only when `signing_backend: :hydra`):
    - Adapters.Store — ETS-backed Hydra.Store
    - Hydra.Supervisor — ThresholdSigner + Hydra PubSub
    - Events.Bridge — Hydra.PubSub → product EventBus translator
    - Bootstrap — DKG initiator (idle until product calls initiate/2)
  """

  use Supervisor

  require Logger

  @doc "Returns the validated federation config."
  @spec config() :: Cartel.Config.t()
  def config do
    Agent.get(__MODULE__.ConfigAgent, & &1)
  end

  @doc false
  @spec start_link(keyword()) :: Supervisor.on_start()
  def start_link(opts) when is_list(opts) do
    Supervisor.start_link(__MODULE__, opts, name: __MODULE__)
  end

  @impl Supervisor
  def init(opts) do
    config = Cartel.Config.new!(opts)
    signing_backend = Keyword.get(opts, :signing_backend, :hydra)

    Logger.info(
      "Supervisor: starting federation (n=#{config.n}, t=#{config.t}, id=#{config.node_id}, signing=#{signing_backend})"
    )

    pubsub_name = Keyword.get(opts, :pubsub_name, Hydra.PubSub.Registry)

    peers =
      opts
      |> Keyword.get(:peers, [])
      # Peer node names from trusted config — atom creation is intentional.
      # credo:disable-for-next-line Credo.Check.Warning.UnsafeToAtom
      |> Enum.map(fn p -> if is_binary(p), do: String.to_atom(p), else: p end)

    base_children = [
      # 1. Config agent
      %{
        id: __MODULE__.ConfigAgent,
        start: {Agent, :start_link, [fn -> config end, [name: __MODULE__.ConfigAgent]]}
      },

      # 2. Cluster connector
      {Cartel.Cluster, peers: peers},

      # 3. Key store (receives pre-derived encryption key, never the raw passphrase)
      {Cartel.KeyStore, encryption_key: config.encryption_key, data_dir: config.data_dir},

      # 4. Transport nonce table — owned independently of the signing
      #    backend so the signed transport is usable regardless of
      #    whether Hydra is in play.
      Cartel.Adapters.Transport.NonceTable
    ]

    signing_children = signing_children(signing_backend, config, pubsub_name)

    health_child = [
      {Cartel.Health.HealthMonitor,
       transport: Cartel.Adapters.Transport,
       pubsub: pubsub_name,
       node_id: config.node_id,
       heartbeat_ms: Keyword.get(opts, :heartbeat_ms, 5_000),
       threshold: config.t}
    ]

    children = base_children ++ signing_children ++ health_child

    Supervisor.init(children, strategy: :rest_for_one, max_restarts: 5, max_seconds: 30)
  end

  # Hydra mode: full FROST integration. PubSub registry is started by
  # Hydra.Supervisor; ThresholdSigner uses it.
  defp signing_children(:hydra, config, pubsub_name) do
    [
      Cartel.Adapters.Store,
      {Hydra.Supervisor,
       transport: Cartel.Adapters.Transport,
       store: Cartel.Adapters.Store,
       signer_id: config.node_id,
       n: config.n,
       t: config.t,
       pubsub_name: pubsub_name,
       dkg_transport_secret: config.dkg_transport_secret},
      {Cartel.Events.Bridge, pubsub: pubsub_name, product_module: config.product_module},
      Cartel.Bootstrap
    ]
  end

  # No-signing-backend mode: skip Hydra entirely. Start a bare Registry
  # so HealthMonitor (and the product's own signer, if any) has a topic
  # bus to publish federation events on.
  defp signing_children(:none, _config, pubsub_name) do
    [
      %{
        id: pubsub_name,
        start: {Registry, :start_link, [[keys: :duplicate, name: pubsub_name]]}
      }
    ]
  end

  defp signing_children(other, _config, _pubsub_name) do
    raise ArgumentError,
          "Cartel: signing_backend must be :hydra or :none, got: #{inspect(other)}"
  end
end
