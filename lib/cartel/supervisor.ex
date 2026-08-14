defmodule Cartel.Supervisor do
  @moduledoc """
  Top-level supervisor for the Cartel federation runtime.

  Products start this supervisor in their application tree:

      {Cartel.Supervisor, Application.get_all_env(:cartel)}

  Cartel is signing-protocol-agnostic. Products wire their own
  signing backend on top — Monero multisig via `darks`, FROST
  via `hydra`, anything else — by starting whatever supervisors
  that backend requires alongside this one. Cartel provides only
  the federation primitives: cluster mesh, signed transport,
  encrypted key store, peer health, an events bus.

  ## Supervision tree (rest_for_one)

    1. Config Agent: validated runtime configuration
    2. Cluster: BEAM distribution peer connector
    3. KeyStore: encrypted key share persistence
    4. Adapters.Transport.Nonce: ETS table for replay protection
    5. Cartel.Events.Bus registry: event distribution
    6. Bootstrap: mesh-readiness signal (idle until product calls `initiate/2`)
    7. Health.HealthMonitor: heartbeat-based liveness + quorum tracking

  Inter-node communication runs on BEAM distribution; Erlang
  handles the clustering layer natively.
  """

  use Supervisor

  require Logger

  @default_pubsub_name Cartel.Events.Bus.Registry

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

    Logger.info(
      "Supervisor: starting federation (n=#{config.n}, t=#{config.t}, id=#{config.node_id})"
    )

    pubsub_name = Keyword.get(opts, :pubsub_name, @default_pubsub_name)

    peers =
      opts
      |> Keyword.get(:peers, [])
      # Peer node names from trusted config — atom creation is intentional.
      # credo:disable-for-next-line Credo.Check.Warning.UnsafeToAtom
      |> Enum.map(fn p -> if is_binary(p), do: String.to_atom(p), else: p end)

    children = [
      # 1. Config agent
      %{
        id: __MODULE__.ConfigAgent,
        start: {Agent, :start_link, [fn -> config end, [name: __MODULE__.ConfigAgent]]}
      },

      # 2. Cluster connector
      {Cartel.Cluster, peers: peers},

      # 3. Key store (receives pre-derived encryption key, never the raw passphrase)
      {Cartel.Key.Store, encryption_key: config.encryption_key, data_dir: config.data_dir},

      # 4. Transport nonce table for replay protection
      Cartel.Adapters.Transport.Nonce,

      # 5. Events bus (Registry-based pub/sub for federation events)
      {Cartel.Events.Bus, name: pubsub_name},

      # 6. Bootstrap (idle until product calls Cartel.Bootstrap.initiate/2)
      Cartel.Bootstrap,

      # 7. Health monitor
      {Cartel.Health.Monitor,
       transport: Cartel.Adapters.Transport,
       pubsub: pubsub_name,
       node_id: config.node_id,
       heartbeat_ms: Keyword.get(opts, :heartbeat_ms, 5_000),
       threshold: config.t,
       peer_ids: Map.keys(config.peer_nodes)}
    ]

    Supervisor.init(children, strategy: :rest_for_one, max_restarts: 5, max_seconds: 30)
  end
end
