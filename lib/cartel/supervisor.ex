defmodule Cartel.Supervisor do
  @moduledoc """
  Top-level supervisor for the Cartel federation runtime.

  Products start this supervisor in their application tree:

      {Cartel.Supervisor, Application.get_all_env(:cartel)}

  Uses BEAM distribution for inter-node communication.
  No custom mesh — Erlang handles clustering natively.

  Supervision tree (rest_for_one):
  1. Config Agent — validated runtime configuration
  2. KeyStore — encrypted key share persistence
  3. Adapters.Store — ETS-backed Hydra.Store
  4. Hydra.Supervisor — ThresholdSigner, PubSub
  5. Events.Bridge — Hydra.PubSub → product EventBus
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

    Logger.info(
      "Supervisor: starting federation (n=#{config.n}, t=#{config.t}, id=#{config.node_id})"
    )

    pubsub_name = Keyword.get(opts, :pubsub_name, Hydra.PubSub.Registry)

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
      {Cartel.KeyStore, encryption_key: config.encryption_key, data_dir: config.data_dir},

      # 3. Hydra store adapter
      Cartel.Adapters.Store,

      # 4. Hydra supervisor
      {Hydra.Supervisor,
       transport: Cartel.Adapters.Transport,
       store: Cartel.Adapters.Store,
       signer_id: config.node_id,
       n: config.n,
       t: config.t,
       pubsub_name: pubsub_name,
       dkg_transport_secret: config.dkg_transport_secret},

      # 5. Health monitor (heartbeat-based liveness detection)
      {Cartel.Health.HealthMonitor,
       transport: Cartel.Adapters.Transport,
       pubsub: pubsub_name,
       node_id: config.node_id,
       heartbeat_ms: Keyword.get(opts, :heartbeat_ms, 5_000),
       threshold: config.t},

      # 6. Event bridge
      {Cartel.Events.Bridge, pubsub: pubsub_name, product_module: config.product_module},

      # 7. Bootstrap coordinator (starts idle, awaits initiate/2 call
      #    from the product layer once it detects no active keyset)
      Cartel.Bootstrap
    ]

    Supervisor.init(children, strategy: :rest_for_one, max_restarts: 5, max_seconds: 30)
  end
end
