defmodule Cartel.Bootstrap do
  @moduledoc """
  Coordinates federation startup.

  Verifies that the BEAM cluster is established (all peers connected)
  and sets federation status to operational. Key generation runs
  offline via `scripts/keygen.exs`; there is no DKG ceremony at boot.
  """

  use GenServer

  require Logger

  @mesh_wait_interval_ms 5_000
  @mesh_max_wait_ms 120_000

  # --- Public API ---

  @spec start_link(keyword()) :: GenServer.on_start()
  def start_link(opts) do
    GenServer.start_link(__MODULE__, opts, name: Keyword.get(opts, :name, __MODULE__))
  end

  @spec phase(GenServer.server()) :: :idle | :complete | :failed
  def phase(server \\ __MODULE__) do
    GenServer.call(server, :phase)
  end

  @spec initiate(Cartel.Config.t(), GenServer.server()) ::
          {:ok, map()} | {:error, atom(), term()}
  def initiate(config, server \\ __MODULE__) do
    GenServer.call(server, {:initiate, config}, @mesh_max_wait_ms + 30_000)
  end

  # --- GenServer Callbacks ---

  @impl GenServer
  def init(_opts) do
    {:ok, %{phase: :idle}}
  end

  @impl GenServer
  def handle_call(:phase, _from, state) do
    {:reply, state.phase, state}
  end

  def handle_call({:initiate, _config}, _from, %{phase: :complete} = state) do
    {:reply, {:ok, %{}}, state}
  end

  def handle_call({:initiate, config}, _from, state) do
    Logger.info("Bootstrap: verifying federation (n=#{config.n}, t=#{config.t})")

    result =
      with {:ok, _mesh} <- phase_mesh(config) do
        Logger.info("Bootstrap: federation verified, status=operational")
        {:ok, %{}}
      end

    case result do
      {:ok, data} ->
        {:reply, {:ok, data}, %{state | phase: :complete}}

      {:error, reason} ->
        Logger.error("Bootstrap: failed: #{inspect(reason)}")
        {:reply, {:error, :mesh, reason}, %{state | phase: :failed}}
    end
  end

  # --- Mesh verification ---

  defp phase_mesh(%{n: 1}) do
    Logger.info("Bootstrap: single-node mode, no peers to wait for")
    {:ok, :single_node}
  end

  defp phase_mesh(config) do
    Logger.info("Bootstrap: waiting for #{config.n - 1} peers")
    wait_for_mesh(config, 0)
  end

  defp wait_for_mesh(_config, elapsed) when elapsed >= @mesh_max_wait_ms do
    Logger.error("Bootstrap: mesh timeout after #{elapsed}ms")
    {:error, :mesh_timeout}
  end

  defp wait_for_mesh(config, elapsed) do
    # Count only configured guardian nodes — a raw Node.list() count
    # would let an operator remsh shell or any cookie-authenticated
    # node complete the mesh "verification" while real peers are down.
    connected = length(Cartel.guardian_only(config.peer_nodes, Node.list()))
    needed = config.n - 1

    if connected >= needed do
      Logger.info("Bootstrap: mesh established (#{connected}/#{needed} guardian peers)")
      {:ok, :mesh_ready}
    else
      Logger.info("Bootstrap: waiting for guardian peers (#{connected}/#{needed})...")
      Process.sleep(@mesh_wait_interval_ms)
      wait_for_mesh(config, elapsed + @mesh_wait_interval_ms)
    end
  end
end
