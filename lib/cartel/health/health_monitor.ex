defmodule Cartel.Health.HealthMonitor do
  @moduledoc """
  Heartbeat-based liveness detection for cluster peers.

  Sends heartbeats at a configurable interval to all peers via `Transport`
  and monitors responses to detect offline nodes. Publishes `PeerDown`,
  `PeerRecovered`, `QuorumLost`, and `QuorumRestored` events via
  `Cartel.Events.Bus`.

  ## Options

  * `:transport`: module implementing `Cartel.Transport` (required)
  * `:pubsub`: registry name for the `Cartel.Events.Bus` (required)
  * `:node_id`: this node's ID (required)
  * `:heartbeat_ms`: heartbeat interval in milliseconds (default: 5_000)
  * `:threshold`: quorum threshold (default: 1)
  * `:peer_ids`: list of known peer IDs (default: [])
  * `:name`: GenServer name (default: `__MODULE__`)
  """

  use GenServer

  alias Cartel.Events
  alias Cartel.Events.Bus

  require Logger

  @min_heartbeat_interval_ms 5_000
  @degraded_after_ms 10_000
  @offline_after_ms 15_000

  # --- Public API ---

  @spec start_link(keyword()) :: GenServer.on_start()
  def start_link(opts) do
    GenServer.start_link(__MODULE__, opts, name: Keyword.get(opts, :name, __MODULE__))
  end

  @doc "Returns list of currently online peer IDs."
  @spec online_peers(GenServer.server()) :: [binary()]
  def online_peers(server \\ __MODULE__) do
    GenServer.call(server, :online_peers)
  end

  @doc "Returns peer status: :online, :degraded, :offline, or :unknown."
  @spec peer_status(binary(), GenServer.server()) :: atom()
  def peer_status(peer_id, server \\ __MODULE__) do
    GenServer.call(server, {:peer_status, peer_id})
  end

  @doc "Returns count of online peers."
  @spec online_count(GenServer.server()) :: non_neg_integer()
  def online_count(server \\ __MODULE__) do
    GenServer.call(server, :online_count)
  end

  # --- GenServer Callbacks ---

  @impl GenServer
  def init(opts) do
    transport = Keyword.fetch!(opts, :transport)
    pubsub = Keyword.fetch!(opts, :pubsub)
    node_id = Keyword.fetch!(opts, :node_id)
    interval = max(Keyword.get(opts, :heartbeat_ms, 5_000), @min_heartbeat_interval_ms)
    threshold = Keyword.get(opts, :threshold, 1)

    degraded_after_ms = Keyword.get(opts, :degraded_after_ms, @degraded_after_ms)
    offline_after_ms = Keyword.get(opts, :offline_after_ms, @offline_after_ms)

    known_ids =
      opts
      |> Keyword.get(:peer_ids, [])
      |> Enum.reject(&(&1 == node_id))
      |> MapSet.new()

    schedule_heartbeat(interval)

    {:ok,
     %{
       transport: transport,
       pubsub: pubsub,
       own_id: node_id,
       interval_ms: interval,
       threshold: threshold,
       degraded_after_ms: degraded_after_ms,
       offline_after_ms: offline_after_ms,
       peers: %{},
       quorum_state: :ok,
       last_heartbeat: %{},
       known_peer_ids: known_ids
     }}
  end

  @impl GenServer
  def handle_info(:heartbeat, state) do
    heartbeat = %{node_id: state.own_id, uptime: System.monotonic_time(:second)}

    try do
      state.transport.broadcast(:heartbeat, heartbeat)
    rescue
      e ->
        Logger.warning("HealthMonitor: heartbeat broadcast failed: #{inspect(e)}")
    end

    state = evaluate_peers(state)

    schedule_heartbeat(state.interval_ms)
    {:noreply, state}
  end

  def handle_info({:federation_message, from, :heartbeat, _payload}, state)
      when from != state.own_id do
    if known_peer?(from, state) do
      now = System.monotonic_time(:millisecond)
      never = now - @min_heartbeat_interval_ms - 1
      last = Map.get(state.last_heartbeat, from, never)

      if now - last < @min_heartbeat_interval_ms do
        Logger.debug("HealthMonitor: rate limiting heartbeat from #{from}")
        {:noreply, state}
      else
        state = put_in(state.last_heartbeat[from], now)
        do_handle_heartbeat(from, state)
      end
    else
      Logger.debug("HealthMonitor: ignoring heartbeat from unknown peer #{inspect(from)}")
      {:noreply, state}
    end
  end

  def handle_info({:federation_message, _from, _type, _payload}, state), do: {:noreply, state}
  def handle_info(_msg, state), do: {:noreply, state}

  @impl GenServer
  def terminate(reason, state) do
    if state.quorum_state == :lost do
      Logger.warning(
        "HealthMonitor: shutting down while quorum is lost (reason: #{inspect(reason)})"
      )
    end

    :ok
  end

  @impl GenServer
  def handle_call(:online_peers, _from, state) do
    online =
      state.peers
      |> Enum.filter(fn {_id, status} -> status == :online end)
      |> Enum.map(fn {id, _status} -> id end)

    {:reply, online, state}
  end

  def handle_call({:peer_status, peer_id}, _from, state) do
    {:reply, Map.get(state.peers, peer_id, :unknown), state}
  end

  def handle_call(:online_count, _from, state) do
    count = Enum.count(state.peers, fn {_id, status} -> status == :online end)
    {:reply, count, state}
  end

  # --- Private ---

  defp do_handle_heartbeat(from, state) do
    prev_status = Map.get(state.peers, from, :unknown)

    if prev_status in [:offline, :unknown] do
      notify(state, :peer, %Events.PeerRecovered{
        peer_id: from,
        timestamp: DateTime.utc_now()
      })
    end

    updated_peers = Map.put(state.peers, from, :online)
    {:noreply, check_quorum(%{state | peers: updated_peers})}
  end

  # Before config is applied, known_peer_ids is empty and we accept
  # heartbeats from any peer. Once populated, only listed peers are
  # accepted. Safe because heartbeats only update liveness status.
  defp known_peer?(peer_id, state) do
    MapSet.size(state.known_peer_ids) == 0 or
      MapSet.member?(state.known_peer_ids, peer_id)
  end

  defp evaluate_peers(state) do
    now = System.monotonic_time(:millisecond)

    peers =
      Map.new(state.peers, fn {id, prev_status} ->
        last_seen = Map.get(state.last_heartbeat, id, 0)
        elapsed = now - last_seen

        new_status =
          cond do
            elapsed >= state.offline_after_ms -> :offline
            elapsed >= state.degraded_after_ms -> :degraded
            true -> prev_status
          end

        if prev_status != :offline and new_status == :offline do
          notify(state, :peer, %Events.PeerDown{
            peer_id: id,
            timestamp: DateTime.utc_now()
          })
        end

        {id, new_status}
      end)

    check_quorum(%{state | peers: peers})
  end

  defp check_quorum(state) do
    online = Enum.count(state.peers, fn {_id, status} -> status == :online end)
    total_online = online + 1
    prev_quorum = state.quorum_state

    new_quorum = if total_online >= state.threshold, do: :ok, else: :lost
    state = %{state | quorum_state: new_quorum}

    cond do
      prev_quorum == :ok and new_quorum == :lost ->
        notify(state, :quorum, %Events.QuorumLost{
          online: total_online,
          threshold: state.threshold,
          timestamp: DateTime.utc_now()
        })

        state

      prev_quorum == :lost and new_quorum == :ok ->
        notify(state, :quorum, %Events.QuorumRestored{
          online: total_online,
          threshold: state.threshold,
          timestamp: DateTime.utc_now()
        })

        state

      true ->
        state
    end
  end

  defp notify(state, topic, event) do
    Bus.publish(state.pubsub, topic, event)
  end

  defp schedule_heartbeat(interval) do
    Process.send_after(self(), :heartbeat, interval)
  end
end
