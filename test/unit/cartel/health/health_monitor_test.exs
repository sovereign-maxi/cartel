defmodule Cartel.Health.HealthMonitorTest do
  @moduledoc "Unit tests for Cartel.Health.HealthMonitor."

  use ExUnit.Case, async: true

  alias Cartel.Health.HealthMonitor

  # --- Helpers ---

  defp unique_name(prefix) do
    :"#{prefix}_#{System.unique_integer([:positive])}"
  end

  defp start_monitor(opts \\ []) do
    own_id = Keyword.get(opts, :node_id, "monitor-own")
    peer_ids = Keyword.get(opts, :peer_ids, [])
    threshold = Keyword.get(opts, :threshold, 2)
    name = unique_name(:monitor)
    pubsub = unique_name(:pubsub)

    # HealthMonitor requires a PubSub registry. Start a minimal one.
    start_supervised!({Registry, keys: :duplicate, name: pubsub})

    {:ok, pid} =
      HealthMonitor.start_link(
        transport: Cartel.Test.MockTransport,
        pubsub: pubsub,
        node_id: own_id,
        heartbeat_ms: 60_000,
        threshold: threshold,
        degraded_after_ms: Keyword.get(opts, :degraded_after_ms, 50),
        offline_after_ms: Keyword.get(opts, :offline_after_ms, 100),
        peer_ids: peer_ids,
        name: name
      )

    on_exit(fn ->
      if Process.alive?(pid), do: GenServer.stop(pid)
    end)

    %{pid: pid, name: name, own_id: own_id}
  end

  defp send_and_sync(pid, msg) do
    send(pid, msg)
    _sync = :sys.get_state(pid)
  end

  defp send_heartbeat(pid, peer) do
    send_and_sync(
      pid,
      {:federation_message, peer, :heartbeat, %{node_id: peer, uptime: 100}}
    )
  end

  defp age_peer(pid, peer, age_ms) do
    :sys.replace_state(pid, fn state ->
      # Update last_heartbeat timestamp to simulate aging
      case Map.get(state.last_heartbeat, peer) do
        nil ->
          state

        _ts ->
          aged_ts = System.monotonic_time(:millisecond) - age_ms
          %{state | last_heartbeat: Map.put(state.last_heartbeat, peer, aged_ts)}
      end
    end)
  end

  defp clear_rate_limit(pid, peer) do
    :sys.replace_state(pid, fn state ->
      %{state | last_heartbeat: Map.delete(state.last_heartbeat, peer)}
    end)
  end

  # --- Heartbeat Reception ---

  describe "heartbeat reception" do
    test "known peer becomes online after heartbeat" do
      %{pid: pid, name: name} = start_monitor(peer_ids: ["monitor-own", "peer-1"])

      send_heartbeat(pid, "peer-1")

      assert HealthMonitor.peer_status("peer-1", name) == :online
    end

    test "multiple peers become online" do
      peers = ["peer-1", "peer-2", "peer-3"]
      all_ids = ["monitor-own" | peers]
      %{pid: pid, name: name} = start_monitor(peer_ids: all_ids, threshold: 3)

      for peer <- peers, do: send_heartbeat(pid, peer)

      assert length(HealthMonitor.online_peers(name)) == 3
      assert HealthMonitor.online_count(name) == 3
    end

    test "accepts heartbeats during bootstrap (empty peer_ids)" do
      %{pid: pid, name: name} = start_monitor(peer_ids: [])

      send_heartbeat(pid, "unknown-peer")

      assert HealthMonitor.peer_status("unknown-peer", name) == :online
    end

    test "unknown peer rejected after config is set" do
      %{pid: pid, name: name} =
        start_monitor(peer_ids: ["monitor-own", "known-peer"])

      send_and_sync(
        pid,
        {:federation_message, "unknown-peer", :heartbeat, %{node_id: "unknown-peer", uptime: 50}}
      )

      assert HealthMonitor.peer_status("unknown-peer", name) == :unknown
    end
  end

  # --- Status Queries ---

  describe "status queries" do
    test "online_peers returns only online IDs" do
      %{pid: pid, name: name} =
        start_monitor(peer_ids: ["monitor-own", "peer-1", "peer-2"])

      send_heartbeat(pid, "peer-1")

      online = HealthMonitor.online_peers(name)
      assert "peer-1" in online
      refute "peer-2" in online
    end

    test "peer_status returns :unknown for unregistered peer" do
      %{name: name} = start_monitor(peer_ids: ["monitor-own"])

      assert HealthMonitor.peer_status("nonexistent", name) == :unknown
    end

    test "online_count counts correctly" do
      %{pid: pid, name: name} =
        start_monitor(peer_ids: ["monitor-own", "p1", "p2", "p3"])

      send_heartbeat(pid, "p1")
      send_heartbeat(pid, "p2")

      assert HealthMonitor.online_count(name) == 2
    end
  end

  # --- Status Transitions ---

  describe "status transitions" do
    test "peer goes degraded after degraded_after_ms" do
      %{pid: pid, name: name} =
        start_monitor(
          peer_ids: ["monitor-own", "peer-1"],
          degraded_after_ms: 30,
          offline_after_ms: 200
        )

      send_heartbeat(pid, "peer-1")
      assert HealthMonitor.peer_status("peer-1", name) == :online

      age_peer(pid, "peer-1", 50)
      send_and_sync(pid, :heartbeat)

      assert HealthMonitor.peer_status("peer-1", name) == :degraded
    end

    test "peer goes offline after offline_after_ms" do
      %{pid: pid, name: name} =
        start_monitor(
          peer_ids: ["monitor-own", "peer-1"],
          degraded_after_ms: 20,
          offline_after_ms: 50
        )

      send_heartbeat(pid, "peer-1")
      age_peer(pid, "peer-1", 100)
      send_and_sync(pid, :heartbeat)

      assert HealthMonitor.peer_status("peer-1", name) == :offline
    end

    test "peer recovers from offline" do
      %{pid: pid, name: name} =
        start_monitor(
          peer_ids: ["monitor-own", "peer-1"],
          degraded_after_ms: 20,
          offline_after_ms: 50
        )

      send_heartbeat(pid, "peer-1")
      age_peer(pid, "peer-1", 100)
      send_and_sync(pid, :heartbeat)
      assert HealthMonitor.peer_status("peer-1", name) == :offline

      clear_rate_limit(pid, "peer-1")
      send_heartbeat(pid, "peer-1")
      assert HealthMonitor.peer_status("peer-1", name) == :online
    end
  end

  # --- Rate Limiting ---

  describe "heartbeat rate limiting" do
    test "rate limits heartbeats from same peer" do
      %{pid: pid, name: name} =
        start_monitor(peer_ids: ["monitor-own", "peer-1"])

      send_heartbeat(pid, "peer-1")
      assert HealthMonitor.peer_status("peer-1", name) == :online

      :sys.replace_state(pid, fn state ->
        peers = Map.put(state.peers, "peer-1", :offline)
        %{state | peers: peers}
      end)

      assert HealthMonitor.peer_status("peer-1", name) == :offline

      send_and_sync(
        pid,
        {:federation_message, "peer-1", :heartbeat, %{node_id: "peer-1", uptime: 2}}
      )

      # Still offline; the heartbeat was rate-limited.
      assert HealthMonitor.peer_status("peer-1", name) == :offline
    end
  end

  # --- Own Heartbeat ---

  describe "own heartbeat ignored" do
    test "heartbeat from own node_id is ignored" do
      %{pid: pid, name: name, own_id: own_id} =
        start_monitor(peer_ids: ["monitor-own", "peer-1"])

      send_and_sync(
        pid,
        {:federation_message, own_id, :heartbeat, %{node_id: own_id, uptime: 1}}
      )

      assert HealthMonitor.peer_status(own_id, name) == :unknown
    end
  end
end

# Minimal mock transport for health monitor tests.
defmodule Cartel.Test.MockTransport do
  @behaviour Cartel.Transport

  @impl Cartel.Transport
  def broadcast(_type, _payload), do: :ok

  @impl Cartel.Transport
  def send_message(_node_id, _type, _payload), do: :ok

  @impl Cartel.Transport
  def connected_peers, do: []
end
