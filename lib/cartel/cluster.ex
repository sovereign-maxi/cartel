defmodule Cartel.Cluster do
  @moduledoc false

  use GenServer

  require Logger

  @connect_interval_ms 5_000
  @healthy_check_interval_ms 30_000

  @spec start_link(keyword()) :: GenServer.on_start()
  def start_link(opts) do
    GenServer.start_link(__MODULE__, opts, name: __MODULE__)
  end

  @impl GenServer
  def init(opts) do
    peers = Keyword.get(opts, :peers, [])

    if peers == [] do
      Logger.info("Cluster: single-node mode, no peers to connect")
      :ignore
    else
      Logger.info("Cluster: will connect to #{length(peers)} peers")
      send(self(), :connect)
      {:ok, %{peers: peers}}
    end
  end

  @impl GenServer
  def handle_info(:connect, state) do
    connected = Node.list()

    missing = Enum.reject(state.peers, fn peer -> peer in connected end)

    for peer <- missing do
      case Node.connect(peer) do
        true ->
          Logger.info("Cluster: connected to #{peer}")

        false ->
          Logger.debug("Cluster: #{peer} not reachable yet")

        :ignored ->
          Logger.warning("Cluster: node not alive, cannot connect to #{peer}")
      end
    end

    # Always schedule the next check; peers can disconnect at any time.
    interval = if Enum.empty?(missing), do: @healthy_check_interval_ms, else: @connect_interval_ms
    Process.send_after(self(), :connect, interval)

    {:noreply, state}
  end
end
