defmodule Cartel.Events.Bus do
  @moduledoc """
  Registry-based event publish/subscribe for federation events.

  Wraps `Registry` to provide topic-based pub/sub. Events arrive as
  `{Cartel.Events.Bus, topic, event}` tuples in the subscriber's
  `handle_info/2`.

  Used by `Cartel.Health.HealthMonitor` to publish `PeerDown`,
  `PeerRecovered`, `QuorumLost`, and `QuorumRestored` events.
  Products subscribe to a registry name they configure (default
  `Cartel.Events.Bus.Registry`) and consume those events on their
  own EventBus or via direct `handle_info/2`.

  ## Usage

      def init(_) do
        Cartel.Events.Bus.subscribe(MyApp.FederationBus, :quorum)
        {:ok, %{}}
      end

      def handle_info({Cartel.Events.Bus, :quorum, event}, state) do
        # ...
        {:noreply, state}
      end
  """

  @doc "Returns a child spec for the underlying Registry."
  @spec child_spec(keyword()) :: Supervisor.child_spec()
  def child_spec(opts) do
    name = Keyword.fetch!(opts, :name)

    %{
      id: name,
      start: {Registry, :start_link, [[keys: :duplicate, name: name]]}
    }
  end

  @doc "Subscribes the calling process to a topic."
  @spec subscribe(atom(), atom()) :: {:ok, pid()} | {:error, term()}
  def subscribe(registry, topic) do
    Registry.register(registry, topic, [])
  end

  @doc "Publishes an event to all subscribers of the given topic."
  @spec publish(atom(), atom(), term()) :: :ok
  def publish(registry, topic, event) do
    Registry.dispatch(registry, topic, fn entries ->
      for {pid, _value} <- entries do
        send(pid, {__MODULE__, topic, event})
      end
    end)
  end
end
