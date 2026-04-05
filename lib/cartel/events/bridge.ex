defmodule Cartel.Events.Bridge do
  @moduledoc """
  Bridges Hydra PubSub events to the product's EventBus.

  Subscribes to all Hydra event topics, passes each event through
  the product's `translate_event/1` callback, and publishes the
  resulting product events to the product's EventBus.
  """

  use GenServer

  require Logger

  @topics [:signing, :peer, :quorum]

  @spec start_link(keyword()) :: GenServer.on_start()
  def start_link(opts) do
    GenServer.start_link(__MODULE__, opts, name: __MODULE__)
  end

  @impl GenServer
  def init(opts) do
    pubsub = Keyword.fetch!(opts, :pubsub)
    product_module = Keyword.fetch!(opts, :product_module)

    for topic <- @topics do
      Hydra.PubSub.subscribe(pubsub, topic)
    end

    {:ok, %{pubsub: pubsub, product_module: product_module}}
  end

  @impl GenServer
  def handle_info({Hydra.PubSub, _topic, event}, state) do
    product_events =
      try do
        state.product_module.translate_event(event)
      catch
        kind, reason ->
          Logger.warning("Bridge: translate_event crashed (#{kind}): #{inspect(reason)}")
          []
      end

    event_bus = state.product_module.event_bus()

    Enum.each(product_events, fn product_event ->
      try do
        event_bus.publish(product_event)
      catch
        kind, reason ->
          Logger.warning("Bridge: failed to publish event (#{kind}): #{inspect(reason)}")
      end
    end)

    {:noreply, state}
  end

  def handle_info(_msg, state), do: {:noreply, state}
end
