defmodule Cartel.Adapters.Transport.Nonce do
  @moduledoc """
  Owns the named ETS table used by `Cartel.Adapters.Transport` for
  message-nonce replay protection.

  Lives in its own tiny GenServer so the signed transport works
  independently of whatever signing backend the product wires on
  top of cartel (heartbeats and product-level federation messaging
  both go through Transport regardless).

  The table itself is `:set, :public, :named_table`; Transport
  performs all reads and writes directly via the table name.
  """

  use GenServer

  @table Cartel.Adapters.Transport.Nonces

  @spec start_link(keyword()) :: GenServer.on_start()
  def start_link(_opts \\ []) do
    GenServer.start_link(__MODULE__, [], name: __MODULE__)
  end

  @impl GenServer
  def init(_opts) do
    case :ets.info(@table) do
      :undefined ->
        :ets.new(@table, [:set, :public, :named_table])

      _existing ->
        :ok
    end

    {:ok, %{}}
  end
end
