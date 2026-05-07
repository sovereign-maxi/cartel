defmodule Cartel.Adapters.Transport.NonceTable do
  @moduledoc """
  Owns the named ETS table used by `Cartel.Adapters.Transport` for
  message-nonce replay protection.

  Lives in its own tiny GenServer (rather than inside `Adapters.Store`)
  so the signed transport works regardless of which signing backend
  is in use. `:hydra` mode uses Transport for FROST messaging; `:none`
  mode uses Transport for product-level federation messaging
  (e.g. peer-to-peer Monero multisig coordination).

  The table itself is `:set, :public, :named_table` — Transport
  performs all reads/writes directly via the table name.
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
