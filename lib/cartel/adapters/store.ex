defmodule Cartel.Adapters.Store do
  @moduledoc """
  Implements `Hydra.Store` behaviour using ETS for configs
  and `Cartel.KeyStore` for encrypted key shares.
  """

  @behaviour Hydra.Store

  use GenServer

  @spec start_link(keyword()) :: GenServer.on_start()
  def start_link(_opts \\ []) do
    GenServer.start_link(__MODULE__, [], name: __MODULE__)
  end

  @impl GenServer
  def init(_opts) do
    case :ets.info(Cartel.Adapters.Store.Configs) do
      :undefined ->
        :ets.new(Cartel.Adapters.Store.Configs, [
          :set,
          :public,
          :named_table,
          read_concurrency: true
        ])

      _existing ->
        :ok
    end

    # Transport's nonce table is owned by Cartel.Adapters.Transport.NonceTable
    # (always-on) so the signed transport works under any signing_backend.

    {:ok, %{}}
  end

  # --- Hydra.Store callbacks ---

  @impl Hydra.Store
  def store_key_share(label, share) do
    Cartel.KeyStore.store(label, share)
  end

  @impl Hydra.Store
  def load_key_share(label) do
    Cartel.KeyStore.load(label)
  end

  @impl Hydra.Store
  def delete_key_share(label) do
    Cartel.KeyStore.delete(label)
  end

  @impl Hydra.Store
  def store_config(config) do
    :ets.insert(Cartel.Adapters.Store.Configs, {config.dkg_epoch, config})
    :ok
  end

  @impl Hydra.Store
  def get_config(epoch) do
    case :ets.lookup(Cartel.Adapters.Store.Configs, epoch) do
      [{^epoch, config}] -> {:ok, config}
      [] -> {:error, :not_found}
    end
  end

  @impl Hydra.Store
  def latest_config do
    case :ets.tab2list(Cartel.Adapters.Store.Configs) do
      [] -> {:error, :not_found}
      configs -> {:ok, configs |> Enum.map(fn {_e, c} -> c end) |> Enum.max_by(& &1.dkg_epoch)}
    end
  end

  @impl Hydra.Store
  def config_history do
    configs =
      Cartel.Adapters.Store.Configs
      |> :ets.tab2list()
      |> Enum.map(fn {_e, c} -> c end)
      |> Enum.sort_by(& &1.dkg_epoch)

    {:ok, configs}
  end
end
