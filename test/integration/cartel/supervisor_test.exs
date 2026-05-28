defmodule Cartel.SupervisorIntegrationTest do
  @moduledoc """
  Boots `Cartel.Supervisor` and verifies the federation supervision
  tree lands with the chain-agnostic primitives Cartel owns.
  """

  use ExUnit.Case, async: false

  defmodule TestProduct do
    use Cartel.Product

    @impl Cartel.Product
    def handle_signing_request(_request, _context), do: {:reject, :not_implemented}

    @impl Cartel.Product
    def on_signature_complete(_request, _signature, _metadata), do: :ok

    @impl Cartel.Product
    def event_bus, do: __MODULE__
  end

  defp config_opts(extra \\ []) do
    suffix = System.unique_integer([:positive])

    base = [
      product_module: TestProduct,
      n: 1,
      t: 1,
      node_id: 1,
      node_passphrase: "supervisor-test-passphrase-long-enough!",
      data_dir: "tmp/cartel_sup_#{suffix}",
      pubsub_name: :"cartel_sup_pubsub_#{suffix}"
    ]

    Keyword.merge(base, extra)
  end

  defp ensure_stopped do
    if pid = Process.whereis(Cartel.Supervisor), do: GenServer.stop(pid, :normal, 5_000)
  rescue
    _e -> :ok
  catch
    :exit, _reason -> :ok
  end

  setup do
    ensure_stopped()
    on_exit(&ensure_stopped/0)
    :ok
  end

  defp child_ids do
    Cartel.Supervisor
    |> Supervisor.which_children()
    |> Enum.map(fn {id, _pid, _type, _modules} -> id end)
  end

  describe "supervision tree" do
    test "starts the chain-agnostic federation primitives" do
      opts = config_opts()

      assert {:ok, _pid} = Cartel.Supervisor.start_link(opts)

      ids = child_ids()
      assert Cartel.KeyStore in ids
      assert Cartel.Health.HealthMonitor in ids
      assert Cartel.Bootstrap in ids
      assert Cartel.Adapters.Transport.Nonce in ids
    end

    test "starts the Events.Bus registry under the configured pubsub name" do
      pubsub = :"cartel_sup_pubsub_#{System.unique_integer([:positive])}"
      opts = config_opts(pubsub_name: pubsub)

      assert {:ok, _pid} = Cartel.Supervisor.start_link(opts)
      assert Process.whereis(pubsub)
    end

    test "config/0 returns the validated Cartel.Config" do
      opts = config_opts()
      {:ok, _pid} = Cartel.Supervisor.start_link(opts)

      assert %Cartel.Config{n: 1, t: 1, node_id: 1} = Cartel.Supervisor.config()
    end
  end
end
