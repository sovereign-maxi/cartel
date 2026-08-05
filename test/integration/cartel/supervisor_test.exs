defmodule Cartel.SupervisorIntegrationTest do
  @moduledoc """
  Boots `Cartel.Supervisor` and verifies the federation supervision
  tree lands with the chain-agnostic primitives Cartel owns.
  """

  use ExUnit.Case, async: false

  defmodule TestProduct do
    use Cartel.Product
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
      assert Cartel.Key.Store in ids
      assert Cartel.Health.Monitor in ids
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

  describe "quorum? and connected_guardian_peers/0" do
    test "quorum? counts only configured peer_nodes, not raw Node.list()" do
      # Threshold 2, three-node federation. Without any peer_nodes
      # configured, quorum? must NOT be true just because raw
      # Node.list() has connected shells attached — an operator
      # remsh during a double-peer outage historically inflated
      # this count and re-opened liability intake.
      opts =
        config_opts(
          n: 3,
          t: 2,
          node_id: 1,
          peer_public_keys: %{
            2 => :crypto.strong_rand_bytes(32),
            3 => :crypto.strong_rand_bytes(32)
          },
          peer_nodes: %{2 => :phantom_guardian_2@nohost, 3 => :phantom_guardian_3@nohost}
        )

      {:ok, _pid} = Cartel.Supervisor.start_link(opts)

      # Neither phantom guardian is actually reachable. connected_guardian_peers
      # returns []; connected_guardian_count is 0; quorum? requires
      # (0 + 1) >= 2 == false.
      assert Cartel.connected_guardian_peers() == []
      assert Cartel.connected_guardian_count() == 0
      refute Cartel.quorum?()
    end

    test "connected_peers/0 shows the raw distribution view (unfiltered)" do
      # Diagnostic-only surface — includes anything that completed
      # distribution auth. Used by dashboards, NOT by quorum?.
      opts = config_opts()
      {:ok, _pid} = Cartel.Supervisor.start_link(opts)

      # Raw view. `Node.list()` returns []; we just prove the API
      # doesn't crash and returns a list regardless of guardian
      # configuration.
      assert is_list(Cartel.connected_peers())
    end
  end
end
