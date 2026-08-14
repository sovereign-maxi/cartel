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

    test "arms the health monitor with configured peer ids" do
      peer2_pub =
        Cartel.Config.derive_public_key("peer2-supervisor-test-passphrase-long!", 2)

      opts =
        config_opts(
          n: 2,
          t: 2,
          peer_public_keys: %{2 => peer2_pub},
          peer_nodes: %{2 => :peer2@localhost}
        )

      assert {:ok, _pid} = Cartel.Supervisor.start_link(opts)

      state = :sys.get_state(Cartel.Health.Monitor)
      assert state.known_peer_ids == MapSet.new([2])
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

  describe "config/0 remote-caller redaction" do
    test "local call returns the full config with private key material" do
      opts = config_opts()
      {:ok, _pid} = Cartel.Supervisor.start_link(opts)

      config = Cartel.config()

      assert {priv, pub} = config.signing_key
      assert is_binary(priv) and byte_size(priv) == 32
      assert is_binary(pub) and byte_size(pub) == 32
      assert is_binary(config.encryption_key)
      assert byte_size(config.encryption_key) == 32
    end

    test "remote-caller via :rpc.call returns the redacted config" do
      # `:rpc.call` from a real distributed node runs the callable
      # in a spawned local proxy whose group_leader is the caller's
      # node. `Node.self()` returns `:nonode@nohost` in a non-
      # distributed test BEAM, so we can't simulate a real remote
      # peer here — the test-BEAM is not distributed. Skip when
      # unclustered so the assertion is meaningful when the harness
      # runs `--sname` / `--name`.
      opts = config_opts()
      {:ok, _pid} = Cartel.Supervisor.start_link(opts)

      if node() == :nonode@nohost do
        # Distribution not up — the runtime treats the local process
        # as local and returns the full config. Assert that behaviour
        # explicitly so an operator can spot when clustering is off.
        assert %Cartel.Config{signing_key: {priv, _pub}} = Cartel.config()
        assert is_binary(priv)
      else
        # Distribution up — RPC-to-self is treated as a remote call.
        config = :rpc.call(node(), Cartel, :config, [])
        assert {:redacted, pub} = config.signing_key
        assert is_binary(pub) and byte_size(pub) == 32
        assert config.encryption_key == :redacted
      end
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
