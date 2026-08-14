defmodule Cartel do
  @moduledoc """
  BEAM federation orchestration: cluster mesh, signed transport,
  encrypted key storage, peer health.

  Cartel is chain-agnostic. Products plug in their own signing
  backend (FROST via `hydra`, Monero multisig via `darks`, or
  anything else) on top of the federation primitives this package
  provides. Inter-node communication runs on BEAM distribution.

  ## Architecture

      Product   :  domain logic + chain-specific signing wiring
        |
      Cartel    :  federation orchestration (this package)
  """

  alias Cartel.Adapters.Transport
  alias Cartel.Health.Monitor
  alias Cartel.Supervisor, as: CartelSupervisor

  require Logger

  @doc "Returns the current federation status."
  @spec status() :: :bootstrapping | :active | :degraded | :halted
  def status do
    case GenServer.whereis(CartelSupervisor) do
      nil -> :halted
      _pid -> get_status()
    end
  end

  @doc """
  Returns the list of BEAM nodes currently visible on the
  distribution mesh.

  This is the RAW `Node.list()` view — it includes operator
  `--remsh` shells, ad-hoc developer nodes, and anything else that
  completed mTLS + cookie auth. Use this for connectivity
  diagnostics; for quorum decisions call `connected_guardian_peers/0`
  which filters to the CONFIGURED peer set.
  """
  @spec connected_peers() :: [atom()]
  def connected_peers do
    Node.list()
  end

  @doc "Count of raw BEAM nodes on the distribution mesh (diagnostic only)."
  @spec connected_count() :: non_neg_integer()
  def connected_count do
    length(Node.list())
  end

  @doc """
  Returns the subset of `Node.list()` that appears in the configured
  federation `peer_nodes` map. This is the quorum-eligible set —
  operator remsh shells, dev iex nodes, and anything else that
  isn't a pre-declared guardian are excluded even if they've
  completed distribution auth.

  Empty when Cartel isn't running yet.
  """
  @spec connected_guardian_peers() :: [atom()]
  def connected_guardian_peers do
    guardians = configured_guardian_nodes()

    for peer <- Node.list(), MapSet.member?(guardians, peer), do: peer
  rescue
    _error -> []
  catch
    :exit, _reason -> []
  end

  @doc "Count of connected peers that ARE configured guardians."
  @spec connected_guardian_count() :: non_neg_integer()
  def connected_guardian_count, do: length(connected_guardian_peers())

  @doc false
  @spec guardian_only(map(), [atom()]) :: [atom()]
  def guardian_only(peer_nodes, connected) do
    configured = MapSet.new(Map.values(peer_nodes))
    Enum.filter(connected, &MapSet.member?(configured, &1))
  end

  @doc """
  Returns true if enough CONFIGURED guardians are reachable to meet
  the signing threshold.

  Historical bug: this counted `length(Node.list()) + 1 >= t`, so
  any BEAM node that completed distribution auth — including an
  operator `--remsh` shell — inflated the count. An operator
  attaching during a double-peer outage (exactly when they'd
  attach) then satisfied quorum on paper while zero real
  counterparties were reachable, re-opening liability intake and
  the signing loop.

  Now: counts only nodes that appear in `config.peer_nodes` — the
  pre-declared federation peer list — plus self.
  """
  @spec quorum?() :: boolean()
  def quorum? do
    config = CartelSupervisor.config()
    connected_guardian_count() + 1 >= config.t
  catch
    kind, reason ->
      Logger.debug("quorum? check failed (#{kind}): #{inspect(reason)}")
      false
  end

  # Snapshot the configured guardian atoms from the current Cartel
  # config. Returns an empty MapSet if the supervisor isn't up yet
  # (during boot, before children start) — CartelSupervisor.config/0
  # raises without a Cartel supervision tree; the rescue turns that
  # into an empty set.
  defp configured_guardian_nodes do
    CartelSupervisor.config().peer_nodes |> Map.values() |> MapSet.new()
  rescue
    _error -> MapSet.new()
  catch
    :exit, _reason -> MapSet.new()
  end

  @doc "Broadcasts a message to all connected peer nodes."
  @spec broadcast(type :: term(), payload :: term()) :: :ok
  def broadcast(type, payload) do
    Transport.broadcast(type, payload)
  end

  @doc "Sends a message to a specific peer."
  @spec send_to(peer_id :: pos_integer(), type :: term(), payload :: term()) ::
          :ok | {:error, term()}
  def send_to(peer_id, type, payload) do
    Transport.send_message(peer_id, type, payload)
  end

  @doc "Checks if a peer is active (online per the health monitor)."
  @spec peer_active?(term()) :: boolean()
  def peer_active?(peer_id) do
    Monitor.peer_status(peer_id) == :online
  end

  @doc "Returns the count of offline peers from the health monitor."
  @spec offline_peer_count() :: non_neg_integer()
  def offline_peer_count do
    peers_online = Monitor.online_count()
    config = CartelSupervisor.config()
    # online_count excludes self, so total online = peers + 1 (self).
    max(config.n - peers_online - 1, 0)
  rescue
    _error -> 0
  catch
    :exit, _reason -> 0
  end

  @doc """
  Returns the federation config with private key material redacted
  when the caller isn't local to this BEAM. `signing_key` becomes
  `{:redacted, public_key}` (public half preserved for verify
  paths); `encryption_key` becomes `:redacted` (symmetric secret,
  no public half). A cookie compromise on a peer therefore cannot
  hoist the local node's Ed25519 private key or the keystore
  master key via `:rpc.call(node, Cartel, :config, [])`.

  Local (same-BEAM) callers see the full config so internal
  consumers that need private material (Transport signing,
  Key.Store master-key access) continue to work without a
  refactor. This is defence-in-depth — the private material still
  lives in `Cartel.Supervisor.ConfigAgent`, callable from any
  local process — but it closes the primary remote exfiltration
  path the audit flagged.

  Follow-up scope: move keys into dedicated `Cartel.SigningKey`
  and `Cartel.EncryptionKey` GenServers with sign-only /
  decrypt-only APIs so private material is never exposed via any
  getter, local OR remote.
  """
  @spec config() :: Cartel.Config.t()
  def config do
    full = CartelSupervisor.config()

    if remote_caller?() do
      redact_secrets(full)
    else
      full
    end
  end

  # A remote caller reaches this function via `:rpc.call` — the
  # spawned BEAM process runs on the local node but its group
  # leader is on the caller's node. `Node.self()` returned by the
  # group leader identifies the caller. Any process whose group
  # leader lives on a different node is a remote caller.
  #
  # Note: this is a defence layer, not an authenticator. A
  # sufficiently determined caller can spawn a local proxy
  # process. The genuine fix is the sign-only GenServer refactor;
  # this gate closes the naive `:rpc.call(node, Cartel, :config, [])`
  # path documented in the audit report.
  defp remote_caller? do
    node(:erlang.group_leader()) != node()
  rescue
    _error -> false
  end

  # Blanks the private halves of the Config struct's key material.
  # `signing_key` becomes `{:redacted, public_key}` — the public
  # half stays visible so `Cartel.Config.public_key/1` still works
  # for verifying peers and for `PerpWalk.Federation.Keys` to
  # assemble the pinned pubkey registry. `encryption_key` is a
  # symmetric secret with no public half — fully redacted. Peer
  # nodes see the same schema they always did (n, t, node_id,
  # peer_public_keys, peer_nodes, data_dir) with sentinel values
  # replacing the private material.
  defp redact_secrets(%Cartel.Config{} = c) do
    {_priv, pub} = c.signing_key
    %{c | signing_key: {:redacted, pub}, encryption_key: :redacted}
  end

  defp get_status do
    case Cartel.Bootstrap.phase() do
      :complete -> :active
      :failed -> :halted
      _phase -> :bootstrapping
    end
  rescue
    _error -> :halted
  catch
    :exit, _reason -> :halted
  end
end
