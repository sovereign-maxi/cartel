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

  @doc "Returns the federation config."
  @spec config() :: Cartel.Config.t()
  def config do
    CartelSupervisor.config()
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
