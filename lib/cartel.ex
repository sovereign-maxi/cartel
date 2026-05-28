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
  alias Cartel.Health.HealthMonitor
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

  @doc "Returns the list of currently connected peer node names."
  @spec connected_peers() :: [atom()]
  def connected_peers do
    Node.list()
  end

  @doc "Returns the count of connected peer nodes."
  @spec connected_count() :: non_neg_integer()
  def connected_count do
    length(Node.list())
  end

  @doc "Returns true if the federation has quorum."
  @spec quorum?() :: boolean()
  def quorum? do
    config = CartelSupervisor.config()
    connected_count() + 1 >= config.t
  catch
    kind, reason ->
      Logger.debug("quorum? check failed (#{kind}): #{inspect(reason)}")
      false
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
    HealthMonitor.peer_status(peer_id) == :online
  end

  @doc "Returns the count of offline peers from the health monitor."
  @spec offline_peer_count() :: non_neg_integer()
  def offline_peer_count do
    peers_online = HealthMonitor.online_count()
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
