defmodule Cartel do
  @moduledoc """
  Federation orchestration for threshold-signed services.

  Cartel uses BEAM distribution for inter-node communication.
  No custom mesh — Erlang handles clustering natively.

  ## Architecture

      Product                    — domain logic, what gets signed
          |
      Cartel                     — federation orchestration, bootstrap, key storage
          |
      Hydra                      — FROST NIF, DKG math, threshold signing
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

  @doc "Returns the threshold signing public key from Hydra."
  @spec signing_public_key() :: {:ok, binary()} | {:error, term()}
  def signing_public_key do
    Hydra.ThresholdSigner.public_key()
  end

  @doc "Threshold scalar multiplication: computes scalar * secret_key via Hydra."
  @spec threshold_scalar_mul(binary()) :: {:ok, binary()} | {:error, term()}
  def threshold_scalar_mul(scalar) when is_binary(scalar) do
    Hydra.ThresholdSigner.scalar_mul(scalar)
  end

  @doc "Signs a message using threshold signing via Hydra."
  @spec threshold_sign(binary()) :: {:ok, binary()} | {:error, term()}
  def threshold_sign(message) when is_binary(message) do
    Hydra.ThresholdSigner.sign(message)
  end

  @doc """
  Generates a MuSig2 public nonce for round 1 of cooperative signing.

  Returns `{:ok, pub_nonce_hex}` (66-byte nonce, hex-encoded).
  """
  @spec musig2_create_nonce(map()) :: {:ok, String.t()} | {:error, term()}
  def musig2_create_nonce(%{
        our_pubkey: our_pubkey,
        their_pubkey: their_pubkey,
        our_seckey: our_seckey,
        our_index: our_index,
        message: message,
        nonce_seed: nonce_seed
      }) do
    case Hydra.MuSig2.create_nonce(
           our_pubkey,
           their_pubkey,
           our_seckey,
           our_index,
           message,
           nonce_seed
         ) do
      {:ok, nonce} -> {:ok, Base.encode16(nonce, case: :lower)}
      error -> error
    end
  end

  @doc """
  Produces a MuSig2 partial signature for round 2 of cooperative signing.

  Returns `{:ok, {pub_nonce_hex, partial_sig_hex}}`.
  """
  @spec musig2_partial_sign(map()) :: {:ok, {String.t(), String.t()}} | {:error, term()}
  def musig2_partial_sign(%{
        our_pubkey: our_pubkey,
        their_pubkey: their_pubkey,
        our_seckey: our_seckey,
        our_index: our_index,
        counterparty_index: counterparty_index,
        counterparty_nonce: counterparty_nonce,
        message: message,
        nonce_seed: nonce_seed
      }) do
    case Hydra.MuSig2.create_and_sign(
           our_pubkey,
           their_pubkey,
           our_seckey,
           our_index,
           counterparty_index,
           counterparty_nonce,
           message,
           nonce_seed
         ) do
      {:ok, {nonce, sig}} ->
        {:ok, {Base.encode16(nonce, case: :lower), Base.encode16(sig, case: :lower)}}

      error ->
        error
    end
  end

  # --- EC Point Operations ---

  @doc """
  Aggregates two compressed public keys into a MuSig2 x-only key (32 bytes).
  """
  @spec aggregate_pubkeys(binary(), binary()) :: {:ok, binary()} | {:error, term()}
  def aggregate_pubkeys(pubkey_a, pubkey_b) do
    Hydra.MuSig2.aggregate_pubkeys(pubkey_a, pubkey_b)
  end

  @doc """
  Computes a Taproot tweaked output key from an x-only internal key and tweak scalar.

  Returns `{:ok, {x_only_output_key, parity}}` where parity is 0 or 1.
  """
  @spec taproot_tweak_pubkey(binary(), binary()) ::
          {:ok, {binary(), non_neg_integer()}} | {:error, term()}
  def taproot_tweak_pubkey(internal_key, tweak)
      when byte_size(internal_key) == 32 and byte_size(tweak) == 32 do
    # P = lift_x(internal_key) with even y.
    compressed = <<0x02, internal_key::binary-32>>

    # tweak_point = tweak * G.
    with {:ok, g} <- Hydra.Frost.scalar_mult_generator(<<0::248, 1>>),
         {:ok, tweak_point} <- Hydra.Frost.ec_point_mul(g, tweak),
         {:ok, <<prefix, xonly::binary-32>>} <- Hydra.Frost.point_add(compressed, tweak_point) do
      parity = if prefix == 0x03, do: 1, else: 0
      {:ok, {xonly, parity}}
    end
  end

  @doc "Multiplies an EC point by a scalar. Both compressed 33-byte point and 32-byte scalar."
  @spec ec_point_mul(binary(), binary()) :: {:ok, binary()} | {:error, term()}
  def ec_point_mul(point, scalar) do
    Hydra.Frost.ec_point_mul(point, scalar)
  end

  @doc "Adds two compressed EC points (33 bytes each)."
  @spec point_add(binary(), binary()) :: {:ok, binary()} | {:error, term()}
  def point_add(point_a, point_b) do
    Hydra.Frost.point_add(point_a, point_b)
  end

  @doc "Computes the Lagrange coefficient for a signer in the scalar field."
  @spec lagrange_coefficient(pos_integer(), [pos_integer()]) :: {:ok, binary()} | {:error, term()}
  def lagrange_coefficient(signer_index, all_indices) do
    Hydra.Frost.lagrange_coefficient(signer_index, all_indices)
  end

  @doc "Multiplies two scalars modulo the secp256k1 curve order."
  @spec scalar_mul_mod(binary(), binary()) :: {:ok, binary()} | {:error, term()}
  def scalar_mul_mod(a, b), do: Hydra.Frost.scalar_mul_mod(a, b)

  @doc "Adds two scalars modulo the secp256k1 curve order."
  @spec scalar_add_mod(binary(), binary()) :: {:ok, binary()} | {:error, term()}
  def scalar_add_mod(a, b), do: Hydra.Frost.scalar_add_mod(a, b)

  @doc """
  Decompose a MuSig2 session for threshold signing (BIP-327).

  Returns `{:ok, {pub_nonce, nonce_scalar, effective_challenge}}`.
  No secret key needed — the federation computes `challenge * x` via
  threshold scalar multiplication.
  """
  @spec musig2_prepare_threshold_sign(map()) ::
          {:ok, {binary(), binary(), binary()}} | {:error, term()}
  def musig2_prepare_threshold_sign(%{
        our_pubkey: our_pubkey,
        their_pubkey: their_pubkey,
        our_index: our_index,
        counterparty_nonce: counterparty_nonce,
        message: message,
        nonce_seed: nonce_seed
      }) do
    Hydra.MuSig2.prepare_threshold_sign(
      our_pubkey,
      their_pubkey,
      our_index,
      counterparty_nonce,
      message,
      nonce_seed,
      our_pubkey
    )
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
