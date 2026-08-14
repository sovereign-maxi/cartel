defmodule Cartel.Adapters.Transport do
  @moduledoc """
  Implements `Cartel.Transport` via BEAM distribution with signed messages.

  Intra-cluster: native Erlang distribution (same cookie, localhost).
  Inter-cluster: Erlang distribution over clearnet IPs.

  ## Authentication

  Every federation message is signed with the sender's Ed25519 key
  (derived from their unique per-node passphrase). The receiver
  verifies the signature using the sender's pre-exchanged public key
  before dispatch. Messages with invalid signatures or stale timestamps
  (>30s) are dropped.

  This provides defense-in-depth beyond the Erlang cookie: even if a
  rogue node joins the BEAM cluster, it cannot forge federation messages
  without a node's passphrase-derived signing key.
  """

  @behaviour Cartel.Transport

  alias Cartel.Supervisor, as: CartelSupervisor

  require Logger

  @max_message_age_seconds 30
  @max_nonce_table_size 100_000
  @nonce_table Cartel.Adapters.Transport.Nonces

  @impl Cartel.Transport
  def send_message(peer_id, type, payload) do
    case peer_node(peer_id) do
      nil ->
        Logger.warning("Transport: no node for peer #{peer_id}, message dropped")
        {:error, :no_peer_node}

      node ->
        config = CartelSupervisor.config()
        signed = sign_message(config, type, payload)

        msg_hash =
          :crypto.hash(:sha256, :erlang.term_to_binary({type, payload}))
          |> Base.encode16(case: :lower)
          |> binary_part(0, 16)

        Logger.info("Transport: send #{type} to peer #{peer_id} (#{node}) payload_hash=#{msg_hash}")

        case :rpc.call(node, __MODULE__, :receive_message, [signed]) do
          {:badrpc, reason} ->
            Logger.warning("Transport: send #{type} to peer #{peer_id} failed: #{inspect(reason)}")

            {:error, reason}

          result ->
            result
        end
    end
  end

  @impl Cartel.Transport
  def broadcast(type, payload) do
    config = CartelSupervisor.config()
    signed = sign_message(config, type, payload)

    # Fan out only to configured guardian nodes — a raw Node.list()
    # includes operator remsh shells and any cookie-authenticated node,
    # none of which should receive federation traffic.
    nodes = Cartel.guardian_only(config.peer_nodes, Node.list())

    if nodes == [] do
      Logger.warning("Transport: broadcast #{type} skipped, no guardian peers connected")
    else
      Logger.info("Transport: broadcast #{type} to #{length(nodes)} guardian peer(s)")
    end

    Enum.each(nodes, fn node ->
      :rpc.cast(node, __MODULE__, :receive_message, [signed])
    end)

    :ok
  end

  @impl Cartel.Transport
  def connected_peers do
    config = CartelSupervisor.config()
    connected = MapSet.new(Node.list())

    config.peer_nodes
    |> Enum.filter(fn {_id, node} -> MapSet.member?(connected, node) end)
    |> Enum.map(fn {id, _node} -> id end)
  end

  @doc """
  Receives and verifies a signed federation message from a peer.

  Called via `:rpc` from remote nodes. Verifies the Ed25519 signature
  against the claimed sender's pre-exchanged public key, checks
  timestamp freshness, then dispatches to the appropriate
  cartel-internal process (HealthMonitor) or the product's
  `handle_mesh_message/3` callback.
  """
  @spec receive_message(map()) :: :ok | {:error, term()}
  def receive_message(%{
        from_id: from_id,
        type: type,
        payload: payload,
        timestamp: ts,
        nonce: nonce,
        signature: sig
      }) do
    config = CartelSupervisor.config()

    msg = %{from_id: from_id, type: type, payload: payload, timestamp: ts, nonce: nonce}

    with :ok <- verify_timestamp(ts),
         :ok <- verify_signature(config, msg, sig),
         :ok <- verify_and_track_nonce(nonce, ts) do
      check_nonce_table_size()
      Logger.info("Transport: received #{type} from peer #{from_id} (verified)")
      dispatch_incoming(from_id, type, payload)
      :ok
    else
      {:error, reason} ->
        Logger.warning("Transport: rejected #{type} from peer #{from_id}: #{inspect(reason)}")
        {:error, reason}
    end
  catch
    kind, reason ->
      Logger.warning("Transport: message verification failed (#{kind}): #{inspect(reason)}")
      {:error, :verification_failed}
  end

  def receive_message(_invalid), do: {:error, :invalid_message_format}

  # --- Private ---

  defp sign_message(config, type, payload) do
    {priv, _pub} = config.signing_key
    timestamp = System.system_time(:second)
    nonce = :crypto.strong_rand_bytes(16)

    message_bytes = canonical_message(config.node_id, type, payload, timestamp, nonce)

    msg_hash =
      :crypto.hash(:sha256, message_bytes) |> Base.encode16(case: :lower) |> binary_part(0, 16)

    Logger.info(
      "Transport: signing #{type} node=#{config.node_id} canonical_hash=#{msg_hash} msg_bytes=#{byte_size(message_bytes)}"
    )

    signature = :crypto.sign(:eddsa, :none, message_bytes, [priv, :ed25519])

    %{
      from_id: config.node_id,
      type: type,
      payload: payload,
      timestamp: timestamp,
      nonce: nonce,
      signature: signature
    }
  end

  defp verify_timestamp(timestamp) do
    now = System.system_time(:second)
    age = abs(now - timestamp)

    if age <= @max_message_age_seconds do
      :ok
    else
      Logger.warning("Transport: rejected stale message (age=#{age}s)")
      {:error, :stale_message}
    end
  end

  defp verify_signature(config, msg, signature) do
    pub_key =
      if msg.from_id == config.node_id do
        elem(config.signing_key, 1)
      else
        Cartel.Config.peer_public_key(config, msg.from_id)
      end

    if pub_key == nil do
      Logger.warning("Transport: rejected message from unknown peer #{msg.from_id}")
      {:error, :unknown_peer}
    else
      message_bytes =
        canonical_message(msg.from_id, msg.type, msg.payload, msg.timestamp, msg.nonce)

      if :crypto.verify(:eddsa, :none, message_bytes, signature, [pub_key, :ed25519]) do
        :ok
      else
        msg_hash =
          :crypto.hash(:sha256, message_bytes) |> Base.encode16(case: :lower) |> binary_part(0, 16)

        Logger.warning(
          "Transport: rejected message with invalid signature from peer #{msg.from_id} " <>
            "type=#{inspect(msg.type)} pub=#{binary_part(Base.encode16(pub_key, case: :lower), 0, 16)}... " <>
            "msg_bytes=#{byte_size(message_bytes)} sig_bytes=#{byte_size(signature)} " <>
            "canonical_hash=#{msg_hash}"
        )

        {:error, :invalid_signature}
      end
    end
  end

  defp canonical_message(node_id, type, payload, timestamp, nonce) do
    # Domain-separated signing payload with nonce for replay protection.
    # Fixed-width envelope (node_id, lengths, timestamp) with length-prefixed
    # variable fields.
    #
    # The `:deterministic` flag is REQUIRED for signature correctness across
    # nodes. Without it, term_to_binary emits maps with key order depending
    # on internal storage (which varies after RPC round-trip), producing
    # different canonical bytes on sender and receiver for the same logical
    # payload. `:deterministic` sorts keys before encoding, making the output
    # stable regardless of in-memory map order. Requires OTP 26+.
    type_bin = :erlang.term_to_binary(type, [:deterministic])
    payload_bin = :erlang.term_to_binary(payload, [:deterministic])

    <<"cartel:msg:v2:", node_id::big-32, byte_size(type_bin)::big-32, type_bin::binary,
      byte_size(payload_bin)::big-32, payload_bin::binary, timestamp::big-64, nonce::binary>>
  end

  # Atomic nonce check-and-track using insert_new to prevent TOCTOU races.
  # If two concurrent calls present the same nonce, only one succeeds.
  defp verify_and_track_nonce(nonce, timestamp) do
    case :ets.insert_new(@nonce_table, {nonce, timestamp}) do
      true ->
        cleanup_old_nonces()
        :ok

      false ->
        Logger.warning("Transport: rejected replayed message (duplicate nonce)")
        {:error, :replayed_message}
    end
  rescue
    ArgumentError ->
      {:error, :nonce_table_unavailable}
  end

  defp check_nonce_table_size do
    if :ets.info(@nonce_table, :size) > @max_nonce_table_size do
      Logger.warning(
        "Transport: nonce table at #{:ets.info(@nonce_table, :size)} after cleanup (max #{@max_nonce_table_size})"
      )
    end
  rescue
    ArgumentError -> :ok
  end

  defp cleanup_old_nonces do
    cutoff = System.system_time(:second) - @max_message_age_seconds - 5

    # Bulk delete via match spec; avoids the tab2list copy.
    match_spec = [{{:_, :"$1"}, [{:<, :"$1", cutoff}], [true]}]
    :ets.select_delete(@nonce_table, match_spec)
  rescue
    ArgumentError -> :ok
  end

  defp dispatch_incoming(from_id, type, payload) do
    if product_message?(type) do
      config = CartelSupervisor.config()
      Logger.debug("Transport: dispatching #{type} from peer #{from_id} to product handler")
      config.product_module.handle_mesh_message(type, payload, from_id)
    else
      msg = {:federation_message, from_id, type, payload}

      Enum.each(dispatch_targets(type), fn target ->
        safe_send(target, msg)
      end)
    end
  end

  # Product-level message types are dispatched to the product's
  # `handle_mesh_message/3` callback. The known-atom list covers
  # types that products historically sent unwrapped; new products
  # should prefer the `{:product, type}` envelope so cartel doesn't
  # need to track per-product taxonomy here.
  defp product_message?(type)
       when type in [
              :consensus_propose,
              :consensus_vote,
              :consensus_commit,
              :state_root_announce,
              :recovery_log_request,
              :recovery_log_response,
              :spent_replicate,
              :spent_ack,
              :attestation_request,
              :keyset_attestation_request,
              :keyset_attestation_response
            ],
       do: true

  defp product_message?({:product, _product_type}), do: true
  defp product_message?(_other), do: false

  # Cartel-internal message types. The only one currently is the
  # HealthMonitor heartbeat family — peer liveness is owned by
  # cartel itself. Everything else falls through to the unknown
  # clause and is dropped to prevent mailbox flooding from
  # compromised peers.
  defp dispatch_targets(type)
       when type in [:heartbeat, :health_ping, :health_pong, :health_status] do
    [Cartel.Health.Monitor]
  end

  defp dispatch_targets(type) do
    Logger.warning("Transport: dropping message with unknown type #{inspect(type)}")
    []
  end

  defp safe_send(name, msg) do
    case Process.whereis(name) do
      nil -> Logger.debug("Transport: #{name} not running, message dropped")
      pid -> send(pid, msg)
    end
  end

  defp peer_node(peer_id) do
    config = CartelSupervisor.config()

    case Map.get(config.peer_nodes, peer_id) do
      nil ->
        Logger.warning("Transport: peer #{peer_id} not in peer_nodes map")
        nil

      node ->
        node
    end
  end
end
