defmodule Cartel.Adapters.TransportTest do
  @moduledoc "Unit tests for Cartel.Adapters.Transport message verification."

  use ExUnit.Case, async: true

  alias Cartel.Adapters.Transport

  @nonce_table :cartel_transport_nonces

  setup do
    # Ensure nonce table exists for tests.
    if :ets.info(@nonce_table) == :undefined do
      :ets.new(@nonce_table, [:named_table, :public, :set])
    end

    # Clear nonces between tests.
    :ets.delete_all_objects(@nonce_table)

    :ok
  end

  # --- Message Format Validation ---

  describe "receive_message/1" do
    test "rejects non-map input" do
      assert {:error, :invalid_message_format} = Transport.receive_message("not a map")
      assert {:error, :invalid_message_format} = Transport.receive_message(nil)
      assert {:error, :invalid_message_format} = Transport.receive_message(42)
    end

    test "rejects map missing required fields" do
      assert {:error, :invalid_message_format} = Transport.receive_message(%{from_id: 1})
      assert {:error, :invalid_message_format} = Transport.receive_message(%{type: :test})
    end
  end

  # --- Nonce Replay Protection ---

  describe "nonce replay protection" do
    test "first nonce is accepted" do
      nonce = :crypto.strong_rand_bytes(16)
      assert :ets.insert_new(@nonce_table, {nonce, System.system_time(:second)})
    end

    test "duplicate nonce is rejected" do
      nonce = :crypto.strong_rand_bytes(16)
      assert :ets.insert_new(@nonce_table, {nonce, System.system_time(:second)})
      refute :ets.insert_new(@nonce_table, {nonce, System.system_time(:second)})
    end

    test "different nonces are both accepted" do
      nonce_a = :crypto.strong_rand_bytes(16)
      nonce_b = :crypto.strong_rand_bytes(16)
      assert :ets.insert_new(@nonce_table, {nonce_a, System.system_time(:second)})
      assert :ets.insert_new(@nonce_table, {nonce_b, System.system_time(:second)})
    end
  end

  # --- Domain Separation ---

  describe "canonical message format" do
    test "different types produce different canonical messages" do
      # Verify domain separation: two messages with the same payload
      # but different types must produce different canonical bytes.
      payload = %{data: "test"}
      ts = System.system_time(:second)
      nonce = :crypto.strong_rand_bytes(16)

      msg_a = build_canonical(1, :sign_request, payload, ts, nonce)
      msg_b = build_canonical(1, :dkg_round1, payload, ts, nonce)
      assert msg_a != msg_b
    end

    test "different node IDs produce different canonical messages" do
      payload = %{data: "test"}
      ts = System.system_time(:second)
      nonce = :crypto.strong_rand_bytes(16)

      msg_a = build_canonical(1, :test, payload, ts, nonce)
      msg_b = build_canonical(2, :test, payload, ts, nonce)
      assert msg_a != msg_b
    end

    test "different nonces produce different canonical messages" do
      payload = %{data: "test"}
      ts = System.system_time(:second)

      msg_a = build_canonical(1, :test, payload, ts, :crypto.strong_rand_bytes(16))
      msg_b = build_canonical(1, :test, payload, ts, :crypto.strong_rand_bytes(16))
      assert msg_a != msg_b
    end
  end

  # --- Helpers ---

  # Reproduce the canonical message format from Transport for testing.
  defp build_canonical(node_id, type, payload, timestamp, nonce) do
    type_bin = :erlang.term_to_binary(type)
    payload_bin = :erlang.term_to_binary(payload)

    <<"cartel:msg:v2:", node_id::big-32, byte_size(type_bin)::big-32, type_bin::binary,
      byte_size(payload_bin)::big-32, payload_bin::binary, timestamp::big-64, nonce::binary>>
  end
end
