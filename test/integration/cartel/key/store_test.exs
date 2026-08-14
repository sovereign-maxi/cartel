defmodule Cartel.Key.StoreTest do
  use ExUnit.Case, async: false

  alias Cartel.Key.Store

  setup do
    dir = Path.join(System.tmp_dir!(), "cartel_keystore_#{System.unique_integer([:positive])}")
    File.mkdir_p!(dir)
    on_exit(fn -> File.rm_rf!(dir) end)

    {:ok, pid} = Store.start_link(encryption_key: :crypto.strong_rand_bytes(32), data_dir: dir)

    on_exit(fn ->
      if Process.alive?(pid), do: GenServer.stop(pid)
    end)

    {:ok, dir: dir}
  end

  test "store and load round-trips a share, leaving no temp files", %{dir: dir} do
    share = :crypto.strong_rand_bytes(32)
    assert :ok = Store.store("federation-key-1", share)
    assert {:ok, ^share} = Store.load("federation-key-1")

    # The atomic write must not leave torn temp files behind
    key_dir = Path.join(dir, "key_shares")
    refute Enum.any?(File.ls!(key_dir), &String.ends_with?(&1, ".tmp"))
  end

  test "load of a missing share returns :not_found" do
    assert {:error, :not_found} = Store.load("missing")
  end

  test "a share written under a different label fails AAD verification", %{dir: dir} do
    share = :crypto.strong_rand_bytes(32)
    assert :ok = Store.store("share-a", share)

    # Simulate a rename attack: share-a's ciphertext at share-b's path
    key_dir = Path.join(dir, "key_shares")
    hash_a = Base.encode16(:crypto.hash(:sha256, "share-a"), case: :lower)
    hash_b = Base.encode16(:crypto.hash(:sha256, "share-b"), case: :lower)
    File.cp!(Path.join(key_dir, "#{hash_a}.enc"), Path.join(key_dir, "#{hash_b}.enc"))

    assert {:error, :decryption_failed} = Store.load("share-b")
  end
end
