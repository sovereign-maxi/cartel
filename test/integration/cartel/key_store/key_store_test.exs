defmodule Cartel.KeyStoreIntegrationTest do
  use ExUnit.Case, async: false

  alias Cartel.KeyStore

  @test_dir "tmp/test_key_store_#{System.unique_integer([:positive])}"

  setup do
    File.rm_rf!(@test_dir)

    start_supervised!(
      {KeyStore, encryption_key: :crypto.strong_rand_bytes(32), data_dir: @test_dir}
    )

    on_exit(fn -> File.rm_rf!(@test_dir) end)
    :ok
  end

  test "store and load a key share" do
    share = :crypto.strong_rand_bytes(32)
    assert :ok = KeyStore.store("test-share-1", share)
    assert {:ok, ^share} = KeyStore.load("test-share-1")
  end

  test "load returns error for missing share" do
    assert {:error, :not_found} = KeyStore.load("nonexistent")
  end

  test "delete removes the share" do
    share = :crypto.strong_rand_bytes(32)
    :ok = KeyStore.store("delete-me", share)
    assert {:ok, _share} = KeyStore.load("delete-me")

    :ok = KeyStore.delete("delete-me")
    assert {:error, :not_found} = KeyStore.load("delete-me")
  end

  test "overwrite replaces the share" do
    share1 = :crypto.strong_rand_bytes(32)
    share2 = :crypto.strong_rand_bytes(32)

    :ok = KeyStore.store("overwrite", share1)
    :ok = KeyStore.store("overwrite", share2)

    {:ok, loaded} = KeyStore.load("overwrite")
    assert loaded == share2
  end

  test "creates key_shares subdirectory automatically" do
    # The setup already creates a fresh data dir; verify the key_shares subdir exists.
    assert File.dir?(Path.join(@test_dir, "key_shares"))
  end
end
