defmodule Cartel.KeyStore.CryptoTest do
  use ExUnit.Case, async: true

  alias Cartel.KeyStore.Crypto

  defp random_key, do: :crypto.strong_rand_bytes(32)

  describe "encrypt/2 and decrypt/2" do
    test "round-trips plaintext" do
      plaintext = "secret key material"
      key = random_key()

      {:ok, ciphertext} = Crypto.encrypt(plaintext, key)
      {:ok, decrypted} = Crypto.decrypt(ciphertext, key)

      assert decrypted == plaintext
    end

    test "different keys fail to decrypt" do
      key1 = random_key()
      key2 = random_key()

      {:ok, ciphertext} = Crypto.encrypt("secret", key1)
      assert {:error, :decryption_failed} = Crypto.decrypt(ciphertext, key2)
    end

    test "ciphertext starts with version byte 4" do
      {:ok, <<version, _rest::binary>>} = Crypto.encrypt("data", random_key())
      assert version == 4
    end

    test "different encryptions produce different ciphertext (random IV)" do
      key = random_key()
      {:ok, ct1} = Crypto.encrypt("same data", key)
      {:ok, ct2} = Crypto.encrypt("same data", key)
      assert ct1 != ct2
    end

    test "handles binary key material" do
      key_share = :crypto.strong_rand_bytes(32)
      key = random_key()

      {:ok, ciphertext} = Crypto.encrypt(key_share, key)
      {:ok, decrypted} = Crypto.decrypt(ciphertext, key)

      assert decrypted == key_share
    end

    test "handles empty plaintext" do
      key = random_key()
      {:ok, ciphertext} = Crypto.encrypt("", key)
      {:ok, decrypted} = Crypto.decrypt(ciphertext, key)
      assert decrypted == ""
    end
  end

  describe "decrypt/2 error cases" do
    test "rejects unsupported version" do
      junk = <<99>> <> :crypto.strong_rand_bytes(100)
      assert {:error, {:unsupported_version, 99}} = Crypto.decrypt(junk, random_key())
    end

    test "rejects invalid format" do
      assert {:error, :invalid_format} = Crypto.decrypt(<<>>, random_key())
    end

    test "rejects legacy v3 format" do
      # Build a fake v3 payload: version(1) + salt(16) + iv(12) + tag(16) + ciphertext
      fake_v3 = <<3>> <> :crypto.strong_rand_bytes(16 + 12 + 16 + 10)
      assert {:error, {:legacy_format, 3}} = Crypto.decrypt(fake_v3, random_key())
    end

    test "rejects truncated ciphertext as unsupported version" do
      # Truncated v4: not enough bytes for iv+tag, falls through to the version check.
      assert {:error, {:unsupported_version, 4}} = Crypto.decrypt(<<4, 0, 0>>, random_key())
    end
  end
end
