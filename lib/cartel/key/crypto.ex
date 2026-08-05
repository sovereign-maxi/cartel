defmodule Cartel.Key.Crypto do
  @moduledoc """
  AES-256-GCM encryption for key share storage.

  Accepts a pre-derived 32-byte encryption key (from
  `Cartel.Config.derive_encryption_key/1`) and a per-record AAD.
  Each encryption uses a fresh random IV. Key derivation happens
  once at startup in `Cartel.Config.new!/1`; this module never
  touches PBKDF2.

  ## AAD binding

  Callers MUST supply a per-record AAD that identifies the
  ciphertext's purpose (typically the record label, e.g.
  `"share:federation-key-1"`). GCM authenticates the AAD alongside
  the ciphertext — a swap attack (rename `share_a.bin` to
  `share_b.bin`) then fails decrypt with a tag mismatch instead of
  silently loading the wrong record into the wrong slot. Earlier
  callers passed an empty AAD, which meant every ciphertext under
  the same key had the same authentication context; swaps were
  undetectable.

  Version 4 format (current): version || iv || tag || ciphertext
  Version 3 format (legacy):  version || salt || iv || tag || ciphertext
  """

  @iv_bytes 12
  @tag_bytes 16
  @version 4

  # Legacy format constants (version 3)
  @legacy_version 3
  @legacy_salt_bytes 16

  @doc """
  Encrypts plaintext using a pre-derived 32-byte key and a
  per-record AAD. `aad` should uniquely identify the ciphertext's
  purpose (typically the record label) — see moduledoc.
  """
  @spec encrypt(binary(), binary(), binary()) :: {:ok, binary()} | {:error, term()}
  def encrypt(plaintext, key, aad)
      when is_binary(plaintext) and byte_size(key) == 32 and is_binary(aad) do
    iv = :crypto.strong_rand_bytes(@iv_bytes)

    {ciphertext, tag} =
      :crypto.crypto_one_time_aead(:aes_256_gcm, key, iv, plaintext, aad, @tag_bytes, true)

    # Format: version || iv || tag || ciphertext
    {:ok,
     <<@version, iv::binary-size(@iv_bytes), tag::binary-size(@tag_bytes), ciphertext::binary>>}
  end

  def encrypt(_plaintext, key, _aad) when is_binary(key) do
    {:error, {:invalid_key_size, byte_size(key)}}
  end

  @doc """
  Decrypts ciphertext using a pre-derived 32-byte key and the same
  per-record AAD supplied at encrypt time. A mismatched AAD fails
  with `:decryption_failed` — the same failure mode as ciphertext
  corruption, which is intentional (AAD mismatch is a swap-attack
  signature).
  """
  @spec decrypt(binary(), binary(), binary()) :: {:ok, binary()} | {:error, term()}

  # Version 4: direct key, no salt
  def decrypt(
        <<@version, iv::binary-size(@iv_bytes), tag::binary-size(@tag_bytes), ciphertext::binary>>,
        key,
        aad
      )
      when byte_size(key) == 32 and is_binary(aad) do
    case :crypto.crypto_one_time_aead(:aes_256_gcm, key, iv, ciphertext, aad, tag, false) do
      :error -> {:error, :decryption_failed}
      plaintext -> {:ok, plaintext}
    end
  end

  # Version 3 (legacy): passphrase + salt, kept for migration only.
  # If v3 data is encountered, the caller must re-encrypt with v4.
  def decrypt(
        <<@legacy_version, _salt::binary-size(@legacy_salt_bytes), _iv::binary-size(@iv_bytes),
          _tag::binary-size(@tag_bytes), _ciphertext::binary>>,
        _key,
        _aad
      ) do
    {:error, {:legacy_format, @legacy_version}}
  end

  def decrypt(<<version, _rest::binary>>, _key, _aad) do
    {:error, {:unsupported_version, version}}
  end

  def decrypt(_data, _key, _aad), do: {:error, :invalid_format}
end
