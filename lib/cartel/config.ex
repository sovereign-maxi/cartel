defmodule Cartel.Config do
  @moduledoc """
  Validated federation configuration with pre-derived key material.

  Reads from `:cartel` application environment, validates all required
  fields, derives all cryptographic material from the passphrase, then
  **discards the passphrase**. The Config struct only holds derived keys.

  There is no "single node" vs "federated" mode. A 1-of-1 federation
  is simply a federation with one node. BEAM distribution handles
  all inter-node communication natively.

  ## Security

  Each node has a UNIQUE passphrase. The raw passphrase is consumed
  during `new!/1` and never stored. Only derived material is held:
  - `signing_key` — this node's Ed25519 {priv, pub} pair
  - `peer_public_keys` — provided explicitly, not derived from passphrase
  - `encryption_key` — 32-byte AES key for KeyStore encryption

  Both signing and encryption keys use PBKDF2-HMAC-SHA256 with 600K
  iterations for brute-force resistance. Peer public keys are exchanged
  out-of-band during initial setup.

  A compromised node reveals only its own keys. It cannot derive
  other nodes' private keys or reconstruct their passphrases.
  """

  @enforce_keys [
    :product_module,
    :n,
    :t,
    :node_id,
    :signing_key,
    :encryption_key
  ]

  defstruct [
    :product_module,
    :n,
    :t,
    :node_id,
    :signing_key,
    :encryption_key,
    :data_dir,
    :dkg_transport_secret,
    peer_public_keys: %{},
    peer_nodes: %{},
    signing_timeout_ms: 10_000
  ]

  @type t :: %__MODULE__{
          product_module: module(),
          n: pos_integer(),
          t: pos_integer(),
          node_id: pos_integer(),
          signing_key: {private_key :: binary(), public_key :: binary()},
          encryption_key: binary(),
          peer_public_keys: %{pos_integer() => binary()},
          peer_nodes: %{pos_integer() => atom()},
          data_dir: String.t() | nil,
          signing_timeout_ms: pos_integer()
        }

  defimpl Inspect do
    @spec inspect(Cartel.Config.t(), Inspect.Opts.t()) :: String.t()
    def inspect(config, _opts) do
      "#Cartel.Config<node=#{config.node_id}, n=#{config.n}, t=#{config.t}>"
    end
  end

  @encryption_key_salt_prefix "cartel-keystore-master-key-v1"
  @signing_key_salt_prefix "cartel-mesh-signing-key-v2"

  @doc """
  Builds and validates a Config from keyword options.

  Derives this node's cryptographic material from `node_passphrase`,
  then discards the passphrase. Each node MUST have a unique passphrase —
  the passphrase is per-node, not shared across the federation.

  Peer public keys are provided explicitly via `:peer_public_keys` (a map of
  `%{peer_id => public_key_binary}`). These are exchanged out-of-band
  during initial federation setup. This ensures that a compromised node
  cannot derive other nodes' private keys.

  Raises on invalid configuration.
  """
  @spec new!(keyword()) :: t()
  def new!(opts) when is_list(opts) do
    passphrase = Keyword.fetch!(opts, :node_passphrase)
    n = Keyword.get(opts, :n, 1)
    t = Keyword.get(opts, :t, 1)
    node_id = Keyword.get(opts, :node_id, 1)
    product_module = Keyword.fetch!(opts, :product_module)

    validate_raw!(n, t, node_id, passphrase, product_module)

    # Derive THIS node's key material only — never derive peer private keys
    signing_key = derive_signing_key(passphrase, node_id)
    encryption_key = derive_encryption_key(passphrase, node_id)

    # Peer public keys must be provided explicitly (not derived from passphrase)
    peer_public_keys = Keyword.get(opts, :peer_public_keys, %{})
    validate_peer_keys!(peer_public_keys, n, node_id)

    # If any peer's pubkey matches this node's, the operator reused the
    # same passphrase across nodes. Derived keys would be salted by
    # node_id and so still differ across the federation, but the
    # underlying entropy source would not — compromise of one
    # passphrase would yield every node's signing material. Refuse to
    # boot rather than silently accept the downgrade.
    {_priv, my_pub} = signing_key

    if my_pub in Map.values(peer_public_keys) do
      raise ArgumentError,
            "Cartel: this node's derived public key matches one of the configured peers. " <>
              "Each node MUST have a unique node_passphrase — passphrase reuse defeats the " <>
              "compromise-isolation property of the federation."
    end

    # Explicit node_id → node_atom mapping for transport routing.
    # When provided, the transport uses this map instead of parsing node names.
    peer_nodes = Keyword.get(opts, :peer_nodes, %{})

    # Passphrase is NOT stored — only derived material
    %__MODULE__{
      product_module: product_module,
      n: n,
      t: t,
      node_id: node_id,
      signing_key: signing_key,
      encryption_key: encryption_key,
      peer_public_keys: peer_public_keys,
      peer_nodes: peer_nodes,
      data_dir: Keyword.get(opts, :data_dir, "data"),
      signing_timeout_ms: Keyword.get(opts, :signing_timeout_ms, 10_000),
      dkg_transport_secret: Keyword.get(opts, :dkg_transport_secret)
    }
  end

  @doc """
  Derives a node's Ed25519 signing keypair from a passphrase.

  Uses PBKDF2-HMAC-SHA256 with 600K iterations (matching encryption key strength).
  The 32-byte derived key is used as the Ed25519 seed.
  """
  @spec derive_signing_key(binary(), pos_integer()) ::
          {private_key :: binary(), public_key :: binary()}
  def derive_signing_key(passphrase, node_id) when is_binary(passphrase) do
    salt = "#{@signing_key_salt_prefix}:g#{node_id}"
    seed = :crypto.pbkdf2_hmac(:sha256, passphrase, salt, 600_000, 32)
    {pub, priv} = :crypto.generate_key(:eddsa, :ed25519, seed)
    {priv, pub}
  end

  @doc """
  Derives the public key for a node from a passphrase.

  Intended for initial key exchange only — use this to generate YOUR
  public key to share with peers, not to derive peers' keys.
  """
  @spec derive_public_key(binary(), pos_integer()) :: binary()
  def derive_public_key(passphrase, node_id) do
    {_priv, pub} = derive_signing_key(passphrase, node_id)
    pub
  end

  @doc false
  @spec derive_encryption_key(binary(), pos_integer()) :: binary()
  def derive_encryption_key(passphrase, node_id) do
    salt = "#{@encryption_key_salt_prefix}:g#{node_id}"
    :crypto.pbkdf2_hmac(:sha256, passphrase, salt, 600_000, 32)
  end

  @doc "Returns this node's Ed25519 private key."
  @spec private_key(t()) :: binary()
  def private_key(%__MODULE__{signing_key: {priv, _pub}}), do: priv

  @doc "Returns this node's Ed25519 public key."
  @spec public_key(t()) :: binary()
  def public_key(%__MODULE__{signing_key: {_priv, pub}}), do: pub

  @doc "Returns the public key for a peer."
  @spec peer_public_key(t(), pos_integer()) :: binary() | nil
  def peer_public_key(%__MODULE__{peer_public_keys: peers}, peer_id) do
    Map.get(peers, peer_id)
  end

  @doc "Returns true if there are multiple nodes (n > 1)."
  @spec multi_node?(t()) :: boolean()
  def multi_node?(%__MODULE__{n: n}) when n > 1, do: true
  def multi_node?(_config), do: false

  # --- Validation ---

  defp validate_peer_keys!(_peers, 1, _node_id), do: :ok

  defp validate_peer_keys!(peers, n, node_id) do
    expected_ids = for id <- 1..n, id != node_id, do: id
    provided_ids = peers |> Map.keys() |> Enum.sort()

    unless MapSet.new(expected_ids) == MapSet.new(provided_ids) do
      raise ArgumentError,
            "Cartel: peer_public_keys must contain keys for all #{n - 1} peers " <>
              "(expected #{inspect(expected_ids)}, got #{inspect(provided_ids)})"
    end

    Enum.each(peers, fn {id, key} ->
      unless is_binary(key) and byte_size(key) == 32 do
        raise ArgumentError,
              "Cartel: peer_public_keys[#{id}] must be a 32-byte Ed25519 public key"
      end
    end)

    :ok
  end

  defp validate_raw!(n, t, node_id, passphrase, product_module) do
    unless is_integer(n) and n >= 1 do
      raise ArgumentError, "Cartel: n must be a positive integer, got: #{inspect(n)}"
    end

    unless is_integer(t) and t >= 1 do
      raise ArgumentError, "Cartel: t must be a positive integer, got: #{inspect(t)}"
    end

    if t > n do
      raise ArgumentError, "Cartel: threshold t=#{t} cannot exceed total n=#{n}"
    end

    unless is_integer(node_id) and node_id >= 1 and node_id <= n do
      raise ArgumentError,
            "Cartel: node_id must be between 1 and n=#{n}, got: #{inspect(node_id)}"
    end

    if byte_size(passphrase) < 32 do
      raise ArgumentError, "Cartel: node_passphrase must be at least 32 bytes (256 bits)"
    end

    unless is_atom(product_module) and product_module != nil do
      raise ArgumentError,
            "Cartel: product_module must be a module implementing Cartel.Product"
    end

    :ok
  end
end
