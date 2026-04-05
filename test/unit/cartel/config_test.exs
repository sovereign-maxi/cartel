defmodule Cartel.ConfigTest do
  use ExUnit.Case, async: true

  alias Cartel.Config

  # Generate peer public keys from separate passphrases (one per node)
  @passphrase_g1 "a-very-secure-passphrase-for-testing"
  @passphrase_g2 "node-two-unique-passphrase-here!!!!"
  @passphrase_g3 "node-three-unique-passphrase-here!!"

  @peer_public_keys %{
    2 => elem(Config.derive_signing_key(@passphrase_g2, 2), 1),
    3 => elem(Config.derive_signing_key(@passphrase_g3, 3), 1)
  }

  @valid_opts [
    product_module: Cartel.ConfigTest.MockProduct,
    n: 3,
    t: 2,
    node_id: 1,
    node_passphrase: @passphrase_g1,
    peer_public_keys: @peer_public_keys
  ]

  defmodule MockProduct do
    use Cartel.Product

    @impl Cartel.Product
    def handle_signing_request(_request, _context), do: {:reject, :not_implemented}
    @impl Cartel.Product
    def on_signature_complete(_request, _signature, _metadata), do: :ok
    @impl Cartel.Product
    def event_bus, do: __MODULE__
  end

  describe "new!/1" do
    test "creates valid config from opts" do
      config = Config.new!(@valid_opts)
      assert config.n == 3
      assert config.t == 2
      assert config.node_id == 1
    end

    test "defaults to 1-of-1" do
      opts = Keyword.merge(@valid_opts, n: 1, t: 1)
      config = Config.new!(opts)
      assert config.n == 1
      assert config.t == 1
    end

    test "raises when t > n" do
      opts = Keyword.merge(@valid_opts, t: 4, n: 3)

      assert_raise ArgumentError, ~r/threshold t=4 cannot exceed total n=3/, fn ->
        Config.new!(opts)
      end
    end

    test "raises when passphrase too short" do
      opts = Keyword.put(@valid_opts, :node_passphrase, "short")

      assert_raise ArgumentError, ~r/node_passphrase must be at least 32 bytes/, fn ->
        Config.new!(opts)
      end
    end

    test "raises when product_module missing" do
      opts = Keyword.delete(@valid_opts, :product_module)

      assert_raise KeyError, fn ->
        Config.new!(opts)
      end
    end

    test "defaults data_dir" do
      config = Config.new!(@valid_opts)
      assert config.data_dir == "data"
    end
  end

  describe "derive_signing_key/2" do
    test "returns a {private, public} key pair" do
      {priv, pub} = Config.derive_signing_key("test-passphrase-long-enough-32bytes", 1)
      assert is_binary(priv)
      assert is_binary(pub)
      assert byte_size(pub) == 32
    end

    test "deterministic — same inputs produce same keys" do
      passphrase = "deterministic-test-passphrase!!"
      {priv1, pub1} = Config.derive_signing_key(passphrase, 1)
      {priv2, pub2} = Config.derive_signing_key(passphrase, 1)
      assert priv1 == priv2
      assert pub1 == pub2
    end

    test "different node IDs produce different keys" do
      passphrase = "same-passphrase-different-ids!!"
      {_priv1, pub1} = Config.derive_signing_key(passphrase, 1)
      {_priv2, pub2} = Config.derive_signing_key(passphrase, 2)
      {_priv3, pub3} = Config.derive_signing_key(passphrase, 3)
      assert pub1 != pub2
      assert pub2 != pub3
      assert pub1 != pub3
    end

    test "different passphrases produce different keys" do
      {_priv1, pub1} = Config.derive_signing_key("passphrase-alpha-one!!", 1)
      {_priv2, pub2} = Config.derive_signing_key("passphrase-bravo-two!!", 1)
      assert pub1 != pub2
    end
  end

  describe "derive_public_key/2" do
    test "matches the public key from derive_signing_key" do
      passphrase = "matching-key-pair-test-phrase!!"
      {_priv, pub} = Config.derive_signing_key(passphrase, 1)
      derived_pub = Config.derive_public_key(passphrase, 1)
      assert pub == derived_pub
    end
  end

  describe "multi_node?/1" do
    test "true for n > 1" do
      config = Config.new!(@valid_opts)
      assert Config.multi_node?(config)
    end

    test "false for n = 1" do
      opts = Keyword.merge(@valid_opts, n: 1, t: 1)
      config = Config.new!(opts)
      refute Config.multi_node?(config)
    end
  end
end
