defmodule Cartel.BootstrapIntegrationTest do
  use ExUnit.Case, async: false

  alias Cartel.Bootstrap

  defmodule TestProduct do
    use Cartel.Product

    @impl Cartel.Product
    def handle_signing_request(_request, _context), do: {:reject, :not_implemented}
    @impl Cartel.Product
    def on_signature_complete(_request, _signature, _metadata), do: :ok
    @impl Cartel.Product
    def event_bus, do: __MODULE__
  end

  setup do
    name = :"bootstrap_#{System.unique_integer([:positive])}"
    start_supervised!({Bootstrap, name: name})
    {:ok, name: name}
  end

  test "starts in idle phase", %{name: name} do
    assert Bootstrap.phase(name) == :idle
  end

  test "single-node bootstrap succeeds immediately", %{name: name} do
    assert Bootstrap.phase(name) == :idle

    # Single-node (n=1) skips mesh wait and completes immediately.
    config = make_config(n: 1, t: 1)
    result = Bootstrap.initiate(config, name)

    assert {:ok, %{}} = result
    assert Bootstrap.phase(name) == :complete
  end

  defp make_config(opts) do
    defaults = [
      product_module: TestProduct,
      n: 1,
      t: 1,
      node_id: 1,
      node_passphrase: "test-bootstrap-passphrase-long-enough!"
    ]

    Cartel.Config.new!(Keyword.merge(defaults, opts))
  end
end
