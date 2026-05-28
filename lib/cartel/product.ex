defmodule Cartel.Product do
  @moduledoc """
  Behaviour that products implement to integrate with the Cartel
  federation runtime.

  The product defines whatever domain logic the federation needs to
  execute on top of cartel's primitives — cluster mesh, signed
  transport, encrypted key storage, peer health. Signing itself is
  the product's concern: cartel doesn't bundle any threshold or
  multisig protocol. Products that need FROST wire `hydra` on top,
  products that need Monero multisig wire `darks`, and so on.

  Use `use Cartel.Product` for a default `handle_mesh_message/3`
  that drops unhandled messages.

  ## Example

      defmodule MyApp.FederationHandler do
        use Cartel.Product

        @impl Cartel.Product
        def handle_mesh_message(type, payload, from_peer) do
          # Dispatch on product-specific message types.
          :ok
        end
      end
  """

  @doc """
  Handle product-specific mesh messages. Cartel's transport routes
  any incoming message that's not a known cartel-internal type
  (heartbeat etc.) through this callback. Messages wrapped as
  `{:product, type}` are always routed here.
  """
  @callback handle_mesh_message(type :: term(), payload :: term(), from_peer :: pos_integer()) ::
              :ok

  @doc false
  defmacro __using__(_opts) do
    quote do
      @behaviour Cartel.Product

      @impl Cartel.Product
      def handle_mesh_message(_type, _payload, _from), do: :ok

      defoverridable handle_mesh_message: 3
    end
  end
end
