defmodule Cartel.Product do
  @moduledoc """
  Behaviour that products implement to integrate with Cartel federation.

  The product defines the domain logic the federation runs (blind
  signing, swap execution, and so on). Cartel runs the orchestration
  underneath: mesh, auth, key storage. Keys are pre-generated offline
  and loaded via `Cartel.KeyStore`.

  Use `use Cartel.Product` for sensible defaults on optional callbacks.

  ## Example

      defmodule MyApp.FederationHandler do
        use Cartel.Product

        @impl true
        def handle_signing_request(%{message: msg}, _ctx) do
          {:sign, msg}
        end

        @impl true
        def on_signature_complete(_request, signature, _meta) do
          MyApp.SigningService.deliver(signature)
        end

        @impl true
        def event_bus, do: MyApp.Events.EventBus
      end
  """

  @doc """
  Called when the federation receives a signing request.
  Return `{:sign, message_bytes}` to proceed or `{:reject, reason}` to refuse.
  """
  @callback handle_signing_request(request :: term(), context :: map()) ::
              {:sign, binary()} | {:sign, binary(), map()} | {:reject, term()}

  @doc """
  Called after a threshold signature is successfully produced.
  """
  @callback on_signature_complete(request :: term(), signature :: binary(), metadata :: map()) ::
              :ok

  @doc """
  Called when a signing session fails (timeout, insufficient signers, etc.)
  """
  @callback on_signature_failed(request :: term(), reason :: term()) :: :ok

  @doc """
  Translate a Cartel/Hydra federation event into product-specific events.
  Return a list of product event structs to publish. Return `[]` to suppress.
  """
  @callback translate_event(event :: struct()) :: [struct()]

  @doc """
  Product-specific health check. Called periodically alongside federation
  health checks. Result is merged into overall node health.
  """
  @callback health_check() :: :healthy | {:degraded, term()} | {:unhealthy, term()}

  @doc """
  Called during membership transitions (node add/remove).
  Return `:ok` when ready to proceed, or `{:delay, ms}` to postpone.
  """
  @callback on_membership_change(change :: :pre_reshare | :post_reshare, details :: map()) ::
              :ok | {:delay, non_neg_integer()}

  @doc """
  Handle product-specific mesh messages. Cartel routes messages with
  type `{:product, product_type}` to this callback.
  """
  @callback handle_mesh_message(type :: term(), payload :: term(), from_peer :: pos_integer()) ::
              :ok

  @doc """
  Returns the product's EventBus module for event publishing.
  """
  @callback event_bus() :: module()

  @doc false
  defmacro __using__(_opts) do
    quote do
      @behaviour Cartel.Product

      # Default implementations for optional callbacks
      @impl Cartel.Product
      def on_signature_failed(_request, _reason), do: :ok

      @impl Cartel.Product
      def translate_event(_event), do: []

      @impl Cartel.Product
      def health_check, do: :healthy

      @impl Cartel.Product
      def on_membership_change(_change, _details), do: :ok

      @impl Cartel.Product
      def handle_mesh_message(_type, _payload, _from), do: :ok

      defoverridable on_signature_failed: 2,
                     translate_event: 1,
                     health_check: 0,
                     on_membership_change: 2,
                     handle_mesh_message: 3
    end
  end
end
