defmodule Cartel.Transport do
  @moduledoc """
  Network transport behaviour for federation messaging.

  Implementations carry peer-to-peer messages between federation
  nodes. `Cartel.Adapters.Transport` is the default implementation —
  signed messages over BEAM distribution — but products can provide
  their own (e.g. for a test harness or an alternate wire protocol).

  Cartel never opens network connections directly; transport
  modules own that responsibility.
  """

  @doc "Sends a message to a specific peer."
  @callback send_message(peer_id :: pos_integer(), type :: atom(), payload :: term()) ::
              :ok | {:error, term()}

  @doc "Broadcasts a message to all connected peers."
  @callback broadcast(type :: atom(), payload :: term()) :: :ok | {:error, term()}

  @doc "Returns the list of currently connected peer IDs."
  @callback connected_peers() :: [pos_integer()]
end
