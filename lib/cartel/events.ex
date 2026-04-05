defmodule Cartel.Events do
  @moduledoc """
  Event structs published by Cartel's HealthMonitor.

  ## Peer Events

  - `PeerDown` - A peer node went offline
  - `PeerRecovered` - A peer node came back online

  ## Quorum Events

  - `QuorumLost` - Online count dropped below threshold
  - `QuorumRestored` - Online count returned above threshold
  """

  defmodule PeerDown do
    @moduledoc "A peer node went offline."

    @enforce_keys [:peer_id, :timestamp]
    defstruct [:peer_id, :timestamp]

    @type t :: %__MODULE__{
            peer_id: binary(),
            timestamp: DateTime.t()
          }
  end

  defmodule PeerRecovered do
    @moduledoc "A peer node came back online."

    @enforce_keys [:peer_id, :timestamp]
    defstruct [:peer_id, :timestamp]

    @type t :: %__MODULE__{
            peer_id: binary(),
            timestamp: DateTime.t()
          }
  end

  defmodule QuorumLost do
    @moduledoc "Online count dropped below threshold."

    @enforce_keys [:online, :threshold, :timestamp]
    defstruct [:online, :threshold, :timestamp]

    @type t :: %__MODULE__{
            online: non_neg_integer(),
            threshold: pos_integer(),
            timestamp: DateTime.t()
          }
  end

  defmodule QuorumRestored do
    @moduledoc "Online count returned above threshold."

    @enforce_keys [:online, :threshold, :timestamp]
    defstruct [:online, :threshold, :timestamp]

    @type t :: %__MODULE__{
            online: non_neg_integer(),
            threshold: pos_integer(),
            timestamp: DateTime.t()
          }
  end
end
