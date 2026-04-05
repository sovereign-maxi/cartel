defmodule Cartel.Application do
  @moduledoc false

  use Application

  @impl Application
  def start(_type, _args) do
    # Cartel is started by the product app via Cartel.Supervisor.
    # This Application module exists for OTP compliance but starts
    # no children — the product controls the supervision tree.
    Supervisor.start_link([], strategy: :one_for_one, name: Cartel.Application.Supervisor)
  end
end
