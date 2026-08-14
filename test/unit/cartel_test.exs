defmodule CartelTest do
  use ExUnit.Case, async: true

  describe "guardian_only/2" do
    test "filters connected nodes to configured guardians" do
      peer_nodes = %{2 => :peer2@host, 3 => :peer3@host}
      connected = [:peer2@host, :remsh@host, :peer3@host]

      assert Cartel.guardian_only(peer_nodes, connected) == [:peer2@host, :peer3@host]
    end

    test "excludes rogue nodes entirely" do
      peer_nodes = %{2 => :peer2@host}

      assert Cartel.guardian_only(peer_nodes, [:rogue@host]) == []
    end

    test "handles empty inputs" do
      assert Cartel.guardian_only(%{}, []) == []
      assert Cartel.guardian_only(%{2 => :peer2@host}, []) == []
    end
  end
end
