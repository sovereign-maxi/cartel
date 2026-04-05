defmodule Mix.Tasks.Cartel.DeriveKeys do
  @shortdoc "Derive node public keys from passphrases"

  @moduledoc """
  Derives node public keys from passphrases for federation setup.

  Takes a list of node_id:passphrase pairs and outputs the
  Ed25519 public keys. Used offline to pre-compute keys for
  Ansible inventory files.

  ## Usage

      # Single node
      mix cartel.derive_keys 1:my-passphrase-here

      # Multiple nodes
      mix cartel.derive_keys 1:pass-one 2:pass-two 3:pass-three

      # All 9 for a 6-of-9 federation
      mix cartel.derive_keys 1:p1 2:p2 3:p3 4:p4 5:p5 6:p6 7:p7 8:p8 9:p9

  ## Output

  Prints each node's ID and hex-encoded public key, plus the
  peer_public_keys lines for each node's environment file.
  """

  use Mix.Task

  # Mix modules are not in the dialyzer PLT.
  @dialyzer [:no_return, :no_undefined_callbacks, :no_unused, :unknown]

  @impl Mix.Task
  def run(args) when args == [] do
    Mix.shell().error("Usage: mix cartel.derive_keys ID:PASSPHRASE [ID:PASSPHRASE ...]")
    System.halt(1)
  end

  def run(args) do
    nodes =
      Enum.map(args, fn arg ->
        case String.split(arg, ":", parts: 2) do
          [id_str, passphrase] when passphrase != "" ->
            case Integer.parse(id_str) do
              {id, ""} when id > 0 -> {id, passphrase}
              _other -> error("Invalid node ID: #{id_str}")
            end

          _other ->
            error("Invalid argument: #{arg}. Expected ID:PASSPHRASE")
        end
      end)

    keys =
      Enum.map(nodes, fn {id, passphrase} ->
        pub = Cartel.Config.derive_public_key(passphrase, id)
        hex = Base.encode16(pub, case: :lower)
        {id, hex}
      end)

    Mix.shell().info("\n=== Node Public Keys ===\n")

    Enum.each(keys, fn {id, hex} ->
      Mix.shell().info("  Node #{id}: #{hex}")
    end)

    Mix.shell().info("\n=== Environment File Entries ===\n")

    Enum.each(keys, fn {id, _hex} ->
      peers =
        keys
        |> Enum.reject(fn {peer_id, _peer_hex} -> peer_id == id end)
        |> Enum.map_join(",", fn {peer_id, hex} -> "#{peer_id}:#{hex}" end)

      Mix.shell().info("  Node #{id} PEER_PUBLIC_KEYS=#{peers}")
    end)

    Mix.shell().info("")
  end

  defp error(msg) do
    Mix.shell().error(msg)
    System.halt(1)
  end
end
