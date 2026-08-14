defmodule Cartel.Key.Store do
  @moduledoc """
  Encrypted key share persistence.

  Encrypts key shares at rest using AES-256-GCM with a pre-derived
  master encryption key. GenServer state holds the derived key; the
  raw passphrase is consumed before this process starts.
  """

  use GenServer

  alias Cartel.Key.Crypto

  require Logger

  @spec start_link(keyword()) :: GenServer.on_start()
  def start_link(opts) do
    GenServer.start_link(__MODULE__, opts, name: __MODULE__)
  end

  @doc "Stores an encrypted key share."
  @spec store(String.t(), binary(), GenServer.server()) :: :ok | {:error, term()}
  def store(label, share, server \\ __MODULE__) do
    GenServer.call(server, {:store, label, share})
  end

  @doc "Loads and decrypts a key share."
  @spec load(String.t(), GenServer.server()) :: {:ok, binary()} | {:error, term()}
  def load(label, server \\ __MODULE__) do
    GenServer.call(server, {:load, label})
  end

  @doc "Deletes a key share (secure wipe)."
  @spec delete(String.t(), GenServer.server()) :: :ok
  def delete(label, server \\ __MODULE__) do
    GenServer.call(server, {:delete, label})
  end

  @impl GenServer
  def init(opts) do
    encryption_key = Keyword.fetch!(opts, :encryption_key)
    data_dir = Keyword.get(opts, :data_dir, "data")
    key_dir = Path.join(data_dir, "key_shares")
    File.mkdir_p!(key_dir)

    # Only the derived encryption key is held here; the passphrase is
    # consumed by Config before this process starts.
    {:ok, %{encryption_key: encryption_key, key_dir: key_dir}}
  end

  @impl GenServer
  def handle_call({:store, label, share}, _from, state) do
    path = share_path(state.key_dir, label)

    with {:ok, encrypted} <- Crypto.encrypt(share, state.encryption_key, aad_for(label)),
         :ok <- atomic_write(path, encrypted),
         :ok <- File.chmod(path, 0o600) do
      Logger.info("KeyStore: stored share #{label}")
      {:reply, :ok, state}
    else
      {:error, reason} ->
        Logger.error("KeyStore: failed to store share #{label}: #{inspect(reason)}")
        {:reply, {:error, {:store_failed, reason}}, state}
    end
  end

  def handle_call({:load, label}, _from, state) do
    path = share_path(state.key_dir, label)

    case File.read(path) do
      {:ok, encrypted} ->
        result = Crypto.decrypt(encrypted, state.encryption_key, aad_for(label))
        {:reply, result, state}

      {:error, :enoent} ->
        {:reply, {:error, :not_found}, state}

      {:error, reason} ->
        Logger.error("KeyStore: failed to read share #{label}: #{inspect(reason)}")
        {:reply, {:error, {:read_failed, reason}}, state}
    end
  end

  def handle_call({:delete, label}, _from, state) do
    path = share_path(state.key_dir, label)

    if File.exists?(path) do
      # Defense-in-depth overwrite before deletion. Note: on copy-on-write
      # filesystems (ZFS, BTRFS) or SSDs with wear leveling, the original
      # blocks may persist. Full-disk encryption (LUKS/VeraCrypt) is the
      # primary protection for data at rest.
      size = File.stat!(path).size
      File.write!(path, :crypto.strong_rand_bytes(size))
      File.rm!(path)
      Logger.info("KeyStore: deleted share #{label}")
    end

    {:reply, :ok, state}
  end

  @impl GenServer
  def format_status(_reason, [pdict, state]) do
    [pdict, %{state | encryption_key: :redacted}]
  end

  # Write-then-rename: a crash mid-write must not leave a torn share
  # file behind (it would fail decrypt on the next load).
  defp atomic_write(path, data) do
    tmp_path = path <> ".tmp"

    case File.write(tmp_path, data) do
      :ok ->
        case File.rename(tmp_path, path) do
          :ok ->
            :ok

          {:error, reason} ->
            File.rm(tmp_path)
            {:error, {:rename_failed, reason}}
        end

      {:error, reason} ->
        {:error, reason}
    end
  end

  defp share_path(key_dir, label) do
    hash = Base.encode16(:crypto.hash(:sha256, label), case: :lower)
    Path.join(key_dir, "#{hash}.enc")
  end

  # Per-record AAD binds each ciphertext to its label. Swapping
  # `share_a.enc` onto `share_b.enc`'s path then fails decrypt
  # instead of silently loading the wrong share into the wrong slot.
  # Prefix distinguishes future record kinds (never reused).
  defp aad_for(label), do: "cartel-keystore-share:" <> label
end
