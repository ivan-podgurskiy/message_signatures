defmodule MessageSignatures.Algorithms do
  @moduledoc false

  alias MessageSignatures.ECDSA

  @p256_oid {1, 2, 840, 10_045, 3, 1, 7}
  @p384_oid {1, 3, 132, 0, 34}

  @registry %{
    hmac_sha256: %{iana: "hmac-sha256"},
    ed25519: %{iana: "ed25519"},
    ml_dsa_44: %{iana: "ml-dsa-44", crypto: :mldsa44, public_size: 1312, signature_size: 2420},
    ml_dsa_65: %{iana: "ml-dsa-65", crypto: :mldsa65, public_size: 1952, signature_size: 3309},
    ml_dsa_87: %{iana: "ml-dsa-87", crypto: :mldsa87, public_size: 2592, signature_size: 4627},
    ecdsa_p256_sha256: %{
      iana: "ecdsa-p256-sha256",
      hash: :sha256,
      size: 32,
      curves: [@p256_oid, :secp256r1]
    },
    ecdsa_p384_sha384: %{
      iana: "ecdsa-p384-sha384",
      hash: :sha384,
      size: 48,
      curves: [@p384_oid, :secp384r1]
    },
    rsa_pss_sha512: %{iana: "rsa-pss-sha512"},
    rsa_v1_5_sha256: %{iana: "rsa-v1_5-sha256"}
  }

  @from_iana Map.new(@registry, fn {atom, %{iana: iana}} -> {iana, atom} end)
  @ml_dsa [:ml_dsa_44, :ml_dsa_65, :ml_dsa_87]
  @pss_opts [rsa_padding: :rsa_pkcs1_pss_padding, rsa_pss_saltlen: 64, rsa_mgf1_md: :sha512]

  @spec list() :: [atom()]
  def list, do: Map.keys(@registry)

  @spec known?(atom()) :: boolean()
  def known?(alg), do: is_map_key(@registry, alg)

  @spec from_iana(String.t()) :: {:ok, atom()} | :error
  def from_iana(iana) when is_binary(iana), do: Map.fetch(@from_iana, iana)

  @spec to_iana(atom()) :: String.t()
  def to_iana(alg), do: Map.fetch!(@registry, alg).iana

  @doc "The `:crypto` name and public key size of an ML-DSA algorithm, or nil."
  @spec ml_dsa(atom()) :: %{crypto: atom(), public_size: pos_integer()} | nil
  def ml_dsa(alg) when alg in @ml_dsa, do: Map.fetch!(@registry, alg)
  def ml_dsa(_alg), do: nil

  @spec sign(atom(), term(), iodata()) ::
          {:ok, binary()} | {:error, :invalid_key | :algorithm_unavailable}
  def sign(:hmac_sha256, secret, base) when is_binary(secret),
    do: safe_sign(fn -> :crypto.mac(:hmac, :sha256, secret, base) end)

  def sign(:ed25519, private_key, base)
      when is_binary(private_key) and byte_size(private_key) == 32,
      do: safe_sign(fn -> :crypto.sign(:eddsa, :none, base, [private_key, :ed25519]) end)

  # C2SP httpsig-pq uses pure ML-DSA with an empty context and a 32-byte seed.
  def sign(alg, <<seed::binary-size(32)>>, base) when alg in @ml_dsa do
    %{crypto: crypto} = Map.fetch!(@registry, alg)

    with :ok <- require_ml_dsa(crypto) do
      safe_sign(fn -> :crypto.sign(crypto, :none, base, {:seed, seed}) end)
    end
  end

  def sign(alg, private_key, base) when alg in [:ecdsa_p256_sha256, :ecdsa_p384_sha384] do
    %{hash: hash, size: size, curves: curves} = Map.fetch!(@registry, alg)

    if ecdsa_private_key?(private_key, curves) do
      with {:ok, der} <- safe_sign(fn -> :public_key.sign(base, hash, private_key) end),
           {:ok, raw} <- ECDSA.der_to_raw(der, size) do
        {:ok, raw}
      else
        _ -> {:error, :invalid_key}
      end
    else
      {:error, :invalid_key}
    end
  end

  def sign(:rsa_pss_sha512, private_key, base) do
    if rsa_private_key?(private_key) do
      safe_sign(fn -> :public_key.sign(base, :sha512, private_key, @pss_opts) end)
    else
      {:error, :invalid_key}
    end
  end

  def sign(:rsa_v1_5_sha256, private_key, base) do
    if rsa_private_key?(private_key) do
      safe_sign(fn -> :public_key.sign(base, :sha256, private_key) end)
    else
      {:error, :invalid_key}
    end
  end

  def sign(_alg, _key_material, _base), do: {:error, :invalid_key}

  @spec verify(atom(), term(), iodata(), binary()) ::
          :ok | {:error, :signature_mismatch | :algorithm_unavailable}
  def verify(:hmac_sha256, secret, base, signature)
      when is_binary(secret) and is_binary(signature) do
    check(fn ->
      mac = :crypto.mac(:hmac, :sha256, secret, base)
      byte_size(signature) == byte_size(mac) and :crypto.hash_equals(mac, signature)
    end)
  end

  def verify(:ed25519, public_key, base, signature)
      when is_binary(public_key) and byte_size(public_key) == 32 and is_binary(signature) and
             byte_size(signature) == 64,
      do: check(fn -> :crypto.verify(:eddsa, :none, base, signature, [public_key, :ed25519]) end)

  def verify(alg, public_key, base, signature)
      when alg in @ml_dsa and is_binary(public_key) and is_binary(signature) do
    %{crypto: crypto, public_size: public_size, signature_size: signature_size} =
      Map.fetch!(@registry, alg)

    if byte_size(public_key) == public_size and byte_size(signature) == signature_size do
      with :ok <- require_ml_dsa(crypto) do
        check(fn -> :crypto.verify(crypto, :none, base, signature, public_key) end)
      end
    else
      {:error, :signature_mismatch}
    end
  end

  def verify(alg, public_key, base, signature)
      when alg in [:ecdsa_p256_sha256, :ecdsa_p384_sha384] and is_binary(signature) do
    %{hash: hash, size: size, curves: curves} = Map.fetch!(@registry, alg)

    if ecdsa_public_key?(public_key, curves) do
      case ECDSA.raw_to_der(signature, size) do
        {:ok, der} -> check(fn -> :public_key.verify(base, hash, der, public_key) end)
        {:error, _} -> {:error, :signature_mismatch}
      end
    else
      {:error, :signature_mismatch}
    end
  end

  def verify(:rsa_pss_sha512, public_key, base, signature) when is_binary(signature) do
    if rsa_public_key?(public_key) do
      check(fn -> :public_key.verify(base, :sha512, signature, public_key, @pss_opts) end)
    else
      {:error, :signature_mismatch}
    end
  end

  def verify(:rsa_v1_5_sha256, public_key, base, signature) when is_binary(signature) do
    if rsa_public_key?(public_key) do
      check(fn -> :public_key.verify(base, :sha256, signature, public_key) end)
    else
      {:error, :signature_mismatch}
    end
  end

  def verify(_alg, _key_material, _base, _signature), do: {:error, :signature_mismatch}

  defp require_ml_dsa(crypto) do
    if crypto in :crypto.supports(:public_keys), do: :ok, else: {:error, :algorithm_unavailable}
  end

  defp ecdsa_private_key?(
         {:ECPrivateKey, _version, private, {:namedCurve, curve}, _public, _attrs},
         curves
       )
       when is_binary(private),
       do: curve in curves

  defp ecdsa_private_key?(_key, _curves), do: false

  defp ecdsa_public_key?({{:ECPoint, public}, {:namedCurve, curve}}, curves)
       when is_binary(public),
       do: curve in curves

  defp ecdsa_public_key?(_key, _curves), do: false

  defp rsa_private_key?(key)
       when is_tuple(key) and tuple_size(key) >= 5 and elem(key, 0) == :RSAPrivateKey and
              is_integer(elem(key, 2)) and is_integer(elem(key, 3)) and is_integer(elem(key, 4)),
       do: true

  defp rsa_private_key?(_key), do: false

  defp rsa_public_key?({:RSAPublicKey, modulus, exponent})
       when is_integer(modulus) and is_integer(exponent),
       do: true

  defp rsa_public_key?(_key), do: false

  defp safe_sign(fun) do
    {:ok, fun.()}
  rescue
    _ -> {:error, :invalid_key}
  catch
    _, _ -> {:error, :invalid_key}
  end

  defp check(fun) do
    if fun.(), do: :ok, else: {:error, :signature_mismatch}
  rescue
    _ -> {:error, :signature_mismatch}
  catch
    _, _ -> {:error, :signature_mismatch}
  end
end
