defmodule MessageSignatures.Key do
  @moduledoc """
  Loads PEM-encoded keys into the `{algorithm, key_material}` pairs used
  by signing and verification operations.
  """

  alias MessageSignatures.{Algorithms, Error}

  @ed25519_oid {1, 3, 101, 112}
  @p256_oid {1, 2, 840, 10_045, 3, 1, 7}
  @p384_oid {1, 3, 132, 0, 34}

  @spec from_pem(String.t(), atom()) :: {:ok, {atom(), term()}} | {:error, Error.t()}
  def from_pem(pem, alg) when is_binary(pem) and is_atom(alg) do
    case :public_key.pem_decode(pem) do
      [] -> invalid(alg, "no PEM entries")
      [entry | _] -> classify(decode_entry(entry), alg)
    end
  rescue
    _ -> invalid(alg, "PEM decode raised")
  catch
    _, _ -> invalid(alg, "PEM decode raised")
  end

  # OTP >=25 decodes RSASSA-PSS PrivateKeyInfo as
  # `{RSAPrivateKey, RSASSA-PSS-params}`. Normalize it to the RSA key material
  # used by the algorithms registry.
  defp decode_entry({:PrivateKeyInfo, _der, :not_encrypted} = entry) do
    entry
    |> :public_key.pem_entry_decode()
    |> unwrap_rsa_pss_private_key()
  end

  defp decode_entry(entry), do: :public_key.pem_entry_decode(entry)

  defp unwrap_rsa_pss_private_key({key, _params} = pair)
       when is_tuple(key) and tuple_size(key) >= 1 do
    if elem(key, 0) == :RSAPrivateKey, do: key, else: pair
  end

  defp unwrap_rsa_pss_private_key(key), do: key

  defp classify(
         {:ECPrivateKey, _version, private, {:namedCurve, curve}, _public, _attributes},
         :ed25519
       )
       when curve in [@ed25519_oid, :ed25519] and is_binary(private) and byte_size(private) == 32,
       do: {:ok, {:ed25519, private}}

  defp classify({{:ECPoint, public}, {:namedCurve, curve}}, :ed25519)
       when curve in [@ed25519_oid, :ed25519] and is_binary(public) and byte_size(public) == 32,
       do: {:ok, {:ed25519, public}}

  defp classify({:"ML-DSAPrivateKey", crypto, <<seed::binary-size(32)>>, <<>>}, alg)
       when alg in [:ml_dsa_44, :ml_dsa_65, :ml_dsa_87] do
    case Algorithms.ml_dsa(alg) do
      %{crypto: ^crypto} -> {:ok, {alg, seed}}
      _ -> invalid(alg, "key type does not match algorithm")
    end
  end

  defp classify({:"ML-DSAPublicKey", crypto, public}, alg)
       when alg in [:ml_dsa_44, :ml_dsa_65, :ml_dsa_87] and is_binary(public) do
    case Algorithms.ml_dsa(alg) do
      %{crypto: ^crypto, public_size: size} when byte_size(public) == size -> {:ok, {alg, public}}
      _ -> invalid(alg, "key type does not match algorithm")
    end
  end

  defp classify(
         {:ECPrivateKey, _version, _private, {:namedCurve, curve}, _public, _attributes} = key,
         alg
       )
       when alg in [:ecdsa_p256_sha256, :ecdsa_p384_sha384] do
    if curve in expected_curves(alg), do: {:ok, {alg, key}}, else: invalid(alg, "curve mismatch")
  end

  defp classify({{:ECPoint, _public}, {:namedCurve, curve}} = key, alg)
       when alg in [:ecdsa_p256_sha256, :ecdsa_p384_sha384] do
    if curve in expected_curves(alg), do: {:ok, {alg, key}}, else: invalid(alg, "curve mismatch")
  end

  defp classify(key, alg) when alg in [:rsa_pss_sha512, :rsa_v1_5_sha256] do
    if rsa_key?(key),
      do: {:ok, {alg, key}},
      else: invalid(alg, "key type does not match algorithm")
  end

  defp classify(_key, alg), do: invalid(alg, "key type does not match algorithm")

  defp expected_curves(:ecdsa_p256_sha256), do: [@p256_oid, :secp256r1]
  defp expected_curves(:ecdsa_p384_sha384), do: [@p384_oid, :secp384r1]

  defp rsa_key?(key)
       when is_tuple(key) and tuple_size(key) >= 1 and
              elem(key, 0) in [:RSAPrivateKey, :RSAPublicKey],
       do: true

  defp rsa_key?(_key), do: false

  defp invalid(alg, detail),
    do: {:error, %Error{reason: :invalid_key, algorithm: alg, detail: detail}}
end
