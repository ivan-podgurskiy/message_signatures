defmodule MessageSignatures.ECDSA do
  @moduledoc false

  # RFC 9421 §3.3.3-3.3.4: ECDSA signatures on the wire are the raw
  # fixed-width concatenation r || s (big-endian, zero-padded to the curve
  # byte width). :crypto/:public_key produce and consume DER
  # ECDSA-Sig-Value. Leading-zero r/s values are the historical interop
  # bug in other ecosystems' converters; the property tests pin them.

  @spec der_to_raw(binary(), pos_integer()) ::
          {:ok, binary()} | {:error, :invalid_signature_encoding}
  def der_to_raw(der, size) when is_binary(der) and is_integer(size) do
    {:"ECDSA-Sig-Value", r, s} = :public_key.der_decode(:"ECDSA-Sig-Value", der)
    max = Integer.pow(2, size * 8)

    if r > 0 and s > 0 and r < max and s < max do
      {:ok,
       <<r::unsigned-big-integer-size(size)-unit(8), s::unsigned-big-integer-size(size)-unit(8)>>}
    else
      {:error, :invalid_signature_encoding}
    end
  rescue
    _ -> {:error, :invalid_signature_encoding}
  catch
    _, _ -> {:error, :invalid_signature_encoding}
  end

  @spec raw_to_der(binary(), pos_integer()) ::
          {:ok, binary()} | {:error, :invalid_signature_encoding}
  def raw_to_der(raw, size) when byte_size(raw) == size * 2 do
    <<r::unsigned-big-integer-size(^size)-unit(8), s::unsigned-big-integer-size(^size)-unit(8)>> =
      raw

    {:ok, :public_key.der_encode(:"ECDSA-Sig-Value", {:"ECDSA-Sig-Value", r, s})}
  rescue
    _ -> {:error, :invalid_signature_encoding}
  end

  def raw_to_der(_raw, _size), do: {:error, :invalid_signature_encoding}
end
