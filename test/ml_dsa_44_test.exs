defmodule MessageSignatures.MLDSA44Test do
  use ExUnit.Case, async: true

  alias MessageSignatures.{Algorithms, Error, Message}

  # https://c2sp.org/httpsig-pq@v1.0.1#machine-readable-test-vectors
  @vector File.read!(Path.join(__DIR__, "vectors/httpsig-pq/ml-dsa-44.json")) |> Jason.decode!()
  @seed Base.decode16!(@vector["private_key_seed_hex"], case: :lower)
  @public_key Base.decode64!(@vector["public_key_base64"])
  @signature Base.decode64!(@vector["deterministic_signature_base64"])
  @base Base.decode64!(@vector["signature_base_base64"])
  @created 1_783_368_000

  defp request do
    Message.from_request(
      method: :get,
      url: "https://example.com/foo?param=Value&Pet=dog",
      headers: [{"host", "example.com"}, {"date", "Mon, 06 Jul 2026 20:00:00 GMT"}]
    )
  end

  defp signed_vector do
    message = request()
    "Signature-Input: " <> input = @vector["serialized_signature_input"]
    signature = "sig1=:" <> @vector["deterministic_signature_base64"] <> ":"

    %{
      message
      | headers: message.headers ++ [{"signature-input", input}, {"signature", signature}]
    }
  end

  defp verify(message) do
    MessageSignatures.verify(message,
      key_resolver: fn "test-key-mldsa44", _ -> {:ok, {:ml_dsa_44, @public_key}} end,
      policy: [algorithms: [:ml_dsa_44]],
      now: @created
    )
  end

  test "rejects expanded signing keys and malformed lengths" do
    for size <- [31, 33, 2560] do
      assert Algorithms.sign(:ml_dsa_44, :binary.copy(<<0>>, size), @base) ==
               {:error, :invalid_key}
    end

    for {public_key, signature} <- [
          {binary_part(@public_key, 1, 1311), @signature},
          {@public_key <> <<0>>, @signature},
          {@public_key, binary_part(@signature, 1, 2419)},
          {@public_key, @signature <> <<0>>}
        ] do
      assert Algorithms.verify(:ml_dsa_44, public_key, @base, signature) ==
               {:error, :signature_mismatch}
    end
  end

  if :mldsa44 in :crypto.supports(:public_keys) do
    test "verifies the C2SP signature and rejects a changed message or signature" do
      message = signed_vector()
      assert {:ok, %{algorithm: :ml_dsa_44}} = verify(message)
      assert {:error, %Error{reason: :signature_mismatch}} = verify(%{message | method: "POST"})

      <<first, rest::binary>> = @signature
      altered = <<Bitwise.bxor(first, 1), rest::binary>>

      assert Algorithms.verify(:ml_dsa_44, @public_key, @base, altered) ==
               {:error, :signature_mismatch}

      assert Algorithms.verify(:ml_dsa_44, @public_key, :crypto.hash(:sha256, @base), @signature) ==
               {:error, :signature_mismatch}
    end

    test "signs the unmodified signature base with the C2SP seed" do
      assert {:ok, signature} = Algorithms.sign(:ml_dsa_44, @seed, @base)
      assert byte_size(signature) == 2420
      assert :crypto.verify(:mldsa44, :none, @base, signature, @public_key)
    end

    test "loads seed-only PKCS#8 and SPKI keys and round-trips HTTP signatures" do
      private = pem(:PrivateKeyInfo, {:"ML-DSAPrivateKey", :mldsa44, @seed, <<>>})
      public = pem(:SubjectPublicKeyInfo, {:"ML-DSAPublicKey", :mldsa44, @public_key})

      assert {:ok, {:ml_dsa_44, @seed} = key} =
               MessageSignatures.Key.from_pem(private, :ml_dsa_44)

      assert {:ok, {:ml_dsa_44, @public_key}} = MessageSignatures.Key.from_pem(public, :ml_dsa_44)

      message = request()

      assert {:ok, headers} =
               MessageSignatures.sign(message,
                 key: key,
                 key_id: "test-key-mldsa44",
                 params: [created: @created, alg: true]
               )

      assert {"signature-input", input} = List.keyfind(headers, "signature-input", 0)
      assert input =~ ~s(alg="ml-dsa-44")

      assert {:ok, %{algorithm: :ml_dsa_44}} =
               verify(%{message | headers: message.headers ++ headers})
    end

    test "rejects combined private keys and seeds from another parameter set" do
      combined =
        pem(:PrivateKeyInfo, {:"ML-DSAPrivateKey", :mldsa44, @seed, :binary.copy(<<0>>, 2560)})

      assert {:error, %Error{reason: :invalid_key}} =
               MessageSignatures.Key.from_pem(combined, :ml_dsa_44)

      other = pem(:PrivateKeyInfo, {:"ML-DSAPrivateKey", :mldsa65, @seed, <<>>})

      assert {:error, %Error{reason: :invalid_key}} =
               MessageSignatures.Key.from_pem(other, :ml_dsa_44)
    end

    defp pem(type, key), do: :public_key.pem_encode([:public_key.pem_entry_encode(type, key)])
  else
    test "reports when the runtime cannot sign or verify ML-DSA-44" do
      assert {:error, %Error{reason: :algorithm_unavailable, algorithm: :ml_dsa_44}} =
               MessageSignatures.sign(request(), key: {:ml_dsa_44, @seed})

      assert {:error, %Error{reason: :algorithm_unavailable, algorithm: :ml_dsa_44}} =
               verify(signed_vector())
    end
  end
end
