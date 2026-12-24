# https://c2sp.org/httpsig-pq@v1.0.1#machine-readable-test-vectors
for {alg, crypto_alg, iana, public_size, signature_size, expanded_size, other_crypto_alg} <- [
      {:ml_dsa_44, :mldsa44, "ml-dsa-44", 1312, 2420, 2560, :mldsa65},
      {:ml_dsa_65, :mldsa65, "ml-dsa-65", 1952, 3309, 4032, :mldsa87},
      {:ml_dsa_87, :mldsa87, "ml-dsa-87", 2592, 4627, 4896, :mldsa44}
    ] do
  defmodule Module.concat(MessageSignatures, "MLDSA#{String.slice(iana, -2, 2)}Test") do
    use ExUnit.Case, async: true

    alias MessageSignatures.{Algorithms, Error, Message}

    @alg alg
    @crypto_alg crypto_alg
    @iana iana
    @public_size public_size
    @signature_size signature_size
    @expanded_size expanded_size
    @other_crypto_alg other_crypto_alg

    @vector File.read!(Path.join(__DIR__, "vectors/httpsig-pq/#{iana}.json")) |> Jason.decode!()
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
        key_resolver: fn _key_id, _context -> {:ok, {@alg, @public_key}} end,
        policy: [algorithms: [@alg]],
        now: @created
      )
    end

    test "the vector has the sizes the specification gives" do
      assert byte_size(@seed) == 32
      assert byte_size(@public_key) == @public_size
      assert byte_size(@signature) == @signature_size
      assert @vector["serialized_signature_input"] =~ ~s(alg="#{@iana}")
    end

    test "rejects expanded signing keys and malformed lengths" do
      for size <- [31, 33, @expanded_size] do
        assert Algorithms.sign(@alg, :binary.copy(<<0>>, size), @base) ==
                 {:error, :invalid_key}
      end

      for {public_key, signature} <- [
            {binary_part(@public_key, 1, @public_size - 1), @signature},
            {@public_key <> <<0>>, @signature},
            {@public_key, binary_part(@signature, 1, @signature_size - 1)},
            {@public_key, @signature <> <<0>>}
          ] do
        assert Algorithms.verify(@alg, public_key, @base, signature) ==
                 {:error, :signature_mismatch}
      end
    end

    if crypto_alg in :crypto.supports(:public_keys) do
      test "verifies the C2SP signature and rejects a changed message or signature" do
        message = signed_vector()
        assert {:ok, %{algorithm: @alg}} = verify(message)
        assert {:error, %Error{reason: :signature_mismatch}} = verify(%{message | method: "POST"})

        <<first, rest::binary>> = @signature
        altered = <<Bitwise.bxor(first, 1), rest::binary>>

        assert Algorithms.verify(@alg, @public_key, @base, altered) ==
                 {:error, :signature_mismatch}

        assert Algorithms.verify(@alg, @public_key, :crypto.hash(:sha256, @base), @signature) ==
                 {:error, :signature_mismatch}
      end

      test "signs the unmodified signature base with the C2SP seed" do
        assert {:ok, signature} = Algorithms.sign(@alg, @seed, @base)
        assert byte_size(signature) == @signature_size
        assert :crypto.verify(@crypto_alg, :none, @base, signature, @public_key)
      end

      test "loads seed-only PKCS#8 and SPKI keys and round-trips HTTP signatures" do
        private = pem(:PrivateKeyInfo, {:"ML-DSAPrivateKey", @crypto_alg, @seed, <<>>})
        public = pem(:SubjectPublicKeyInfo, {:"ML-DSAPublicKey", @crypto_alg, @public_key})

        assert {:ok, {@alg, @seed} = key} = MessageSignatures.Key.from_pem(private, @alg)
        assert {:ok, {@alg, @public_key}} = MessageSignatures.Key.from_pem(public, @alg)

        message = request()

        assert {:ok, headers} =
                 MessageSignatures.sign(message,
                   key: key,
                   key_id: "test-key",
                   params: [created: @created, alg: true]
                 )

        assert {"signature-input", input} = List.keyfind(headers, "signature-input", 0)
        assert input =~ ~s(alg="#{@iana}")

        assert {:ok, %{algorithm: @alg}} =
                 verify(%{message | headers: message.headers ++ headers})
      end

      test "rejects combined private keys and keys from another parameter set" do
        combined =
          pem(
            :PrivateKeyInfo,
            {:"ML-DSAPrivateKey", @crypto_alg, @seed, :binary.copy(<<0>>, @expanded_size)}
          )

        assert {:error, %Error{reason: :invalid_key}} =
                 MessageSignatures.Key.from_pem(combined, @alg)

        other = pem(:PrivateKeyInfo, {:"ML-DSAPrivateKey", @other_crypto_alg, @seed, <<>>})

        assert {:error, %Error{reason: :invalid_key}} =
                 MessageSignatures.Key.from_pem(other, @alg)
      end

      defp pem(type, key), do: :public_key.pem_encode([:public_key.pem_entry_encode(type, key)])
    else
      test "reports when the runtime cannot sign or verify" do
        assert {:error, %Error{reason: :algorithm_unavailable, algorithm: @alg}} =
                 MessageSignatures.sign(request(), key: {@alg, @seed})

        assert {:error, %Error{reason: :algorithm_unavailable, algorithm: @alg}} =
                 verify(signed_vector())
      end
    end
  end
end
