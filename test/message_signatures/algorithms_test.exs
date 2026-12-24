defmodule MessageSignatures.AlgorithmsTest do
  use ExUnit.Case, async: true

  import Bitwise

  alias MessageSignatures.{Algorithms, Key}

  @base "\"@method\": POST\n\"@signature-params\": ();created=1"
  @ed25519_oid {1, 3, 101, 112}
  @rsa_pss_pkcs8_pem """
  -----BEGIN PRIVATE KEY-----
  MIICdQIBADALBgkqhkiG9w0BAQoEggJhMIICXQIBAAKBgQDJPpHq/SVYhCe2GaQs
  CvWf0DASTKEIM1bwMcdWyS9SfF4PvxZnDPx8KgKk1rcydnEDcvaV72h9wrOhsQK5
  aPewm4T7ZIM27X2t/joXBdt03NXJxrBKnmP+68FIet982SmR1gSA3Prx5UMGpOWQ
  jFDNX9Py8Qn9muCSZASJp7yGHQIDAQABAoGBAIzdgWJNhECrcOiklihGG5ycK6oD
  fYyx8x76mSAEf11rtKOtDE9h5bI77dHYgi+OfJj/dd+Jz0iIaxi5QMDr2sPCbcPh
  sjL6W5JzYqZZg6b649mTOiD9EJP9sLB2GBdNJie8BOg8cXNCDdVn4O4CPOU57fH+
  gMwgJMu5Ag1eINK5AkEA/90No8WD53Ui19vpdteQ12WqwpXTOx4Fm3nfza08XaHT
  PZhYbKu42LWhnedSgR/1rqhD75BoJS8HWSSSNcl0wwJBAMlaDoCWTBUet0lLsmKH
  BMO9WkwazMvauM0tjyTn+pAlzT+zN/p8Bljrxm5XmRa0Mw0s6WinbgLxLDsXd9n6
  658CQCI0MdOX3uc9MHg8zLv3W0SAMdCraL55Z/R92V5Mb0pxDKUqTX/RgPdvaHiM
  aOocFKLRmatX2aRG4iuXiPgpwzMCQDFODB8QrrC9RMR99MCLr27+/w2DwoJonLgh
  X9v5sjF6EDh4+kwr8qHzmjOK38HffmDLjpxB43508A/IP2DxQKECQQCJXWcpRJgJ
  Z2QX1DLzy01ad85G2pio+xLiiXUNQNTUfb9Dfc09oTeVfwgvPga9lAwHK3W2cAVo
  sMWFhHXVJGtF
  -----END PRIVATE KEY-----
  """

  test "IANA mapping, membership, and listing round-trip" do
    registry = [
      hmac_sha256: "hmac-sha256",
      ed25519: "ed25519",
      ml_dsa_44: "ml-dsa-44",
      ml_dsa_65: "ml-dsa-65",
      ml_dsa_87: "ml-dsa-87",
      ecdsa_p256_sha256: "ecdsa-p256-sha256",
      ecdsa_p384_sha384: "ecdsa-p384-sha384",
      rsa_pss_sha512: "rsa-pss-sha512",
      rsa_v1_5_sha256: "rsa-v1_5-sha256"
    ]

    for {atom, iana} <- registry do
      assert Algorithms.to_iana(atom) == iana
      assert Algorithms.from_iana(iana) == {:ok, atom}
      assert Algorithms.known?(atom)
    end

    assert Enum.sort(Algorithms.list()) == Enum.sort(Keyword.keys(registry))
    assert Algorithms.from_iana("rsa-sha1") == :error
    refute Algorithms.known?(:rot13)
  end

  test "hmac-sha256 signs deterministically and rejects unequal lengths" do
    secret = :crypto.strong_rand_bytes(64)

    assert {:ok, mac} = Algorithms.sign(:hmac_sha256, secret, @base)
    assert mac == :crypto.mac(:hmac, :sha256, secret, @base)
    assert Algorithms.verify(:hmac_sha256, secret, @base, mac) == :ok

    assert Algorithms.verify(:hmac_sha256, secret, @base, flip(mac)) ==
             {:error, :signature_mismatch}

    assert Algorithms.verify(:hmac_sha256, secret, @base, "short") ==
             {:error, :signature_mismatch}
  end

  test "ed25519 signs and verifies with raw 32-byte keys" do
    {pub, priv} = :crypto.generate_key(:eddsa, :ed25519)

    assert {:ok, sig} = Algorithms.sign(:ed25519, priv, @base)
    assert byte_size(sig) == 64
    assert Algorithms.verify(:ed25519, pub, @base, sig) == :ok

    assert Algorithms.verify(:ed25519, pub, @base, flip(sig)) ==
             {:error, :signature_mismatch}

    assert Algorithms.sign(:ed25519, "too-short", @base) == {:error, :invalid_key}

    assert Algorithms.verify(:ed25519, "too-short", @base, sig) ==
             {:error, :signature_mismatch}
  end

  test "Key.from_pem loads Ed25519 PKCS#8 private and SPKI public keys" do
    {public_key, private_key} = :crypto.generate_key(:eddsa, :ed25519)

    assert {:ok, {:ed25519, decoded_private_key}} =
             Key.from_pem(ed25519_private_pem(private_key), :ed25519)

    assert {:ok, {:ed25519, decoded_public_key}} =
             Key.from_pem(ed25519_public_pem(public_key), :ed25519)

    assert {:ok, signature} = Algorithms.sign(:ed25519, decoded_private_key, @base)
    assert Algorithms.verify(:ed25519, decoded_public_key, @base, signature) == :ok

    assert {:error, %MessageSignatures.Error{reason: :invalid_key}} =
             Key.from_pem(ed25519_public_pem(public_key), :ecdsa_p256_sha256)
  end

  test "ecdsa-p256-sha256 produces fixed-width raw signatures" do
    priv = :public_key.generate_key({:namedCurve, :secp256r1})
    {:ECPrivateKey, _, _, params, pub_point, _} = priv
    pub = {{:ECPoint, pub_point}, params}

    assert {:ok, sig} = Algorithms.sign(:ecdsa_p256_sha256, priv, @base)
    assert byte_size(sig) == 64
    assert Algorithms.verify(:ecdsa_p256_sha256, pub, @base, sig) == :ok

    assert Algorithms.verify(:ecdsa_p256_sha256, pub, @base, flip(sig)) ==
             {:error, :signature_mismatch}

    assert Algorithms.verify(:ecdsa_p256_sha256, pub, @base, <<0::63*8>>) ==
             {:error, :signature_mismatch}
  end

  test "ecdsa-p384-sha384 produces fixed-width raw signatures" do
    priv = :public_key.generate_key({:namedCurve, :secp384r1})
    {:ECPrivateKey, _, _, params, pub_point, _} = priv
    pub = {{:ECPoint, pub_point}, params}

    assert {:ok, sig} = Algorithms.sign(:ecdsa_p384_sha384, priv, @base)
    assert byte_size(sig) == 96
    assert Algorithms.verify(:ecdsa_p384_sha384, pub, @base, sig) == :ok
  end

  @tag timeout: 120_000
  test "rsa-pss-sha512 and rsa-v1_5-sha256 sign and verify" do
    priv = :public_key.generate_key({:rsa, 2048, 65_537})
    {:RSAPrivateKey, _, n, e, _, _, _, _, _, _, _} = priv
    pub = {:RSAPublicKey, n, e}

    assert {:ok, {:rsa_pss_sha512, pem_private}} =
             Key.from_pem(pem(:RSAPrivateKey, priv), :rsa_pss_sha512)

    assert {:ok, {:rsa_pss_sha512, pem_public}} =
             Key.from_pem(public_pem(pub), :rsa_pss_sha512)

    assert {:error, %MessageSignatures.Error{reason: :invalid_key}} =
             Key.from_pem(public_pem(pub), :ecdsa_p256_sha256)

    assert {:ok, pss} = Algorithms.sign(:rsa_pss_sha512, pem_private, @base)
    assert Algorithms.verify(:rsa_pss_sha512, pem_public, @base, pss) == :ok

    assert :public_key.verify(
             @base,
             :sha512,
             pss,
             pub,
             rsa_padding: :rsa_pkcs1_pss_padding,
             rsa_pss_saltlen: 64,
             rsa_mgf1_md: :sha512
           )

    direct_pss =
      :public_key.sign(
        @base,
        :sha512,
        priv,
        rsa_padding: :rsa_pkcs1_pss_padding,
        rsa_pss_saltlen: 64,
        rsa_mgf1_md: :sha512
      )

    assert Algorithms.verify(:rsa_pss_sha512, pem_public, @base, direct_pss) == :ok

    assert Algorithms.verify(:rsa_pss_sha512, pem_public, @base, flip(pss)) ==
             {:error, :signature_mismatch}

    assert {:ok, v15} = Algorithms.sign(:rsa_v1_5_sha256, pem_private, @base)
    assert Algorithms.verify(:rsa_v1_5_sha256, pub, @base, v15) == :ok

    assert Algorithms.verify(:rsa_v1_5_sha256, pub, @base, flip(v15)) ==
             {:error, :signature_mismatch}

    assert {:ok, pss2} = Algorithms.sign(:rsa_pss_sha512, pem_private, @base)
    assert pss != pss2
    assert Algorithms.verify(:rsa_pss_sha512, pem_public, @base, pss2) == :ok
  end

  test "invalid algorithms and key material fail closed" do
    assert Algorithms.sign(:rsa_pss_sha512, "not-a-key", @base) == {:error, :invalid_key}
    assert Algorithms.sign(:unknown, "not-a-key", @base) == {:error, :invalid_key}

    assert Algorithms.verify(:unknown, "not-a-key", @base, "not-a-signature") ==
             {:error, :signature_mismatch}

    assert Algorithms.verify(:rsa_pss_sha512, "not-a-key", @base, "not-a-signature") ==
             {:error, :signature_mismatch}
  end

  test "Key.from_pem validates algorithm key type and EC curve" do
    p256_pem = private_pem(:secp256r1)
    p384_pem = private_pem(:secp384r1)

    assert {:ok, {:ecdsa_p256_sha256, {:ECPrivateKey, _, _, _, _, _}}} =
             Key.from_pem(p256_pem, :ecdsa_p256_sha256)

    assert {:error, %MessageSignatures.Error{reason: :invalid_key}} =
             Key.from_pem(p256_pem, :ecdsa_p384_sha384)

    assert {:error, %MessageSignatures.Error{reason: :invalid_key}} =
             Key.from_pem(p256_pem, :rsa_pss_sha512)

    assert {:ok, {:ecdsa_p384_sha384, {:ECPrivateKey, _, _, _, _, _}}} =
             Key.from_pem(p384_pem, :ecdsa_p384_sha384)

    assert {:error, %MessageSignatures.Error{reason: :invalid_key}} =
             Key.from_pem("not a pem", :ed25519)
  end

  test "Key.from_pem loads P-256 and P-384 SPKI public keys for verification" do
    for {curve, alg} <- [
          {:secp256r1, :ecdsa_p256_sha256},
          {:secp384r1, :ecdsa_p384_sha384}
        ] do
      {private_key, public_key} = ec_keypair(curve)

      assert {:ok, {^alg, decoded_public_key}} = Key.from_pem(public_pem(public_key), alg)
      assert {:ok, signature} = Algorithms.sign(alg, private_key, @base)
      assert Algorithms.verify(alg, decoded_public_key, @base, signature) == :ok
    end

    {_private_key, p256_public_key} = ec_keypair(:secp256r1)

    assert {:error, %MessageSignatures.Error{reason: :invalid_key}} =
             Key.from_pem(public_pem(p256_public_key), :ecdsa_p384_sha384)
  end

  test "Key.from_pem unwraps RSA-PSS PKCS#8 keys" do
    assert {:ok, {:rsa_v1_5_sha256, private_key}} =
             Key.from_pem(@rsa_pss_pkcs8_pem, :rsa_v1_5_sha256)

    {:RSAPrivateKey, _, modulus, exponent, _, _, _, _, _, _, _} = private_key
    public_key = {:RSAPublicKey, modulus, exponent}

    assert {:ok, signature} = Algorithms.sign(:rsa_v1_5_sha256, private_key, @base)
    assert Algorithms.verify(:rsa_v1_5_sha256, public_key, @base, signature) == :ok
  end

  defp private_pem(curve) do
    curve
    |> then(&:public_key.generate_key({:namedCurve, &1}))
    |> then(&:public_key.pem_entry_encode(:ECPrivateKey, &1))
    |> List.wrap()
    |> :public_key.pem_encode()
  end

  defp ec_keypair(curve) do
    private_key = :public_key.generate_key({:namedCurve, curve})
    {:ECPrivateKey, _, _, params, point, _} = private_key
    {private_key, {{:ECPoint, point}, params}}
  end

  defp ed25519_private_pem(private_key) do
    pem(
      :PrivateKeyInfo,
      {:ECPrivateKey, 1, private_key, {:namedCurve, @ed25519_oid}, :asn1_NOVALUE, :asn1_NOVALUE}
    )
  end

  defp ed25519_public_pem(public_key),
    do: public_pem({{:ECPoint, public_key}, {:namedCurve, @ed25519_oid}})

  defp public_pem(public_key), do: pem(:SubjectPublicKeyInfo, public_key)

  defp pem(type, key), do: :public_key.pem_encode([:public_key.pem_entry_encode(type, key)])

  defp flip(<<first, rest::binary>>), do: <<bxor(first, 1), rest::binary>>
end
