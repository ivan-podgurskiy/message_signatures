defmodule MessageSignaturesTest do
  use ExUnit.Case, async: true

  alias MessageSignatures.Message

  @secret Base.decode64!(
            "uzvJfB4u3N0Jy4T7NZ75MDVcr8zSTInedJtkgcu46YW4XByzNJjxBdtjUkdJPBtbmHhIDi6pcl8jsasjlTMtDQ=="
          )

  defp request do
    Message.from_request(
      method: :post,
      url: "https://example.com/foo?param=Value&Pet=dog",
      headers: [
        {"date", "Tue, 20 Apr 2021 02:07:55 GMT"},
        {"content-type", "application/json"}
      ]
    )
  end

  describe "sign/2" do
    test "produces byte-exact headers for deterministic algorithms" do
      {:ok, headers} =
        MessageSignatures.sign(request(),
          key: {:hmac_sha256, @secret},
          key_id: "test-shared-secret",
          components: ["@authority"],
          params: [created: 1_618_884_473]
        )

      assert [{"signature-input", si}, {"signature", sig}] = headers
      assert si == ~s{sig1=("@authority");created=1618884473;keyid="test-shared-secret"}

      base =
        ~s|"@authority": example.com\n| <>
          ~s|"@signature-params": ("@authority");created=1618884473;keyid="test-shared-secret"|

      expected_mac = Base.encode64(:crypto.mac(:hmac, :sha256, @secret, base))
      assert sig == "sig1=:#{expected_mac}:"
    end

    test "labels, tags, expires_in and alg param" do
      {:ok, [{_, si}, {_, signature}]} =
        MessageSignatures.sign(request(),
          key: {:hmac_sha256, @secret},
          key_id: "k",
          label: "reqsig",
          components: ["@method"],
          params: [
            created: 1_000,
            expires_in: 300,
            nonce: "nonce",
            alg: true,
            tag: "app-v1"
          ]
        )

      assert si ==
               ~s{reqsig=("@method");created=1000;expires=1300;nonce="nonce";alg="hmac-sha256";keyid="k";tag="app-v1"}

      assert String.starts_with?(signature, "reqsig=:")
    end

    test "created defaults to now" do
      before = System.os_time(:second)

      {:ok, [{_, si}, _]} =
        MessageSignatures.sign(request(), key: {:hmac_sha256, @secret}, components: ["@method"])

      [created] = Regex.run(~r/created=(\d+)/, si, capture: :all_but_first)
      assert String.to_integer(created) in before..(before + 5)
    end

    test "default components per message kind" do
      {:ok, [{_, si}, _]} = MessageSignatures.sign(request(), key: {:hmac_sha256, @secret})
      assert si =~ ~s{("@method" "@target-uri")}

      resp = Message.from_response(status: 200, headers: [], request: request())
      {:ok, [{_, si_resp}, _]} = MessageSignatures.sign(resp, key: {:hmac_sha256, @secret})
      assert si_resp =~ ~s{("@status")}
    end

    test "signing errors propagate" do
      assert {:error, %MessageSignatures.Error{reason: :component_not_found}} =
               MessageSignatures.sign(request(),
                 key: {:hmac_sha256, @secret},
                 components: ["x-absent"]
               )

      assert {:error, %MessageSignatures.Error{reason: :invalid_key}} =
               MessageSignatures.sign(request(),
                 key: {:ed25519, "short"},
                 components: ["@method"]
               )
    end

    test "rejects malformed labels and maps unknown algorithms" do
      assert {:error, %MessageSignatures.Error{reason: :malformed_signature_input}} =
               MessageSignatures.sign(request(), key: {:hmac_sha256, @secret}, label: "Bad")

      assert {:error, %MessageSignatures.Error{reason: :unknown_algorithm, algorithm: :unknown}} =
               MessageSignatures.sign(request(), key: {:unknown, @secret})
    end

    test "raises for invalid caller options and missing keys" do
      assert_raise ArgumentError, fn ->
        MessageSignatures.sign(request(), key: {:hmac_sha256, @secret}, unknown: true)
      end

      assert_raise ArgumentError, fn ->
        MessageSignatures.sign(request(), components: ["@method"])
      end
    end

    test "does not reinterpret explicit false options as defaults" do
      for option <- [
            label: false,
            components: false,
            components: [123],
            params: false,
            params: [1],
            key_id: false
          ] do
        assert {:error, %MessageSignatures.Error{reason: :malformed_signature_input}} =
                 MessageSignatures.sign(
                   request(),
                   [key: {:hmac_sha256, @secret}, components: ["@method"], params: [created: 1]]
                   |> Keyword.merge([option])
                 )
      end
    end

    test "raises a caller error for invalid sf_types" do
      assert_raise ArgumentError, ~r/sf_types must be a map/, fn ->
        MessageSignatures.sign(request(),
          key: {:hmac_sha256, @secret},
          components: [~s("content-type";sf)],
          sf_types: nil
        )
      end
    end
  end

  describe "signature_base/3" do
    test "exposes the base for debugging" do
      assert {:ok, base} =
               MessageSignatures.signature_base(request(), ["@method", "@path"],
                 created: 1_618_884_473,
                 keyid: "test-key"
               )

      assert base ==
               Enum.join(
                 [
                   ~s|"@method": POST|,
                   ~s|"@path": /foo|,
                   ~s|"@signature-params": ("@method" "@path");created=1618884473;keyid="test-key"|
                 ],
                 "\n"
               )
    end

    test "requires an IANA string when embedding alg" do
      assert {:ok, base} =
               MessageSignatures.signature_base(request(), ["@method"],
                 created: 1,
                 alg: "hmac-sha256"
               )

      assert base =~ ~s{;alg="hmac-sha256"}
    end

    test "returns malformed input when expires_in has no created value" do
      assert {:error,
              %MessageSignatures.Error{
                reason: :malformed_signature_input,
                detail: :expires_in_without_created
              }} =
               MessageSignatures.signature_base(request(), ["@method"],
                 created: false,
                 expires_in: 30
               )
    end

    test "raises a caller error for invalid sf_types" do
      assert_raise ArgumentError, ~r/sf_types must be a map/, fn ->
        MessageSignatures.signature_base(request(), [~s("content-type";sf)],
          created: 1,
          sf_types: nil
        )
      end
    end

    test "validates the public argument shapes" do
      assert_raise ArgumentError, ~r/params must be a keyword list/, fn ->
        MessageSignatures.signature_base(request(), ["@method"], false)
      end

      assert {:error, %MessageSignatures.Error{reason: :malformed_signature_input}} =
               MessageSignatures.signature_base(request(), [123], created: 1)
    end
  end

  describe "parse_signatures/1" do
    alias MessageSignatures.{Error, Message}

    defp signed_message(extra_headers) do
      Message.from_request(
        method: :get,
        url: "https://example.com/",
        headers: extra_headers
      )
    end

    test "parses labeled signatures in order" do
      msg =
        signed_message([
          {"signature-input",
           ~s{sig1=("@method");created=1;keyid="k1", sig2=("@path");created=2;tag="t2"}},
          {"signature", "sig2=:eW8=:, sig1=:aGk=:"}
        ])

      assert {:ok, [e1, e2]} = MessageSignatures.parse_signatures(msg)
      assert e1.label == "sig1"
      assert e1.signature == "hi"
      assert MessageSignatures.SignatureParams.keyid(e1.params) == "k1"
      assert e2.label == "sig2"
      assert e2.signature == "yo"
      assert MessageSignatures.SignatureParams.tag(e2.params) == "t2"
    end

    test "missing headers" do
      assert {:error, %Error{reason: :missing_signature}} =
               MessageSignatures.parse_signatures(signed_message([]))

      only_input =
        signed_message([{"signature-input", ~s{sig1=("@method");created=1}}])

      assert {:error, %Error{reason: :missing_signature}} =
               MessageSignatures.parse_signatures(only_input)
    end

    test "label mismatches and malformed values" do
      mismatched =
        signed_message([
          {"signature-input", ~s{sig1=("@method");created=1}},
          {"signature", "other=:aGk=:"}
        ])

      assert {:error, %Error{reason: :malformed_signature, label: "sig1"}} =
               MessageSignatures.parse_signatures(mismatched)

      bad_sig_type =
        signed_message([
          {"signature-input", ~s{sig1=("@method");created=1}},
          {"signature", "sig1=42"}
        ])

      assert {:error, %Error{reason: :malformed_signature}} =
               MessageSignatures.parse_signatures(bad_sig_type)

      bad_sig_params =
        signed_message([
          {"signature-input", ~s{sig1=("@method");created=1}},
          {"signature", "sig1=:aGk=:;foo"}
        ])

      assert {:error, %Error{reason: :malformed_signature, label: "sig1"}} =
               MessageSignatures.parse_signatures(bad_sig_params)

      bad_input =
        signed_message([
          {"signature-input", "sig1=42"},
          {"signature", "sig1=:aGk=:"}
        ])

      assert {:error, %Error{reason: :malformed_signature_input, label: "sig1"}} =
               MessageSignatures.parse_signatures(bad_input)

      unsupported_tr =
        signed_message([
          {"signature-input", ~s{sig1=("content-digest";tr)}},
          {"signature", "sig1=:aGk=:"}
        ])

      assert {:error,
              %Error{
                reason: :unsupported_component_parameter,
                label: "sig1",
                component: ~s("content-digest";tr)
              }} = MessageSignatures.parse_signatures(unsupported_tr)
    end

    test "distinguishes malformed Signature-Input and Signature dictionary wire" do
      malformed_input =
        signed_message([
          {"signature-input", "sig1=("},
          {"signature", "sig1=:aGk=:"}
        ])

      assert {:error, %Error{reason: :malformed_signature_input}} =
               MessageSignatures.parse_signatures(malformed_input)

      malformed_signature =
        signed_message([
          {"signature-input", ~s{sig1=("@method")}},
          {"signature", "sig1=:"}
        ])

      assert {:error, %Error{reason: :malformed_signature}} =
               MessageSignatures.parse_signatures(malformed_signature)
    end

    test "rejects duplicate labels in either signature field" do
      duplicate_input =
        signed_message([
          {"signature-input", ~s{sig1=("@method"), sig1=("@path")}},
          {"signature", "sig1=:aGk=:"}
        ])

      assert {:error, %Error{reason: :malformed_signature_input}} =
               MessageSignatures.parse_signatures(duplicate_input)

      duplicate_signature =
        signed_message([
          {"signature-input", ~s{sig1=("@method")}},
          {"signature", "sig1=:aGk=:, sig1=:eW8=:"}
        ])

      assert {:error, %Error{reason: :malformed_signature}} =
               MessageSignatures.parse_signatures(duplicate_signature)
    end
  end

  describe "select/2" do
    alias MessageSignatures.{Error, SignatureParams}

    defp signature_entry(label, tag \\ nil) do
      params = if is_nil(tag), do: [created: 1], else: [created: 1, tag: tag]
      {:ok, signature_params} = SignatureParams.new(["@method"], params)
      %{label: label, tag: tag, params: signature_params, signature: "signature"}
    end

    test "selects by label" do
      first = signature_entry("sig1", "first")
      second = signature_entry("sig2", "second")

      assert {:ok, ^second} = MessageSignatures.select([first, second], label: "sig2")
    end

    test "selects a unique tag" do
      first = signature_entry("sig1", "first")
      second = signature_entry("sig2", "second")

      assert {:ok, ^second} = MessageSignatures.select([first, second], tag: "second")
    end

    test "selects the sole entry without an explicit selector" do
      entry = signature_entry("sig1")

      assert {:ok, ^entry} = MessageSignatures.select([entry], [])
    end

    test "returns structured errors for missing and ambiguous selections" do
      first = signature_entry("sig1", "same")
      second = signature_entry("sig2", "same")

      assert {:error, %Error{reason: :label_not_found, label: "missing"}} =
               MessageSignatures.select([first], label: "missing")

      assert {:error, %Error{reason: :missing_signature, detail: {:tag, "missing"}}} =
               MessageSignatures.select([first], tag: "missing")

      assert {:error, %Error{reason: :multiple_signatures, detail: {:tag, "same"}}} =
               MessageSignatures.select([first, second], tag: "same")

      assert {:error, %Error{reason: :missing_signature}} = MessageSignatures.select([], [])

      assert {:error, %Error{reason: :multiple_signatures}} =
               MessageSignatures.select([first, second], [])
    end
  end

  describe "VerifyResult" do
    test "exposes the verification result boundary" do
      created = DateTime.from_unix!(1)
      expires = DateTime.from_unix!(2)

      result = %MessageSignatures.VerifyResult{
        label: "sig1",
        key_id: "key-1",
        algorithm: :hmac_sha256,
        covered: ["@method", "@path"],
        created: created,
        expires: expires,
        nonce: "nonce-1",
        tag: "request"
      }

      assert %MessageSignatures.VerifyResult{
               label: "sig1",
               key_id: "key-1",
               algorithm: :hmac_sha256,
               covered: ["@method", "@path"],
               created: ^created,
               expires: ^expires,
               nonce: "nonce-1",
               tag: "request"
             } = result

      assert is_list(result.covered)
      assert Enum.all?(result.covered, &is_binary/1)
      assert is_struct(result.created, DateTime)
      assert is_struct(result.expires, DateTime)
    end
  end

  describe "verify/2" do
    alias MessageSignatures.{Error, Message, SignatureParams, VerifyResult}

    @created 1_618_884_473
    @now @created + 100

    defmodule Resolver do
      @behaviour MessageSignatures.KeyResolver

      @secret Base.decode64!(
                "uzvJfB4u3N0Jy4T7NZ75MDVcr8zSTInedJtkgcu46YW4XByzNJjxBdtjUkdJPBtbmHhIDi6pcl8jsasjlTMtDQ=="
              )

      @impl true
      def resolve_verify_key("test-shared-secret", _context),
        do: {:ok, {:hmac_sha256, @secret}}

      def resolve_verify_key(_key_id, _context), do: {:error, :who}
    end

    defmodule ModuleNonceChecker do
      @behaviour MessageSignatures.NonceChecker

      @impl true
      def check_nonce(nonce, context) do
        send(self(), {:nonce_context, nonce, context})
        :ok
      end
    end

    defp signed_request(sign_opts \\ []) do
      base_message = request()

      {:ok, headers} =
        MessageSignatures.sign(
          base_message,
          Keyword.merge(
            [
              key: Resolver.resolve_verify_key("test-shared-secret", %{}) |> elem(1),
              key_id: "test-shared-secret",
              components: ["@method", "@target-uri", "content-type"],
              params: [created: @created]
            ],
            sign_opts
          )
        )

      %{base_message | headers: base_message.headers ++ headers}
    end

    defp signed_response(sign_opts \\ []) do
      base_message = Message.from_response(status: 200, headers: [], request: request())

      {:ok, headers} =
        MessageSignatures.sign(
          base_message,
          Keyword.merge(
            [
              key: Resolver.resolve_verify_key("test-shared-secret", %{}) |> elem(1),
              key_id: "test-shared-secret",
              components: ["@status"],
              params: [created: @created]
            ],
            sign_opts
          )
        )

      %{base_message | headers: headers}
    end

    defp verify(message, opts \\ []) do
      MessageSignatures.verify(
        message,
        Keyword.merge([key_resolver: Resolver, now: @now], opts)
      )
    end

    test "round-trips a signed request into a verification result" do
      assert {:ok, %VerifyResult{} = result} = verify(signed_request())
      assert result.label == "sig1"
      assert result.key_id == "test-shared-secret"
      assert result.algorithm == :hmac_sha256
      assert ~s("@method") in result.covered
      assert result.created == DateTime.from_unix!(@created)
    end

    test "tampering with a covered header fails" do
      message = signed_request()

      tampered = %{
        message
        | headers:
            List.keyreplace(
              message.headers,
              "content-type",
              0,
              {"content-type", "text/xml"}
            )
      }

      assert {:error, %Error{reason: :signature_mismatch}} = verify(tampered)
    end

    test "tampering with a signature byte fails" do
      message = signed_request()

      {"signature", "sig1=:" <> encoded_signature} =
        List.keyfind(message.headers, "signature", 0)

      encoded_signature = String.trim_trailing(encoded_signature, ":")
      <<first, rest::binary>> = Base.decode64!(encoded_signature)
      changed_signature = <<Bitwise.bxor(first, 1), rest::binary>>
      tampered_value = "sig1=:" <> Base.encode64(changed_signature) <> ":"

      tampered = %{
        message
        | headers: List.keyreplace(message.headers, "signature", 0, {"signature", tampered_value})
      }

      assert {:error, %Error{reason: :signature_mismatch}} = verify(tampered)
    end

    test "treats string method case as signature-significant" do
      signed = signed_request()

      lowercased =
        Message.from_request(
          method: "post",
          url: URI.to_string(signed.uri),
          headers: signed.headers
        )

      assert {:error, %Error{reason: :signature_mismatch}} = verify(lowercased)
    end

    test "maps resolver errors to unknown key context" do
      message = signed_request(key_id: "nobody-home")

      assert {:error,
              %Error{
                reason: :unknown_key,
                key_id: "nobody-home",
                label: "sig1",
                detail: :who
              }} = verify(message)
    end

    test "enforces required components by canonical serialized membership" do
      message = signed_request()

      assert {:error,
              %Error{
                reason: :missing_required_component,
                component: ~s("content-digest"),
                label: "sig1"
              }} =
               verify(message,
                 policy: [required_components: ["@method", ~s("CONTENT-DIGEST")]]
               )
    end

    test "explicit empty required components relaxes the request default" do
      message = signed_request(components: ["content-type"])

      assert {:error, %Error{reason: :missing_required_component, component: ~s("@method")}} =
               verify(message)

      assert {:ok, %VerifyResult{covered: [~s("content-type")]}} =
               verify(message, policy: [required_components: []])
    end

    test "defaults required components by request and response kind" do
      request_without_target = signed_request(components: ["@method"])

      assert {:error, %Error{reason: :missing_required_component, component: ~s("@target-uri")}} =
               verify(request_without_target)

      assert {:ok, %VerifyResult{covered: [~s("@status")]}} = verify(signed_response())

      response_without_status = signed_response(components: [])

      assert {:error, %Error{reason: :missing_required_component, component: ~s("@status")}} =
               verify(response_without_status)
    end

    test "uses the resolved algorithm and cross-checks the alg parameter and policy" do
      message = signed_request()

      assert {:error,
              %Error{
                reason: :algorithm_not_allowed,
                algorithm: :hmac_sha256,
                label: "sig1"
              }} = verify(message, policy: [algorithms: [:ed25519]])

      lying = signed_request(params: [created: @created, alg: "ed25519"])

      assert {:error,
              %Error{
                reason: :algorithm_mismatch,
                algorithm: :ed25519,
                label: "sig1",
                detail: {:resolved, :hmac_sha256}
              }} = verify(lying)

      alien = signed_request(params: [created: @created, alg: "rot13"])

      assert {:error, %Error{reason: :unknown_algorithm, algorithm: "rot13", label: "sig1"}} =
               verify(alien)
    end

    test "maps an unknown resolved key algorithm" do
      resolver = fn _key_id, _context -> {:ok, {:rot13, :material}} end

      assert {:error, %Error{reason: :unknown_algorithm, algorithm: :rot13, label: "sig1"}} =
               verify(signed_request(), key_resolver: resolver)
    end

    test "enforces freshness and permits explicit relaxations" do
      assert {:ok, _result} = verify(signed_request(), now: @created + 300)

      assert {:error, %Error{reason: :expired}} =
               verify(signed_request(), now: @created + 301)

      expiring = signed_request(params: [created: @created, expires: @created + 50])
      assert {:ok, _result} = verify(expiring, now: @created + 80)
      assert {:error, %Error{reason: :expired}} = verify(expiring, now: @created + 81)

      assert {:ok, _result} = verify(signed_request(), now: @created - 30)

      assert {:error, %Error{reason: :not_yet_valid}} =
               verify(signed_request(), now: @created - 31)

      no_created = signed_request(params: [created: false])
      assert {:error, %Error{reason: :missing_created}} = verify(no_created)

      assert {:ok, _result} =
               verify(no_created, policy: [require_created: false, max_age: :infinity])
    end

    test "returns a labeled error for an authenticated out-of-range expires timestamp" do
      value = 999_999_999_999_999
      message = signed_request(params: [created: 100, expires: value, nonce: "one-use"])

      checker = fn _nonce, _context ->
        send(self(), :nonce_checked)
        :ok
      end

      assert {:error,
              %Error{
                reason: :malformed_signature_input,
                label: "sig1",
                detail: {:timestamp_out_of_range, :expires, ^value}
              }} = verify(message, now: 100, nonce_checker: checker)

      refute_received :nonce_checked
    end

    test "returns labeled errors for authenticated created timestamps at both SF limits" do
      for value <- [-999_999_999_999_999, 999_999_999_999_999] do
        message = signed_request(params: [created: value])

        assert {:error,
                %Error{
                  reason: :malformed_signature_input,
                  label: "sig1",
                  detail: {:timestamp_out_of_range, :created, ^value}
                }} =
                 verify(message,
                   now: value,
                   policy: [max_age: :infinity]
                 )
      end
    end

    test "accepts representable DateTime boundaries" do
      for {value, expected} <- [
            {-377_705_116_800, ~U[-9999-01-01 00:00:00Z]},
            {253_402_300_799, ~U[9999-12-31 23:59:59Z]}
          ] do
        message = signed_request(params: [created: value])

        assert {:ok, %VerifyResult{created: ^expected}} =
                 verify(message,
                   now: value,
                   policy: [max_age: :infinity]
                 )
      end
    end

    test "calls function and module nonce checkers" do
      message = signed_request(params: [created: @created, nonce: "abc"])
      reject_all = fn nonce, _context -> {:error, {:seen, nonce}} end

      assert {:error, %Error{reason: :nonce_rejected, label: "sig1", detail: {:seen, "abc"}}} =
               verify(message, nonce_checker: reject_all)

      assert {:ok, _result} = verify(message, nonce_checker: ModuleNonceChecker)

      assert_received {:nonce_context, "abc",
                       %{label: "sig1", tag: nil, message: ^message, params: %SignatureParams{}}}
    end

    test "selects by label and tag" do
      message = signed_request(label: "reqsig", params: [created: @created, tag: "app-v1"])

      assert {:ok, %VerifyResult{label: "reqsig", tag: "app-v1"}} =
               verify(message, tag: "app-v1")

      assert {:error, %Error{reason: :label_not_found, label: "ghost"}} =
               verify(message, label: "ghost")
    end

    test "function resolver receives complete callback context" do
      message =
        signed_request(label: "ctxsig", params: [created: @created, tag: "context-tag"])

      test_process = self()

      resolver = fn key_id, context ->
        send(test_process, {:resolver_context, key_id, context})
        Resolver.resolve_verify_key(key_id, context)
      end

      assert {:ok, _result} = verify(message, key_resolver: resolver)

      assert_received {:resolver_context, "test-shared-secret",
                       %{
                         label: "ctxsig",
                         tag: "context-tag",
                         message: ^message,
                         params: %SignatureParams{}
                       }}
    end

    test "requires a resolver and accepts an arity-two resolver function" do
      assert_raise ArgumentError, ~r/requires :key_resolver/, fn ->
        MessageSignatures.verify(signed_request(), now: @now)
      end

      resolver = fn key_id, context -> Resolver.resolve_verify_key(key_id, context) end

      assert {:ok, _result} =
               MessageSignatures.verify(signed_request(), key_resolver: resolver, now: @now)
    end

    test "validates caller option and policy shapes with clear ArgumentError failures" do
      message = signed_request()

      invalid_options = [
        [key_resolver: false],
        [key_resolver: Resolver, label: false],
        [key_resolver: Resolver, tag: false],
        [key_resolver: Resolver, nonce_checker: false],
        [key_resolver: Resolver, now: false],
        [key_resolver: Resolver, policy: false],
        [key_resolver: Resolver, policy: [required_components: false]],
        [key_resolver: Resolver, policy: [algorithms: false]],
        [key_resolver: Resolver, policy: [max_age: false]],
        [key_resolver: Resolver, policy: [clock_skew: false]],
        [key_resolver: Resolver, policy: [require_created: :yes]]
      ]

      for opts <- invalid_options do
        assert_raise ArgumentError, fn -> MessageSignatures.verify(message, opts) end
      end

      assert_raise ArgumentError, fn -> MessageSignatures.verify(message, false) end
      assert_raise ArgumentError, fn -> MessageSignatures.verify(message, unknown: true) end
    end

    test "rejects semantically invalid caller-policy components with clear errors" do
      message = signed_request()

      for component <- ["@not-a-component", "content-type;tr", "content-type;key="] do
        error =
          assert_raise ArgumentError, ~r/invalid :required_components component/, fn ->
            verify(message, policy: [required_components: [component]])
          end

        assert error.message =~ inspect(component)
      end
    end

    test "keeps wire-originated component failures structured" do
      message =
        Message.from_request(
          method: :get,
          url: "https://example.com/",
          headers: [
            {"signature-input", ~s{sig1=("content-digest";tr)}},
            {"signature", "sig1=:aGk=:"}
          ]
        )

      assert {:error,
              %Error{
                reason: :unsupported_component_parameter,
                label: "sig1",
                component: ~s("content-digest";tr)
              }} = verify(message)
    end

    test "reuses sf_types boundary validation" do
      for invalid <- [nil, false, [], %{123 => :item}, %{"content-type" => :unknown}] do
        assert_raise ArgumentError, ~r/sf_types must be a map/, fn ->
          verify(signed_request(), sf_types: invalid)
        end
      end
    end

    test "rejects malformed callback returns with caller-facing errors" do
      assert_raise ArgumentError, ~r/key resolver must return/, fn ->
        verify(signed_request(), key_resolver: fn _key_id, _context -> :invalid end)
      end

      assert_raise ArgumentError, ~r/nonce checker must return/, fn ->
        verify(signed_request(), nonce_checker: fn _nonce, _context -> :invalid end)
      end
    end

    test "short-circuits in selection, algorithm, component, freshness, and nonce order" do
      test_process = self()

      resolver = fn key_id, context ->
        send(test_process, :resolver_called)
        Resolver.resolve_verify_key(key_id, context)
      end

      assert {:error, %Error{reason: :label_not_found}} =
               verify(signed_request(), label: "missing", key_resolver: resolver)

      refute_received :resolver_called

      lying = signed_request(params: [created: @created - 1_000, alg: "ed25519"])

      unavailable = fn _key_id, _context -> {:error, :unavailable} end

      assert {:error, %Error{reason: :unknown_key, detail: :unavailable}} =
               verify(lying, key_resolver: unavailable)

      assert {:error, %Error{reason: :algorithm_mismatch}} =
               verify(lying, policy: [required_components: ["content-digest"]])

      assert {:error, %Error{reason: :algorithm_not_allowed}} =
               verify(signed_request(),
                 policy: [
                   algorithms: [:ed25519],
                   required_components: ["content-digest"]
                 ]
               )

      old = signed_request(params: [created: @created - 1_000, nonce: "seen"])

      checker = fn _nonce, _context ->
        send(test_process, :nonce_called)
        :ok
      end

      assert {:error, %Error{reason: :missing_required_component}} =
               verify(old,
                 policy: [required_components: ["content-digest"]],
                 nonce_checker: checker
               )

      refute_received :nonce_called

      assert {:error, %Error{reason: :expired}} = verify(old, nonce_checker: checker)
      refute_received :nonce_called

      missing_header = signed_request(params: [created: @created, nonce: "seen"])

      missing_header = %{
        missing_header
        | headers: List.keydelete(missing_header.headers, "content-type", 0)
      }

      reject = fn _nonce, _context ->
        send(test_process, :reject_called)
        {:error, :replayed}
      end

      assert {:error, %Error{reason: :component_not_found, component: ~s("content-type")}} =
               verify(missing_header, nonce_checker: reject)

      refute_received :reject_called

      bad_signature_and_base =
        missing_header
        |> Map.update!(:headers, fn headers ->
          List.keyreplace(headers, "signature", 0, {"signature", "sig1=:aGk=:"})
        end)

      assert {:error, %Error{reason: :component_not_found, component: ~s("content-type")}} =
               verify(bad_signature_and_base)
    end

    test "checks and consumes a nonce only after authenticating the signature" do
      test_process = self()
      signed = signed_request(params: [created: @created, nonce: "one-use"])

      checker = fn nonce, _context ->
        send(test_process, {:nonce_checked, nonce})
        :ok
      end

      tampered =
        Map.update!(signed, :headers, fn headers ->
          bad_mac = Base.encode64(:binary.copy(<<0>>, 32))
          List.keyreplace(headers, "signature", 0, {"signature", "sig1=:#{bad_mac}:"})
        end)

      assert {:error, %Error{reason: :signature_mismatch}} =
               verify(tampered, nonce_checker: checker)

      refute_received {:nonce_checked, _nonce}

      assert {:ok, _result} = verify(signed, nonce_checker: checker)
      assert_received {:nonce_checked, "one-use"}
    end
  end
end
