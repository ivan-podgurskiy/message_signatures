defmodule MessageSignatures.Regression030Test do
  use ExUnit.Case, async: true

  import Plug.Test

  alias MessageSignatures.{Error, Message, VerifyResult}

  @key {:hmac_sha256, "0123456789abcdef0123456789abcdef"}

  defp resolver, do: fn _key_id, _context -> {:ok, @key} end

  defp sign!(message, opts \\ []) do
    {:ok, headers} = MessageSignatures.sign(message, [key: @key] ++ opts)
    %{message | headers: message.headers ++ headers}
  end

  defp with_extra_signature(message, input, signature) do
    headers =
      Enum.map(message.headers, fn
        {"signature-input", value} -> {"signature-input", value <> ", " <> input}
        {"signature", value} -> {"signature", value <> ", " <> signature}
        header -> header
      end)

    %{message | headers: headers}
  end

  describe "URLs outside strict RFC 3986 syntax" do
    for url <- [
          "https://example.com/items?ids[]=1&ids[]=2",
          "https://example.com/search?q=a|b",
          "https://example.com/search?q={x}"
        ] do
      test "signs and verifies #{url}" do
        message = Message.from_request(method: :get, url: unquote(url))

        assert {:ok, %VerifyResult{}} =
                 message |> sign!() |> MessageSignatures.verify(key_resolver: resolver())
      end
    end

    test "accepts a URI struct" do
      uri = URI.parse("https://example.com/a?b=1")
      assert Message.from_request(method: :get, url: uri).uri == uri

      assert_raise Error, ~r/invalid_message/, fn ->
        Message.from_request(method: :get, url: %URI{path: "/a"})
      end
    end

    test "non-ASCII URL bytes are an error tuple, not a raise" do
      message = Message.from_request(method: :get, url: "https://example.com/caf\u00e9")

      assert {:error, %Error{reason: :malformed_field_value}} =
               MessageSignatures.signature_base(message, ["@path"], created: 1)
    end
  end

  describe "@target-uri (RFC 9110 Sections 4.2.3 and 7.1)" do
    test "an empty path is signed as /" do
      message = Message.from_request(method: :get, url: "https://example.com")

      assert {:ok, ~s("@target-uri": https://example.com/\n) <> _} =
               MessageSignatures.signature_base(message, ["@target-uri"], created: 1)
    end

    test "a request signed with an empty path verifies as received on the wire" do
      signed = sign!(Message.from_request(method: :get, url: "https://example.com"))
      received = %{signed | uri: URI.parse("https://example.com/")}

      assert {:ok, %VerifyResult{}} =
               MessageSignatures.verify(received, key_resolver: resolver())
    end

    test "the fragment is not part of the target URI" do
      message = Message.from_request(method: :get, url: "https://example.com/a?b=1#frag")

      assert {:ok, ~s("@target-uri": https://example.com/a?b=1\n) <> _} =
               MessageSignatures.signature_base(message, ["@target-uri"], created: 1)
    end
  end

  describe "verify/2 parses only the selected signature (RFC 9421 Section 3.2)" do
    setup do
      message =
        Message.from_request(method: :get, url: "https://example.com/p", headers: [{"x-a", "1"}])

      %{signed: sign!(message, label: "mine", params: [created: :now, tag: "app"])}
    end

    for input <- [
          ~s|proxy=("x-a";tr);created=1|,
          ~s|proxy=("@future-derived");created=1|,
          ~s|proxy=("x-a";newparam);created=1|,
          ~s|proxy=?1|
        ] do
      test "ignores another signature it cannot process: #{input}", %{signed: signed} do
        message = with_extra_signature(signed, unquote(input), "proxy=:AAAA:")

        assert {:ok, %VerifyResult{label: "mine"}} =
                 MessageSignatures.verify(message, key_resolver: resolver(), label: "mine")

        assert {:ok, %VerifyResult{label: "mine"}} =
                 MessageSignatures.verify(message, key_resolver: resolver(), tag: "app")
      end
    end

    test "selecting the unprocessable signature still fails", %{signed: signed} do
      message = with_extra_signature(signed, ~s|proxy=("x-a";tr);created=1|, "proxy=:AAAA:")

      assert {:error, %Error{reason: :unsupported_component_parameter, label: "proxy"}} =
               MessageSignatures.verify(message, key_resolver: resolver(), label: "proxy")

      assert {:error, %Error{reason: :multiple_signatures}} =
               MessageSignatures.verify(message, key_resolver: resolver())
    end

    test "ignores labels present in only one field", %{signed: signed} do
      extra_input =
        Enum.map(signed.headers, fn
          {"signature-input", value} -> {"signature-input", value <> ~s|, other=("x-a")|}
          header -> header
        end)

      extra_signature =
        Enum.map(signed.headers, fn
          {"signature", value} -> {"signature", value <> ", other=:AAAA:"}
          header -> header
        end)

      for headers <- [extra_input, extra_signature] do
        assert {:ok, %VerifyResult{label: "mine"}} =
                 MessageSignatures.verify(%{signed | headers: headers},
                   key_resolver: resolver(),
                   label: "mine"
                 )
      end

      assert {:error, %Error{reason: :malformed_signature, label: "other"}} =
               MessageSignatures.verify(%{signed | headers: extra_input},
                 key_resolver: resolver(),
                 label: "other"
               )
    end
  end

  describe "RFC 9651 Structured Fields" do
    setup do
      headers = [
        {"deprecation", "@1688169599"},
        {"x-dict", ~s|a=@1659578233,   b=%"f%c3%bc"|},
        {"unencoded-digest", "sha-256=:AAAA:,  sha-512=:BBBB:"}
      ]

      %{
        message: Message.from_request(method: :get, url: "https://example.com/", headers: headers)
      }
    end

    test "sf and key serialize Date and Display String values", %{message: message} do
      components = ["deprecation;sf", "x-dict;sf", ~s|"x-dict";key="b"|, "unencoded-digest;sf"]

      assert {:ok, base} =
               MessageSignatures.signature_base(message, components,
                 created: 1,
                 sf_types: %{"x-dict" => :dictionary}
               )

      assert base =~ ~s("deprecation";sf: @1688169599\n)
      assert base =~ ~s("x-dict";sf: a=@1659578233, b=%"f%c3%bc"\n)
      assert base =~ ~s("x-dict";key="b": %"f%c3%bc"\n)
      assert base =~ ~s("unencoded-digest";sf: sha-256=:AAAA:, sha-512=:BBBB:\n)
    end

    test "a Date signature parameter survives verification", %{message: message} do
      input = ~s|("@method" "@target-uri");created=1;iat=@1659578233|

      base =
        ~s("@method": GET\n"@target-uri": https://example.com/\n"@signature-params": ) <> input

      {:hmac_sha256, secret} = @key
      signature = Base.encode64(:crypto.mac(:hmac, :sha256, secret, base))

      signed = %{
        message
        | headers: [{"signature-input", "sig1=" <> input}, {"signature", "sig1=:#{signature}:"}]
      }

      assert {:ok, %VerifyResult{}} =
               MessageSignatures.verify(signed,
                 key_resolver: resolver(),
                 policy: [max_age: :infinity]
               )
    end
  end

  describe "sign/2 :params" do
    test "rejects unknown keys instead of dropping them" do
      message = Message.from_request(method: :get, url: "https://example.com/")

      assert {:error,
              %Error{reason: :malformed_signature_input, detail: {:unknown_params, [:expire]}}} =
               MessageSignatures.sign(message, key: @key, params: [created: 1, expire: 60])
    end
  end

  describe "MessageSignatures.Plug" do
    defp call(conn) do
      MessageSignatures.Plug.call(conn, MessageSignatures.Plug.init(key_resolver: resolver()))
    end

    test "verifies a request whose query has brackets" do
      url = "http://www.example.com/items?ids[]=1"
      signed = sign!(Message.from_request(method: :get, url: url))

      conn =
        Enum.reduce(signed.headers, conn(:get, "/items?ids[]=1"), fn {name, value}, conn ->
          Plug.Conn.put_req_header(conn, name, value)
        end)

      assert %VerifyResult{} = call(conn).assigns.message_signature
    end

    test "answers an unsigned request with such a query with 401, not a raise" do
      assert call(conn(:get, "/items?q=a|b")).status == 401
    end

    test "answers a request without a host with 400" do
      assert call(%{conn(:get, "/") | host: ""}).status == 400
    end
  end
end
