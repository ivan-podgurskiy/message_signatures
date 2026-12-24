if Code.ensure_loaded?(Req) do
  defmodule MessageSignatures.Req do
    @moduledoc """
    A `Req` request step that signs outgoing requests per RFC 9421.

        Req.new(base_url: "https://api.example.com")
        |> MessageSignatures.Req.attach(
          key: {:ed25519, private_key},
          key_id: "my-key-2026",
          components: ["@method", "@authority", "@path", "content-digest"]
        )
        |> Req.post!(url: "/payments", body: payload)

    When `http_digest` is available, the default `digest: true` attaches its
    `HTTPDigest.Req` step before this signing step. This lets the signature
    cover the resulting `Content-Digest` field.
    """

    @opts [:key, :key_id, :label, :components, :params, :sf_types, :digest, :digest_algorithms]

    @spec attach(Req.Request.t(), keyword()) :: Req.Request.t()
    def attach(%Req.Request{} = request, opts) do
      opts = Keyword.validate!(opts, @opts)

      request
      |> maybe_attach_digest(opts)
      |> Req.Request.register_options([:message_signatures])
      |> Req.Request.merge_options(message_signatures: opts)
      |> Req.Request.append_request_steps(message_signatures_sign: &sign_step/1)
    end

    defp maybe_attach_digest(request, opts) do
      if Keyword.get(opts, :digest, true) and Code.ensure_loaded?(HTTPDigest.Req) do
        apply(HTTPDigest.Req, :attach, [request, Keyword.take(opts, [:digest_algorithms])])
      else
        request
      end
    end

    defp sign_step(%Req.Request{} = request) do
      opts = Req.Request.get_option(request, :message_signatures, [])

      message =
        MessageSignatures.Message.from_request(
          method: wire_method(request.method),
          url: request.url,
          headers: flatten_headers(request.headers)
        )

      sign_opts = Keyword.take(opts, [:key, :key_id, :label, :components, :params, :sf_types])

      case MessageSignatures.sign(message, sign_opts) do
        {:ok, headers} ->
          Enum.reduce(headers, request, fn {name, value}, request ->
            Req.Request.put_header(request, name, value)
          end)

        {:error, error} ->
          {request, error}
      end
    end

    # Req 0.5/0.6 legacy mode stores binary values; normalized mode uses ordered lists.
    defp flatten_headers(headers) do
      for {name, values} <- headers, value <- List.wrap(values), do: {name, value}
    end

    defp wire_method(method) when is_atom(method),
      do: method |> Atom.to_string() |> String.upcase()

    defp wire_method(method) when is_binary(method), do: method
  end
end
