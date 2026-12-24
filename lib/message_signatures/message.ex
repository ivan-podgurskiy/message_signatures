defmodule MessageSignatures.Message do
  @moduledoc """
  A transport-agnostic HTTP message used for signing and verification.

  Header names are stored lowercased with their original order preserved.
  Binary method values retain their case. Standard method atoms are accepted
  as shorthand for their conventional uppercase spelling.
  Values remain raw until accessed through `field_value/2` or
  `field_instances/2`, which apply RFC 9421 field canonicalization.
  """

  alias MessageSignatures.Error

  @method_shorthands ~w(connect delete get head options patch post put trace)a

  @enforce_keys [:kind]
  defstruct kind: nil, method: nil, uri: nil, status: nil, headers: [], trailers: [], request: nil

  @type headers :: [{String.t(), String.t()}]
  @type t :: %__MODULE__{
          kind: :request | :response,
          method: String.t() | nil,
          uri: URI.t() | nil,
          status: 100..599 | nil,
          headers: headers(),
          trailers: headers(),
          request: t() | nil
        }

  @doc """
  Builds a request message from `:method`, `:url` (an absolute URL string or
  `URI` struct), and optional `:headers` and `:trailers`.
  """
  @spec from_request(keyword()) :: t()
  def from_request(opts) do
    validate_options!(opts)

    %__MODULE__{
      kind: :request,
      method: opts |> Keyword.get(:method) |> normalize_method!(),
      uri: opts |> Keyword.get(:url) |> parse_absolute_uri!(),
      headers: opts |> Keyword.get(:headers, []) |> normalize_headers!(),
      trailers: opts |> Keyword.get(:trailers, []) |> normalize_headers!()
    }
  end

  @spec from_response(keyword()) :: t()
  def from_response(opts) do
    validate_options!(opts)

    %__MODULE__{
      kind: :response,
      status: opts |> Keyword.get(:status) |> normalize_status!(),
      headers: opts |> Keyword.get(:headers, []) |> normalize_headers!(),
      trailers: opts |> Keyword.get(:trailers, []) |> normalize_headers!(),
      request: opts |> Keyword.get(:request) |> normalize_request!()
    }
  end

  @spec field_value(t(), String.t()) :: {:ok, String.t()} | :error
  def field_value(%__MODULE__{} = message, name) when is_binary(name) do
    case field_instances(message, name) do
      [] -> :error
      values -> {:ok, Enum.join(values, ", ")}
    end
  end

  @spec field_instances(t(), String.t()) :: [String.t()]
  def field_instances(%__MODULE__{headers: headers}, name) when is_binary(name) do
    normalized_name = String.downcase(name)

    for {header_name, value} <- headers, header_name == normalized_name do
      canonicalize_value(value)
    end
  end

  defp validate_options!(opts) when is_list(opts) do
    if Keyword.keyword?(opts), do: :ok, else: invalid!("options must be a keyword list")
  end

  defp validate_options!(_), do: invalid!("options must be a keyword list")

  defp normalize_method!(method) when is_binary(method) and byte_size(method) > 0,
    do: method

  defp normalize_method!(method) when method in @method_shorthands,
    do: method |> Atom.to_string() |> String.upcase()

  defp normalize_method!(_), do: invalid!("method is required and must be an atom or string")

  # URI.parse/1, not URI.new/1: servers and clients carry request targets such
  # as `?ids[]=1` or `?q=a|b` that strict RFC 3986 parsing rejects. Bytes that
  # cannot appear in a signature base are rejected when a component is resolved.
  defp parse_absolute_uri!(url) when is_binary(url),
    do: url |> URI.parse() |> parse_absolute_uri!()

  defp parse_absolute_uri!(%URI{scheme: scheme, host: host} = uri)
       when is_binary(scheme) and scheme != "" and is_binary(host) and host != "",
       do: uri

  defp parse_absolute_uri!(_), do: invalid!("url must be an absolute URL")

  defp normalize_status!(status) when status in 100..599, do: status
  defp normalize_status!(_), do: invalid!("status is required and must be an integer in 100..599")

  defp normalize_request!(nil), do: nil
  defp normalize_request!(%__MODULE__{kind: :request} = request), do: request
  defp normalize_request!(_), do: invalid!("request must be a request message")

  defp normalize_headers!(headers) when is_list(headers) do
    Enum.map(headers, fn
      {name, value}
      when (is_binary(name) or is_atom(name)) and (is_binary(value) or is_atom(value)) and
             not is_nil(name) and not is_nil(value) ->
        {name |> to_string() |> String.downcase(), to_string(value)}

      _ ->
        invalid!("headers and trailers must contain name/value tuples")
    end)
  end

  defp normalize_headers!(_), do: invalid!("headers and trailers must be lists")

  defp canonicalize_value(value) do
    value
    |> String.replace(~r/\r\n[ \t]+/, " ")
    |> String.replace(~r/\A[ \t]+|[ \t]+\z/, "")
  end

  defp invalid!(detail), do: raise(%Error{reason: :invalid_message, detail: detail})
end
