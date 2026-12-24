defmodule MessageSignatures.Component do
  @moduledoc """
  A covered-component identifier (RFC 9421 Section 2): an sf-string naming
  either a derived component or an HTTP field, plus optional parameters.

  Parameter order is preserved exactly as parsed because the signature base
  and `@signature-params` line must reproduce it byte-for-byte.
  """

  alias MessageSignatures.{Error, Message, SFFields, StructuredField}

  defstruct name: nil, params: []

  @type bare_item ::
          {:integer, integer()}
          | {:decimal, float()}
          | {:string, String.t()}
          | {:token, String.t()}
          | {:binary, binary()}
          | {:boolean, boolean()}
          | {:date, integer()}
          | {:display_string, String.t()}
  @type params :: [{String.t(), bare_item()}]
  @type item :: {:item, bare_item(), params()}
  @type t :: %__MODULE__{name: String.t(), params: params()}

  @derived ~w(@method @target-uri @authority @scheme @request-target @path @query @query-param @status)
  @field_name_punctuation [?!, ?#, ?$, ?%, ?&, ?', ?*, ?+, ?-, ?., ?^, ?_, ?`, ?|, ?~]
  @param_types %{
    "sf" => :boolean_true,
    "key" => :string,
    "bs" => :boolean_true,
    "req" => :boolean_true,
    "name" => :string,
    "tr" => :boolean_true
  }

  @doc "All derived component names."
  @spec derived_names() :: [String.t()]
  def derived_names, do: @derived

  @spec parse(String.t()) :: {:ok, t()} | {:error, Error.t()}
  def parse(string) when is_binary(string) do
    sf_input = if String.starts_with?(string, "\""), do: string, else: inspect_quote(string)

    case StructuredField.parse_item(sf_input) do
      {:ok, item} -> from_item(item)
      {:error, :malformed} -> {:error, %Error{reason: :malformed_component, component: string}}
    end
  end

  # For bare inputs, only quote the component name. Parameters remain SF syntax.
  defp inspect_quote(string) do
    case String.split(string, ";", parts: 2) do
      [name] -> "\"" <> name <> "\""
      [name, params] -> "\"" <> name <> "\";" <> params
    end
  end

  @spec from_item(item()) :: {:ok, t()} | {:error, Error.t()}
  def from_item({:item, {:string, name}, params}) do
    component = %__MODULE__{name: String.downcase(name), params: params}

    case validate(component) do
      :ok -> {:ok, component}
      {:error, reason} -> {:error, %Error{reason: reason, component: serialize(component)}}
    end
  end

  def from_item(_other), do: {:error, %Error{reason: :malformed_component}}

  @spec to_item(t()) :: item()
  def to_item(%__MODULE__{name: name, params: params}), do: {:item, {:string, name}, params}

  @doc "Canonical identifier string as it appears in the signature base."
  @spec serialize(t()) :: String.t()
  def serialize(%__MODULE__{} = component) do
    {:ok, serialized} = StructuredField.serialize_item(to_item(component))
    serialized
  end

  @doc "The bare-item value of a parameter, or nil."
  @spec param(t(), String.t()) :: bare_item() | nil
  def param(%__MODULE__{params: params}, key) do
    case List.keyfind(params, key, 0) do
      {_key, value} -> value
      nil -> nil
    end
  end

  @doc "True when the `req` parameter is set."
  @spec req?(t()) :: boolean()
  def req?(component), do: param(component, "req") == {:boolean, true}

  @doc "The component without its `req` parameter."
  @spec strip_req(t()) :: t()
  def strip_req(%__MODULE__{params: params} = component),
    do: %{component | params: List.keydelete(params, "req", 0)}

  @doc """
  Resolves a component to its base-line values against a message.

  Every successfully resolved component yields a one-element list.
  """
  @spec value(t(), Message.t(), keyword()) :: {:ok, [String.t()]} | {:error, Error.t()}
  def value(%__MODULE__{} = component, %Message{} = message, opts) do
    if req?(component) do
      case message do
        %Message{kind: :response, request: %Message{} = request} ->
          resolve(strip_req(component), request, opts)
          |> preserve_original_component(component)

        _ ->
          not_found(component)
      end
    else
      resolve(component, message, opts)
    end
  end

  defp resolve(%__MODULE__{name: "@" <> _} = component, message, _opts),
    do: derived_value(component, message)

  defp resolve(component, message, opts), do: field_component_value(component, message, opts)

  defp field_component_value(component, message, opts) do
    cond do
      param(component, "bs") == {:boolean, true} -> bs_value(component, message)
      key = string_param(component, "key") -> key_value(component, message, key)
      param(component, "sf") == {:boolean, true} -> sf_value(component, message, opts)
      true -> plain_value(component, message)
    end
  end

  defp string_param(component, key) do
    case param(component, key) do
      {:string, string} -> string
      _ -> nil
    end
  end

  defp plain_value(component, message) do
    case Message.field_value(message, component.name) do
      {:ok, value} -> {:ok, [value]}
      :error -> not_found(component)
    end
  end

  defp bs_value(component, message) do
    case Message.field_instances(message, component.name) do
      [] -> not_found(component)
      instances -> {:ok, [Enum.map_join(instances, ", ", &(":" <> Base.encode64(&1) <> ":"))]}
    end
  end

  # `key` implies the field is a Dictionary (RFC 9421 Section 2.1.2).
  defp key_value(component, message, key) do
    with {:ok, raw} <- fetch_field(component, message),
         {:ok, members} <- parse_as(:dictionary, raw),
         {_key, member} <- List.keyfind(members, key, 0) || :missing,
         {:ok, serialized} <- StructuredField.serialize_member(member) do
      {:ok, [serialized]}
    else
      :missing -> not_found(component)
      {:error, %Error{}} = error -> error
      {:error, _} -> malformed_field(component)
    end
  end

  defp sf_value(component, message, opts) do
    overrides = Keyword.get(opts, :sf_types, %{})

    case SFFields.type(component.name, overrides) do
      nil ->
        {:error, %Error{reason: :unknown_sf_type, component: serialize(component)}}

      type ->
        with {:ok, raw} <- fetch_field(component, message),
             {:ok, parsed} <- parse_as(type, raw),
             {:ok, serialized} <- reserialize_as(type, parsed) do
          {:ok, [serialized]}
        else
          {:error, %Error{}} = error -> error
          {:error, _} -> malformed_field(component)
        end
    end
  end

  defp fetch_field(component, message) do
    case Message.field_value(message, component.name) do
      {:ok, raw} -> {:ok, raw}
      :error -> not_found(component)
    end
  end

  defp parse_as(:dictionary, raw), do: StructuredField.parse_dictionary(raw)
  defp parse_as(:list, raw), do: StructuredField.parse_list(raw)
  defp parse_as(:item, raw), do: StructuredField.parse_item(raw)

  defp reserialize_as(:dictionary, parsed), do: StructuredField.serialize_dictionary(parsed)
  defp reserialize_as(:list, parsed), do: StructuredField.serialize_list(parsed)
  defp reserialize_as(:item, parsed), do: StructuredField.serialize_item(parsed)

  defp malformed_field(component),
    do: {:error, %Error{reason: :malformed_field_value, component: serialize(component)}}

  defp derived_value(%{name: "@method"} = component, message),
    do: request_only(component, message, & &1.method)

  defp derived_value(%{name: "@target-uri"} = component, message),
    do: request_only(component, message, &target_uri(&1.uri))

  defp derived_value(%{name: "@scheme"} = component, message),
    do: request_only(component, message, &String.downcase(&1.uri.scheme))

  defp derived_value(%{name: "@authority"} = component, message),
    do: request_only(component, message, &authority/1)

  defp derived_value(%{name: "@request-target"} = component, message),
    do: request_only(component, message, &(path_or_root(&1.uri) <> query_suffix(&1.uri)))

  defp derived_value(%{name: "@path"} = component, message),
    do: request_only(component, message, &path_or_root(&1.uri))

  defp derived_value(%{name: "@query"} = component, message),
    do: request_only(component, message, &("?" <> (&1.uri.query || "")))

  defp derived_value(%{name: "@query-param"} = component, message),
    do: query_param_values(component, message)

  defp derived_value(%{name: "@status"} = _component, %Message{kind: :response, status: status}),
    do: {:ok, [Integer.to_string(status)]}

  defp derived_value(component, _message), do: not_found(component)

  defp request_only(_component, %Message{kind: :request} = message, fun),
    do: {:ok, [fun.(message)]}

  defp request_only(component, _message, _fun), do: not_found(component)

  defp authority(%Message{uri: uri}) do
    host = uri.host |> String.downcase() |> authority_host()

    if uri.port == URI.default_port(uri.scheme), do: host, else: "#{host}:#{uri.port}"
  end

  defp authority_host(host) do
    if String.contains?(host, ":"), do: "[#{host}]", else: host
  end

  # RFC 9110 Section 7.1 excludes the fragment; Section 4.2.3 makes an empty
  # path "/", which is also what the recipient sees on the wire.
  defp target_uri(%URI{} = uri),
    do: URI.to_string(%{uri | path: path_or_root(uri), fragment: nil})

  defp path_or_root(%URI{path: path}) when path in [nil, ""], do: "/"
  defp path_or_root(%URI{path: path}), do: path

  defp query_suffix(%URI{query: nil}), do: ""
  defp query_suffix(%URI{query: query}), do: "?" <> query

  defp query_param_values(component, %Message{kind: :request, uri: uri}) do
    {:string, raw_name} = param(component, "name")

    with {:ok, wanted} <- pct_recode(raw_name),
         {:ok, pairs} <- query_pairs(uri.query || "") do
      case for {name, value} <- pairs, name == wanted, do: value do
        [value] -> {:ok, [value]}
        _missing_or_repeated -> not_found(component)
      end
    else
      _ -> not_found(component)
    end
  end

  defp query_param_values(component, _message), do: not_found(component)

  defp query_pairs(query) do
    query
    |> String.split("&", trim: true)
    |> Enum.reduce_while({:ok, []}, fn pair, {:ok, acc} ->
      {name, value} =
        case String.split(pair, "=", parts: 2) do
          [name, value] -> {name, value}
          [name] -> {name, ""}
        end

      with {:ok, name} <- pct_recode(name), {:ok, value} <- pct_recode(value) do
        {:cont, {:ok, [{name, value} | acc]}}
      else
        _ -> {:halt, :error}
      end
    end)
    |> case do
      {:ok, pairs} -> {:ok, Enum.reverse(pairs)}
      :error -> :error
    end
  end

  defp pct_recode(string) do
    if valid_percent_encoding?(string) do
      decoded = string |> String.replace("+", " ") |> URI.decode()

      if String.valid?(decoded), do: {:ok, URI.encode(decoded, &form_safe?/1)}, else: :error
    else
      :error
    end
  end

  defp valid_percent_encoding?(<<>>), do: true

  defp valid_percent_encoding?(<<"%", first, second, rest::binary>>) do
    hex_digit?(first) and hex_digit?(second) and valid_percent_encoding?(rest)
  end

  defp valid_percent_encoding?(<<"%", _::binary>>), do: false
  defp valid_percent_encoding?(<<_byte, rest::binary>>), do: valid_percent_encoding?(rest)

  defp hex_digit?(byte), do: byte in ?0..?9 or byte in ?A..?F or byte in ?a..?f

  defp form_safe?(byte),
    do: byte in ?A..?Z or byte in ?a..?z or byte in ?0..?9 or byte in [?*, ?-, ?., ?_]

  defp not_found(component),
    do: {:error, %Error{reason: :component_not_found, component: serialize(component)}}

  defp preserve_original_component({:error, %Error{} = error}, component),
    do: {:error, %{error | component: serialize(component)}}

  defp preserve_original_component(result, _component), do: result

  defp validate(%__MODULE__{name: name, params: params}) do
    cond do
      List.keymember?(params, "tr", 0) ->
        {:error, :unsupported_component_parameter}

      not params_well_typed?(params) ->
        {:error, :malformed_component}

      exclusive_params_clash?(params) ->
        {:error, :malformed_component}

      String.starts_with?(name, "@") ->
        validate_derived(name, params)

      not valid_field_name?(name) ->
        {:error, :malformed_component}

      true ->
        validate_field(params)
    end
  end

  defp params_well_typed?(params) do
    Enum.all?(params, fn {key, value} ->
      case {@param_types[key], value} do
        {:boolean_true, {:boolean, true}} -> true
        {:string, {:string, _}} -> true
        _ -> false
      end
    end)
  end

  defp exclusive_params_clash?(params) do
    has = fn key -> List.keymember?(params, key, 0) end
    (has.("bs") and (has.("sf") or has.("key"))) or (has.("sf") and has.("key"))
  end

  defp validate_derived(name, params) do
    keys = Enum.map(params, &elem(&1, 0))

    cond do
      name not in @derived -> {:error, :malformed_component}
      name == "@query-param" and "name" not in keys -> {:error, :malformed_component}
      name == "@query-param" -> allow_only(keys, ["name", "req"])
      name == "@status" -> allow_only(keys, [])
      true -> allow_only(keys, ["req"])
    end
  end

  defp validate_field(params),
    do: allow_only(Enum.map(params, &elem(&1, 0)), ["sf", "key", "bs", "req"])

  defp allow_only(keys, allowed) do
    if Enum.all?(keys, &(&1 in allowed)), do: :ok, else: {:error, :malformed_component}
  end

  defp valid_field_name?(<<c, rest::binary>>)
       when c in ?A..?Z or c in ?a..?z or c in ?0..?9 or c in @field_name_punctuation,
       do: valid_field_name_rest?(rest)

  defp valid_field_name?(_), do: false

  defp valid_field_name_rest?(<<>>), do: true

  defp valid_field_name_rest?(<<c, rest::binary>>)
       when c in ?A..?Z or c in ?a..?z or c in ?0..?9 or c in @field_name_punctuation,
       do: valid_field_name_rest?(rest)

  defp valid_field_name_rest?(_), do: false
end
