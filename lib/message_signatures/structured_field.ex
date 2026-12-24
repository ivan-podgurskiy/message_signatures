defmodule MessageSignatures.StructuredField do
  @moduledoc false
  # RFC 9651 Structured Fields parsing and serialization: all bare item types,
  # parameters, inner lists, lists, dictionaries. Seeded from
  # HTTPDigest.StructuredField (the scoped subset shipped in http_digest)
  # and widened: RFC 9421 needs inner lists with parameters
  # (Signature-Input), byte sequences (Signature), and generic
  # re-serialization for the `sf` component parameter.

  @max_int 999_999_999_999_999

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
  @type inner_list :: {:inner_list, [item()], params()}
  @type member :: item() | inner_list()

  ## Serialization (RFC 9651 §4.1)

  @spec serialize_dictionary([{String.t(), member()}]) :: {:ok, String.t()} | {:error, atom()}
  def serialize_dictionary([]), do: {:error, :empty}

  def serialize_dictionary(members) when is_list(members) do
    map_join(members, ", ", fn
      {key, {:item, {:boolean, true}, params}} ->
        with :ok <- validate_key(key), {:ok, p} <- serialize_params(params), do: {:ok, key <> p}

      {key, member} ->
        with :ok <- validate_key(key),
             {:ok, m} <- serialize_member(member),
             do: {:ok, key <> "=" <> m}
    end)
  end

  @spec serialize_list([member()]) :: {:ok, String.t()} | {:error, atom()}
  def serialize_list([]), do: {:error, :empty}

  def serialize_list(members) when is_list(members),
    do: map_join(members, ", ", &serialize_member/1)

  @spec serialize_member(member()) :: {:ok, String.t()} | {:error, atom()}
  def serialize_member({:inner_list, _, _} = il), do: serialize_inner_list(il)
  def serialize_member({:item, _, _} = item), do: serialize_item(item)

  @spec serialize_inner_list(inner_list()) :: {:ok, String.t()} | {:error, atom()}
  def serialize_inner_list({:inner_list, items, params}) do
    with {:ok, inner} <- map_join(items, " ", &serialize_item/1),
         {:ok, p} <- serialize_params(params),
         do: {:ok, "(" <> inner <> ")" <> p}
  end

  @spec serialize_item(item()) :: {:ok, String.t()} | {:error, atom()}
  def serialize_item({:item, bare, params}) do
    with {:ok, b} <- serialize_bare_item(bare),
         {:ok, p} <- serialize_params(params),
         do: {:ok, b <> p}
  end

  defp serialize_params(params) do
    map_join(params, "", fn
      {key, {:boolean, true}} ->
        with :ok <- validate_key(key), do: {:ok, ";" <> key}

      {key, bare} ->
        with :ok <- validate_key(key),
             {:ok, b} <- serialize_bare_item(bare),
             do: {:ok, ";" <> key <> "=" <> b}
    end)
  end

  @doc false
  def serialize_bare_item({:integer, i}) when is_integer(i) and abs(i) <= @max_int,
    do: {:ok, Integer.to_string(i)}

  def serialize_bare_item({:integer, i}) when is_integer(i), do: {:error, :integer_out_of_range}

  def serialize_bare_item({:decimal, f}) when is_float(f) do
    rounded = round_half_even(abs(f) * 1000)
    int_part = div(rounded, 1000)
    frac = rounded |> rem(1000) |> Integer.to_string() |> String.pad_leading(3, "0")

    if byte_size(Integer.to_string(int_part)) > 12 do
      {:error, :decimal_out_of_range}
    else
      frac = String.trim_trailing(frac, "0")
      frac = if frac == "", do: "0", else: frac
      sign = if f < 0, do: "-", else: ""
      {:ok, sign <> Integer.to_string(int_part) <> "." <> frac}
    end
  end

  def serialize_bare_item({:string, s}) when is_binary(s) do
    if printable_ascii?(s) do
      escaped = s |> String.replace("\\", "\\\\") |> String.replace("\"", "\\\"")
      {:ok, "\"" <> escaped <> "\""}
    else
      {:error, :invalid_string}
    end
  end

  def serialize_bare_item({:token, t}) when is_binary(t) do
    if valid_token?(t), do: {:ok, t}, else: {:error, :invalid_token}
  end

  def serialize_bare_item({:binary, b}) when is_binary(b),
    do: {:ok, ":" <> Base.encode64(b) <> ":"}

  def serialize_bare_item({:boolean, true}), do: {:ok, "?1"}
  def serialize_bare_item({:boolean, false}), do: {:ok, "?0"}

  def serialize_bare_item({:date, seconds}) do
    with {:ok, integer} <- serialize_bare_item({:integer, seconds}), do: {:ok, "@" <> integer}
  end

  def serialize_bare_item({:display_string, text}) when is_binary(text) do
    if String.valid?(text) do
      {:ok, "%\"" <> for(<<byte <- text>>, into: "", do: display_byte(byte)) <> "\""}
    else
      {:error, :invalid_display_string}
    end
  end

  def serialize_bare_item(_), do: {:error, :unsupported_value}

  defp display_byte(byte) when byte in [?%, ?"] or byte < 0x20 or byte > 0x7E,
    do: "%" <> Base.encode16(<<byte>>, case: :lower)

  defp display_byte(byte), do: <<byte>>

  defp round_half_even(value) do
    whole = trunc(value)
    fraction = value - whole

    cond do
      fraction < 0.5 -> whole
      fraction > 0.5 -> whole + 1
      rem(whole, 2) == 0 -> whole
      true -> whole + 1
    end
  end

  defp map_join(enum, joiner, fun) do
    Enum.reduce_while(enum, {:ok, []}, fn el, {:ok, acc} ->
      case fun.(el) do
        {:ok, s} -> {:cont, {:ok, [s | acc]}}
        {:error, _} = e -> {:halt, e}
      end
    end)
    |> case do
      {:ok, parts} -> {:ok, parts |> Enum.reverse() |> Enum.join(joiner)}
      error -> error
    end
  end

  defp printable_ascii?(s), do: s |> :binary.bin_to_list() |> Enum.all?(&(&1 in 0x20..0x7E))

  @tchar_extra [?!, ?#, ?$, ?%, ?&, ?', ?*, ?+, ?-, ?., ?^, ?_, ?`, ?|, ?~, ?:, ?/]

  defp valid_token?(<<c, rest::binary>>) when c in ?A..?Z or c in ?a..?z or c == ?*,
    do: token_rest?(rest)

  defp valid_token?(_), do: false

  defp token_rest?(<<>>), do: true

  defp token_rest?(<<c, rest::binary>>)
       when c in ?A..?Z or c in ?a..?z or c in ?0..?9 or c in @tchar_extra,
       do: token_rest?(rest)

  defp token_rest?(_), do: false

  # Unchanged from HTTPDigest.StructuredField.
  defp validate_key(<<c, rest::binary>>) when c in ?a..?z or c == ?*, do: validate_key_rest(rest)
  defp validate_key(_), do: {:error, :invalid_key}

  defp validate_key_rest(<<>>), do: :ok

  defp validate_key_rest(<<c, rest::binary>>)
       when c in ?a..?z or c in ?0..?9 or c in [?_, ?-, ?., ?*],
       do: validate_key_rest(rest)

  defp validate_key_rest(_), do: {:error, :invalid_key}

  ## Parsing (RFC 9651 §4.2)

  @spec parse_dictionary(binary()) :: {:ok, [{String.t(), member()}]} | {:error, :malformed}
  def parse_dictionary(input) when is_binary(input) do
    parse_dictionary(input, duplicates: :last_wins)
  end

  @doc false
  @spec parse_dictionary(binary(), duplicates: :last_wins | :error) ::
          {:ok, [{String.t(), member()}]} | {:error, :malformed}
  def parse_dictionary(input, opts) when is_binary(input) and is_list(opts) do
    duplicate_policy = Keyword.fetch!(opts, :duplicates)

    case trim_sp(input) do
      "" -> {:ok, []}
      trimmed -> finish(parse_dict_members(trimmed, [], duplicate_policy))
    end
  end

  @spec parse_list(binary()) :: {:ok, [member()]} | {:error, :malformed}
  def parse_list(input) when is_binary(input) do
    case trim_sp(input) do
      "" -> {:ok, []}
      trimmed -> finish(parse_list_members(trimmed, []))
    end
  end

  @spec parse_item(binary()) :: {:ok, item()} | {:error, :malformed}
  def parse_item(input) when is_binary(input) do
    case parse_item_inner(trim_sp(input)) do
      {:ok, item, ""} -> {:ok, item}
      _ -> {:error, :malformed}
    end
  end

  defp finish({:ok, members, ""}), do: {:ok, members}
  defp finish(_), do: {:error, :malformed}

  defp parse_dict_members(input, acc, duplicate_policy) do
    with {:ok, key, rest} <- parse_key(input),
         {:ok, member, rest} <- parse_dict_value(rest),
         {:ok, acc} <- put_dictionary_member(acc, key, member, duplicate_policy) do
      continue_members(rest, acc, &parse_dict_members(&1, &2, duplicate_policy))
    end
  end

  defp parse_dict_value(<<?=, rest::binary>>), do: parse_member(rest)

  defp parse_dict_value(rest) do
    with {:ok, params, rest} <- parse_params(rest),
         do: {:ok, {:item, {:boolean, true}, params}, rest}
  end

  defp parse_list_members(input, acc) do
    with {:ok, member, rest} <- parse_member(input) do
      continue_members(rest, [member | acc], &parse_list_members/2)
    end
  end

  defp continue_members(rest, acc, continue) do
    case skip_ows(rest) do
      "" ->
        {:ok, Enum.reverse(acc), ""}

      <<?,, rest::binary>> ->
        case skip_ows(rest) do
          "" -> :error
          next -> continue.(next, acc)
        end

      _other ->
        :error
    end
  end

  # Duplicate keys: last value wins at the first occurrence's position.
  # The accumulator is reversed, but List.keyreplace/4 preserves its position.
  defp put_dictionary_member(acc, key, member, :last_wins),
    do: {:ok, put_ordered(acc, key, member)}

  defp put_dictionary_member(acc, key, member, :error) do
    if List.keymember?(acc, key, 0), do: :error, else: {:ok, [{key, member} | acc]}
  end

  defp put_ordered(acc, key, member) do
    if List.keymember?(acc, key, 0),
      do: List.keyreplace(acc, key, 0, {key, member}),
      else: [{key, member} | acc]
  end

  defp parse_member(<<?(, _::binary>> = input), do: parse_inner_list(input)
  defp parse_member(input), do: parse_item_inner(input)

  defp parse_inner_list(<<?(, rest::binary>>), do: parse_inner_items(skip_sp(rest), [])
  defp parse_inner_list(_), do: :error

  defp parse_inner_items(<<?), rest::binary>>, acc) do
    with {:ok, params, rest} <- parse_params(rest),
         do: {:ok, {:inner_list, Enum.reverse(acc), params}, rest}
  end

  defp parse_inner_items("", _acc), do: :error

  defp parse_inner_items(input, acc) do
    with {:ok, item, rest} <- parse_item_inner(input) do
      case rest do
        <<?), _::binary>> -> parse_inner_items(rest, [item | acc])
        <<?\s, r::binary>> -> parse_inner_items(skip_sp(r), [item | acc])
        _ -> :error
      end
    end
  end

  defp parse_item_inner(input) do
    with {:ok, bare, rest} <- parse_bare_item(input),
         {:ok, params, rest} <- parse_params(rest),
         do: {:ok, {:item, bare, params}, rest}
  end

  defp parse_params(input), do: parse_params(input, [])

  defp parse_params(<<?;, rest::binary>>, acc) do
    rest = skip_sp(rest)

    with {:ok, key, rest} <- parse_key(rest) do
      case rest do
        <<?=, rest::binary>> ->
          with {:ok, bare, rest} <- parse_bare_item(rest),
               do: parse_params(rest, put_ordered(acc, key, bare))

        _ ->
          parse_params(rest, put_ordered(acc, key, {:boolean, true}))
      end
    end
  end

  defp parse_params(input, acc), do: {:ok, Enum.reverse(acc), input}

  defp parse_key(<<c, _::binary>> = input) when c in ?a..?z or c == ?*, do: take_key(input, <<>>)
  defp parse_key(_), do: :error

  defp take_key(<<c, rest::binary>>, acc)
       when c in ?a..?z or c in ?0..?9 or c in [?_, ?-, ?., ?*],
       do: take_key(rest, <<acc::binary, c>>)

  defp take_key(rest, acc), do: {:ok, acc, rest}

  defp parse_bare_item(<<c, _::binary>> = input) when c == ?- or c in ?0..?9,
    do: parse_number(input)

  defp parse_bare_item(<<?", rest::binary>>), do: parse_string(rest, <<>>)

  defp parse_bare_item(<<c, _::binary>> = input) when c in ?A..?Z or c in ?a..?z or c == ?*,
    do: parse_token(input, <<>>)

  defp parse_bare_item(<<?:, rest::binary>>), do: parse_byte_seq(rest, <<>>)
  defp parse_bare_item(<<??, rest::binary>>), do: parse_boolean(rest)

  defp parse_bare_item(<<?@, rest::binary>>) do
    case parse_number(rest) do
      {:ok, {:integer, seconds}, rest} -> {:ok, {:date, seconds}, rest}
      _decimal_or_error -> :error
    end
  end

  defp parse_bare_item(<<?%, ?", rest::binary>>), do: parse_display_string(rest, <<>>)
  defp parse_bare_item(_), do: :error

  defp parse_number(input) do
    {sign, rest} =
      case input do
        <<?-, r::binary>> -> {-1, r}
        _ -> {1, input}
      end

    with {:ok, int_digits, rest} <- take_digits(rest, <<>>) do
      case rest do
        <<?., r::binary>> ->
          with {:ok, frac, r} <- take_digits(r, <<>>),
               true <- byte_size(int_digits) <= 12 and byte_size(frac) in 1..3 do
            {:ok, {:decimal, sign * String.to_float(int_digits <> "." <> frac)}, r}
          else
            _ -> :error
          end

        _ ->
          if byte_size(int_digits) <= 15,
            do: {:ok, {:integer, sign * String.to_integer(int_digits)}, rest},
            else: :error
      end
    end
  end

  defp take_digits(<<c, rest::binary>>, acc) when c in ?0..?9,
    do: take_digits(rest, <<acc::binary, c>>)

  defp take_digits(_rest, <<>>), do: :error
  defp take_digits(rest, acc), do: {:ok, acc, rest}

  defp parse_string(<<?", rest::binary>>, acc), do: {:ok, {:string, acc}, rest}

  defp parse_string(<<?\\, c, rest::binary>>, acc) when c in [?", ?\\],
    do: parse_string(rest, <<acc::binary, c>>)

  defp parse_string(<<c, rest::binary>>, acc)
       when c in 0x20..0x7E and c not in [?", ?\\],
       do: parse_string(rest, <<acc::binary, c>>)

  defp parse_string(_, _), do: :error

  defp parse_display_string(<<?", rest::binary>>, acc) do
    if String.valid?(acc), do: {:ok, {:display_string, acc}, rest}, else: :error
  end

  defp parse_display_string(<<?%, high, low, rest::binary>>, acc)
       when (high in ?0..?9 or high in ?a..?f) and (low in ?0..?9 or low in ?a..?f),
       do: parse_display_string(rest, acc <> Base.decode16!(<<high, low>>, case: :lower))

  defp parse_display_string(<<c, rest::binary>>, acc) when c in 0x20..0x7E and c != ?%,
    do: parse_display_string(rest, <<acc::binary, c>>)

  defp parse_display_string(_, _), do: :error

  defp parse_token(<<c, rest::binary>>, acc)
       when c in ?A..?Z or c in ?a..?z or c in ?0..?9 or c in @tchar_extra,
       do: parse_token(rest, <<acc::binary, c>>)

  defp parse_token(rest, acc), do: {:ok, {:token, acc}, rest}

  defp parse_byte_seq(<<?:, rest::binary>>, acc) do
    case decode_base64(acc) do
      {:ok, bytes} -> {:ok, {:binary, bytes}, rest}
      :error -> :error
    end
  end

  defp parse_byte_seq(<<c, rest::binary>>, acc)
       when c in ?A..?Z or c in ?a..?z or c in ?0..?9 or c in [?+, ?/, ?=],
       do: parse_byte_seq(rest, <<acc::binary, c>>)

  defp parse_byte_seq(_, _), do: :error

  defp decode_base64(b64) do
    case Base.decode64(b64) do
      {:ok, bytes} -> {:ok, bytes}
      :error -> Base.decode64(b64, padding: false)
    end
  end

  defp parse_boolean(<<?1, rest::binary>>), do: {:ok, {:boolean, true}, rest}
  defp parse_boolean(<<?0, rest::binary>>), do: {:ok, {:boolean, false}, rest}
  defp parse_boolean(_), do: :error

  defp skip_sp(<<?\s, rest::binary>>), do: skip_sp(rest)
  defp skip_sp(input), do: input

  defp skip_ows(<<c, rest::binary>>) when c in [?\s, ?\t], do: skip_ows(rest)
  defp skip_ows(input), do: input

  defp trim_sp(input), do: String.trim(input, " ")
end
