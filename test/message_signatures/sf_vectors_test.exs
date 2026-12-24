defmodule MessageSignatures.SFVectorsTest do
  use ExUnit.Case, async: true

  alias MessageSignatures.StructuredField, as: SF

  @vectors_dir Path.expand("../vectors/sf", __DIR__)

  defp to_bare(i) when is_integer(i), do: {:integer, i}
  defp to_bare(f) when is_float(f), do: {:decimal, f}
  defp to_bare(b) when is_boolean(b), do: {:boolean, b}
  defp to_bare(s) when is_binary(s), do: {:string, s}
  defp to_bare(%{"__type" => "token", "value" => token}), do: {:token, token}
  defp to_bare(%{"__type" => "date", "value" => seconds}), do: {:date, seconds}
  defp to_bare(%{"__type" => "displaystring", "value" => text}), do: {:display_string, text}

  defp to_bare(%{"__type" => "binary", "value" => base32}),
    do: {:binary, decode_base32!(base32)}

  defp decode_base32!(base32) do
    case Base.decode32(base32) do
      {:ok, bytes} -> bytes
      :error -> Base.decode32!(base32, padding: false)
    end
  end

  defp to_params(params), do: Enum.map(params, fn [key, value] -> {key, to_bare(value)} end)

  # Bare items are never JSON arrays, so a list in the first slot is an inner list.
  defp to_member([items, params]) when is_list(items),
    do: {:inner_list, Enum.map(items, &to_item/1), to_params(params)}

  defp to_member([bare, params]), do: to_item([bare, params])

  defp to_item([bare, params]), do: {:item, to_bare(bare), to_params(params)}

  defp to_expected("item", expected), do: to_item(expected)
  defp to_expected("list", expected), do: Enum.map(expected, &to_member/1)

  defp to_expected("dictionary", expected),
    do: Enum.map(expected, fn [key, member] -> {key, to_member(member)} end)

  defp parse("item", raw), do: SF.parse_item(raw)
  defp parse("list", raw), do: SF.parse_list(raw)
  defp parse("dictionary", raw), do: SF.parse_dictionary(raw)

  defp reserialize("item", parsed), do: SF.serialize_item(parsed)
  defp reserialize("list", []), do: {:ok, ""}
  defp reserialize("list", parsed), do: SF.serialize_list(parsed)
  defp reserialize("dictionary", []), do: {:ok, ""}
  defp reserialize("dictionary", parsed), do: SF.serialize_dictionary(parsed)

  all_cases =
    for file <- Enum.sort(File.ls!(@vectors_dir)),
        case_ <- @vectors_dir |> Path.join(file) |> File.read!() |> Jason.decode!(),
        case_["header_type"] in ["item", "list", "dictionary"],
        do: case_

  for {%{"name" => name} = case_, index} <- Enum.with_index(all_cases) do
    @case case_
    name = "#{index}: #{name}"

    if case_["must_fail"] do
      test "must_fail #{name}" do
        raw = Enum.join(@case["raw"], ", ")
        assert parse(@case["header_type"], raw) == {:error, :malformed}
      end
    else
      test "vector #{name}" do
        type = @case["header_type"]
        raw = Enum.join(@case["raw"], ", ")

        assert {:ok, parsed} = parse(type, raw)
        assert parsed == to_expected(type, @case["expected"])

        if canonical = @case["canonical"] do
          assert {:ok, serialized} = reserialize(type, parsed)
          assert [serialized] == canonical or (serialized == "" and canonical == [])
        end
      end
    end
  end
end
