defmodule MessageSignatures.SFFields do
  @moduledoc false

  # Permanent entries with a Structured Type in the IANA "Hypertext Transfer
  # Protocol (HTTP) Field Name Registry", as of 2026-12-17.
  @types %{
    "accept-ch" => :list,
    "accept-query" => :list,
    "available-dictionary" => :item,
    "cache-group-invalidation" => :list,
    "cache-groups" => :list,
    "cache-status" => :list,
    "capsule-protocol" => :item,
    "cdn-cache-control" => :dictionary,
    "client-cert" => :item,
    "client-cert-chain" => :list,
    "concealed-auth-export" => :item,
    "connect-udp-bind" => :item,
    "content-digest" => :dictionary,
    "cross-origin-embedder-policy" => :item,
    "cross-origin-embedder-policy-report-only" => :item,
    "cross-origin-opener-policy" => :item,
    "cross-origin-opener-policy-report-only" => :item,
    "deprecation" => :item,
    "dictionary-id" => :item,
    "incremental" => :item,
    "no-vary-search" => :dictionary,
    "origin-agent-cluster" => :item,
    "priority" => :dictionary,
    "proxy-public-address" => :list,
    "proxy-status" => :list,
    "repr-digest" => :dictionary,
    "signature" => :dictionary,
    "signature-input" => :dictionary,
    "unencoded-digest" => :dictionary,
    "use-as-dictionary" => :dictionary,
    "want-content-digest" => :dictionary,
    "want-repr-digest" => :dictionary,
    "want-unencoded-digest" => :dictionary
  }

  @spec type(String.t(), map()) :: :dictionary | :list | :item | nil
  def type(name, overrides \\ %{}), do: Map.get(overrides, name) || Map.get(@types, name)
end
