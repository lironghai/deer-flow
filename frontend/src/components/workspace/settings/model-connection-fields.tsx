"use client";

import { Input } from "@/components/ui/input";
import { useI18n } from "@/core/i18n/hooks";
import {
  protocolOptions,
  type ManagedModelProvider,
  type ModelConnection,
} from "@/core/models/management";

/** Shared connection fields; destination changes never carry credentials forward. */
export function ModelConnectionFields({
  value,
  providers,
  onChange,
  canKeepKey = false,
  allowClearKey = false,
  requireKey = true,
}: {
  value: ModelConnection;
  providers: ManagedModelProvider[];
  onChange: (value: ModelConnection) => void;
  canKeepKey?: boolean;
  allowClearKey?: boolean;
  requireKey?: boolean;
}) {
  const { t } = useI18n();
  const text = t.settings.models;
  const provider = providers.find((item) => item.id === value.provider);
  const requiresKey =
    provider?.requires_api_key ?? value.provider !== "openai-compatible";
  const clearKey = allowClearKey && canKeepKey && value.api_key === "";
  return (
    <div className="grid min-w-0 gap-3 sm:grid-cols-2">
      <label className="grid min-w-0 gap-1 text-sm">
        {text.provider}
        <select
          className="bg-background h-9 w-full max-w-full min-w-0 rounded border px-2"
          value={value.provider}
          disabled={providers.length === 0}
          onChange={(event) => {
            const next = providers.find(
              (item) => item.id === event.target.value,
            );
            onChange({
              provider: event.target.value,
              ...(next?.custom_endpoint ? { base_url: "" } : {}),
            });
          }}
        >
          {providers.map((item) => (
            <option key={item.id} value={item.id}>
              {item.custom_endpoint ? text.customProvider : item.display_name}
            </option>
          ))}
        </select>
      </label>
      {provider?.custom_endpoint && (
        <label className="grid min-w-0 gap-1 text-sm">
          {text.endpoint}
          <Input
            type="url"
            required
            value={value.base_url ?? ""}
            onChange={(event) =>
              onChange({
                provider: value.provider,
                ...protocolOptions(value),
                base_url: event.target.value,
              })
            }
          />
        </label>
      )}
      <label
        className={`grid min-w-0 gap-1 text-sm ${provider?.custom_endpoint ? "sm:col-span-2" : ""}`}
      >
        {text.apiKey}
        <Input
          type="password"
          autoComplete="new-password"
          disabled={clearKey}
          required={requireKey && requiresKey && !canKeepKey && !clearKey}
          value={value.api_key ?? ""}
          placeholder={
            canKeepKey
              ? text.keepKey
              : requiresKey
                ? text.requiredKey
                : text.optionalKey
          }
          onChange={(event) =>
            onChange({ ...value, api_key: event.target.value || undefined })
          }
        />
      </label>
      {allowClearKey && canKeepKey && (
        <label className="flex items-center gap-2 sm:col-span-2">
          <input
            type="checkbox"
            checked={clearKey}
            onChange={(event) =>
              onChange({
                ...value,
                api_key: event.target.checked ? "" : undefined,
              })
            }
          />
          {text.clearKey}
        </label>
      )}
      {provider?.custom_endpoint && (
        <label className="grid min-w-0 gap-1 text-sm sm:col-span-2">
          {text.apiProtocol}
          <select
            className="bg-background h-9 w-full min-w-0 rounded border px-2"
            value={
              value.use_responses_api == null
                ? "auto"
                : value.use_responses_api
                  ? "responses"
                  : "chat"
            }
            onChange={(event) => {
              const protocol = event.target.value;
              const next = { ...value };
              delete next.use_responses_api;
              delete next.store;
              delete next.use_previous_response_id;
              if (protocol !== "auto") {
                next.use_responses_api = protocol === "responses";
              }
              onChange({ ...next, ...protocolOptions(next) });
            }}
          >
            <option value="auto">{text.autoProtocol}</option>
            <option value="chat">{text.chatProtocol}</option>
            <option value="responses">{text.responsesProtocol}</option>
          </select>
        </label>
      )}
      {provider?.custom_endpoint && value.use_responses_api && (
        <div className="grid gap-2 rounded-md border p-3 text-sm sm:col-span-2">
          <label className="flex items-center gap-2">
            <input
              type="checkbox"
              checked={!!value.store}
              onChange={(event) =>
                onChange({
                  ...value,
                  store: event.target.checked,
                  use_previous_response_id: false,
                })
              }
            />
            {text.storeResponses}
          </label>
          <label className="flex items-center gap-2">
            <input
              type="checkbox"
              checked={!!value.use_previous_response_id}
              disabled={!value.store}
              onChange={(event) =>
                onChange({
                  ...value,
                  use_previous_response_id: event.target.checked,
                })
              }
            />
            {text.reuseResponse}
          </label>
          <p className="text-muted-foreground">{text.responseHistoryHint}</p>
        </div>
      )}
    </div>
  );
}
