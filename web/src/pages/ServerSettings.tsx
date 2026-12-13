// SPDX-License-Identifier: Apache-2.0

// Server-wide settings an admin can change at run time: the global vulnerability policy and the API key policy.
// Each shows where its value comes from and can be reset to the configuration.
import { useState, type FormEvent } from "react";
import { api, apiPath } from "../api";
import { Badge, SeverityChip, severities } from "../chips";
import { Await, Check, Notice, SelectField, TextField, confirmed } from "../components";
import { date } from "../format";
import { useAction, useAsync } from "../hooks";
import type { VulnPolicy } from "../types";

export interface TokenPolicy {
  maxLifetime: string;
  defaultLifetime: string;
  allowNonExpiring: boolean;
}

export interface Setting<T> {
  value: T;
  source: "config" | "database";
  config: T;
  updatedBy?: string;
  updatedAt?: string;
}

export interface Settings {
  vulnerabilityPolicy: Setting<VulnPolicy>;
  tokenPolicy: Setting<TokenPolicy>;
}

/** Shows a Go duration ("8760h0m0s") in whole days when it is a number of days ("365d"). */
export function days(d: string): string {
  const m = /^(\d+)h0m0s$/.exec(d);
  if (m && Number(m[1]) % 24 === 0) return `${Number(m[1]) / 24}d`;
  return d;
}

function Source<T>({ s, onReset, busy }: { s: Setting<T>; onReset: () => void; busy: boolean }) {
  if (s.source === "config") {
    return (
      <p>
        <Badge icon="file">from configuration</Badge> Saving here overrides the configuration file on every
        node.
      </p>
    );
  }
  return (
    <p>
      <Badge tone="warning" icon="settings">
        changed at run time
      </Badge>{" "}
      by {s.updatedBy || "unknown"}
      {s.updatedAt && <> on {date(s.updatedAt)}</>}; it overrides the configuration file.{" "}
      <button type="button" disabled={busy} onClick={onReset}>
        Reset to configuration
      </button>
    </p>
  );
}

/** Identifies a saved value, so a form starts over from the value saved or reset. */
const version = <T,>(s: Setting<T>) => s.updatedAt ?? "config";

/** Loads one setting and handles saving and resetting it. */
function useSetting<K extends keyof Settings>(key: K, onChange?: () => void) {
  const settings = useAsync(() => api.get<Settings>("/system/settings"), []);
  const [msg, setMsg] = useState<string>();
  const save = useAction(async (value: Settings[K]["value"]) => {
    await api.put(apiPath`/system/settings/${key}`, value);
    setMsg("Saved. Every node applies the new value within moments.");
    settings.reload();
    onChange?.();
  });
  const reset = useAction(async () => {
    if (!confirmed("Reset to the value in the configuration file?")) return;
    await api.del(apiPath`/system/settings/${key}`);
    setMsg("Reset to the configuration.");
    settings.reload();
    onChange?.();
  });
  return { settings, msg, save, reset };
}

export function TokenPolicyEditor() {
  const { settings, msg, save, reset } = useSetting("tokenPolicy");
  return (
    <Await state={settings}>
      {(d) => (
        <TokenPolicyForm
          key={version(d.tokenPolicy)}
          s={d.tokenPolicy}
          msg={msg}
          error={save.error ?? reset.error}
          busy={save.busy || reset.busy}
          onSave={(v) => void save.run(v)}
          onReset={() => void reset.run()}
        />
      )}
    </Await>
  );
}

function TokenPolicyForm({
  s,
  msg,
  error,
  busy,
  onSave,
  onReset,
}: {
  s: Setting<TokenPolicy>;
  msg?: string;
  error?: string;
  busy: boolean;
  onSave: (v: TokenPolicy) => void;
  onReset: () => void;
}) {
  const fromValue = (v: TokenPolicy) => ({
    ...v,
    maxLifetime: days(v.maxLifetime),
    defaultLifetime: days(v.defaultLifetime),
  });
  const [d, setD] = useState(fromValue(s.value));
  const submit = (e: FormEvent) => {
    e.preventDefault();
    onSave(d);
  };
  return (
    <form onSubmit={submit} aria-label="API key policy">
      <h2>API key policy</h2>
      <Source s={s} onReset={onReset} busy={busy} />
      <Notice kind="error">{error}</Notice>
      {msg && <Notice kind="success">{msg}</Notice>}
      <div className="grid">
        <TextField
          label="Maximum lifetime"
          hint={`Durations like 365d or 720h. Groups can raise or lower it for their members. Configured: ${days(s.config.maxLifetime)}.`}
          required
          value={d.maxLifetime}
          onChange={(e) => setD({ ...d, maxLifetime: e.target.value })}
        />
        <TextField
          label="Default lifetime"
          hint={`When the user does not choose; capped at the maximum. Configured: ${days(s.config.defaultLifetime)}.`}
          required
          value={d.defaultLifetime}
          onChange={(e) => setD({ ...d, defaultLifetime: e.target.value })}
        />
      </div>
      <Check
        label="Allow keys that never expire"
        checked={d.allowNonExpiring}
        onChange={(e) => setD({ ...d, allowNonExpiring: e.target.checked })}
      />
      <p className="hint">
        Changes apply to keys created or rotated from now on; existing keys keep their expiry.
      </p>
      <div className="actions">
        <button type="submit" className="primary" disabled={busy}>
          Save API key policy
        </button>
      </div>
    </form>
  );
}

export function VulnPolicyEditor({ onChange }: { onChange?: () => void }) {
  const { settings, msg, save, reset } = useSetting("vulnerabilityPolicy", onChange);
  return (
    <Await state={settings}>
      {(d) => (
        <VulnPolicyForm
          key={version(d.vulnerabilityPolicy)}
          s={d.vulnerabilityPolicy}
          msg={msg}
          error={save.error ?? reset.error}
          busy={save.busy || reset.busy}
          onSave={(v) => void save.run(v)}
          onReset={() => void reset.run()}
        />
      )}
    </Await>
  );
}

interface VulnDraft {
  mode: string;
  severities: string[];
  fixedOnly: "" | "true" | "false";
  minAge: string;
  allow: string;
  deny: string;
}

function vulnDraft(v: VulnPolicy): VulnDraft {
  return {
    mode: v.mode || "block",
    severities: v.severities ?? [],
    fixedOnly: v.fixedOnly === undefined || v.fixedOnly === null ? "" : v.fixedOnly ? "true" : "false",
    minAge: v.minAge ?? "",
    allow: (v.licenses?.allow ?? []).join(", "),
    deny: (v.licenses?.deny ?? []).join(", "),
  };
}

const ids = (s: string) =>
  s
    .split(",")
    .map((x) => x.trim())
    .filter(Boolean);

function vulnPolicy(d: VulnDraft): VulnPolicy {
  const v: VulnPolicy = { mode: d.mode, severities: d.severities };
  if (d.fixedOnly) v.fixedOnly = d.fixedOnly === "true";
  if (d.minAge.trim()) v.minAge = d.minAge.trim();
  const allow = ids(d.allow);
  const deny = ids(d.deny);
  if (allow.length || deny.length) v.licenses = { allow, deny };
  return v;
}

function VulnPolicyForm({
  s,
  msg,
  error,
  busy,
  onSave,
  onReset,
}: {
  s: Setting<VulnPolicy>;
  msg?: string;
  error?: string;
  busy: boolean;
  onSave: (v: VulnPolicy) => void;
  onReset: () => void;
}) {
  const [d, setD] = useState(vulnDraft(s.value));
  const submit = (e: FormEvent) => {
    e.preventDefault();
    onSave(vulnPolicy(d));
  };
  return (
    <form onSubmit={submit} aria-label="Server-wide vulnerability policy">
      <h3>Change the server-wide policy</h3>
      <Source s={s} onReset={onReset} busy={busy} />
      <Notice kind="error">{error}</Notice>
      {msg && <Notice kind="success">{msg}</Notice>}
      <div className="grid">
        <SelectField
          label="Mode"
          value={d.mode}
          onChange={(e) => setD({ ...d, mode: e.target.value })}
          options={[
            ["block", "Block downloads that fail the policy"],
            ["report-only", "Report only"],
            ["off", "Off"],
          ]}
        />
        <SelectField
          label="Count only fixed vulnerabilities"
          value={d.fixedOnly}
          onChange={(e) => setD({ ...d, fixedOnly: e.target.value as VulnDraft["fixedOnly"] })}
          options={[
            ["", "Remote repositories only"],
            ["true", "Yes"],
            ["false", "No"],
          ]}
        />
        <TextField
          label="Minimum package age"
          placeholder="72h"
          hint="Block versions published more recently than this; empty turns the rule off."
          value={d.minAge}
          onChange={(e) => setD({ ...d, minAge: e.target.value })}
        />
      </div>
      <fieldset>
        <legend>Severities that count</legend>
        {severities.map((sev) => (
          <Check
            key={sev}
            label={<SeverityChip severity={sev} />}
            checked={d.severities.includes(sev)}
            onChange={(e) =>
              setD({
                ...d,
                severities: e.target.checked ? [...d.severities, sev] : d.severities.filter((x) => x !== sev),
              })
            }
          />
        ))}
      </fieldset>
      <div className="grid">
        <TextField
          label="Allowed licenses"
          hint="SPDX ids, comma separated."
          value={d.allow}
          onChange={(e) => setD({ ...d, allow: e.target.value })}
        />
        <TextField
          label="Denied licenses"
          value={d.deny}
          onChange={(e) => setD({ ...d, deny: e.target.value })}
        />
      </div>
      <div className="actions">
        <button type="submit" className="primary" disabled={busy}>
          Save policy
        </button>
      </div>
    </form>
  );
}
