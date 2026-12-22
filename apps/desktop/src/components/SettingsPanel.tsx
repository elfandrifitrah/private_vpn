import { useState } from "react";
import {
  Check,
  Copy,
  ExternalLink,
  KeyRound,
  ShieldCheck,
  Sparkles,
  Stethoscope,
  Terminal,
} from "lucide-react";
import type {
  ConnectionSnapshot,
  DiagnosticsReport,
  SaveOracleUsConfigArgs,
} from "../types";

interface SettingsPanelProps {
  status: ConnectionSnapshot;
  diagnostics: DiagnosticsReport | null;
  busy: boolean;
  onSaveOracleConfig: (args: SaveOracleUsConfigArgs) => Promise<void>;
  onRunDiagnostics: () => Promise<void>;
  onOpenOnboarding?: () => void;
}

const RECOVERY_CMD = "sudo bash scripts/pvpn-recover.sh";

export function SettingsPanel({
  status,
  diagnostics,
  busy,
  onSaveOracleConfig,
  onRunDiagnostics,
  onOpenOnboarding,
}: SettingsPanelProps) {
  const [endpointIp, setEndpointIp] = useState("");
  const [port, setPort] = useState("443");
  const [serverPublicKey, setServerPublicKey] = useState("");
  const [clientPrivateKey, setClientPrivateKey] = useState("");
  const [savedNotice, setSavedNotice] = useState<string | null>(null);
  const [formError, setFormError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  const onPrivateUs =
    status.state === "Connected" && status.active_node?.trust === "PrivateAnchor";

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setFormError(null);
    setSavedNotice(null);

    const parsedPort = Number(port);
    if (!endpointIp.trim() || !serverPublicKey.trim() || !clientPrivateKey.trim()) {
      setFormError("Endpoint IP, server public key, and client private key are required.");
      return;
    }
    if (!Number.isInteger(parsedPort) || parsedPort < 1 || parsedPort > 65535) {
      setFormError("UDP port must be a valid integer between 1 and 65535.");
      return;
    }

    try {
      await onSaveOracleConfig({
        endpointIp: endpointIp.trim(),
        port: parsedPort,
        serverPublicKey: serverPublicKey.trim(),
        clientPrivateKey: clientPrivateKey.trim(),
      });
      setClientPrivateKey("");
      setSavedNotice("Oracle US WireGuard config saved. Private key stored in macOS Keychain.");
    } catch (err) {
      setFormError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleCopyRecovery = async () => {
    try {
      await navigator.clipboard.writeText(RECOVERY_CMD);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      // Clipboard may be unavailable in headless tests
    }
  };

  return (
    <div className="space-y-4">
      <section className="rounded-xl border border-proton-border bg-proton-surface p-4">
        <div className="flex items-center gap-2">
          <KeyRound className="h-4 w-4 text-emerald-400" />
          <h2 className="text-sm font-semibold text-white">Oracle US Private Anchor (WireGuard)</h2>
        </div>
        <p className="mt-1 text-xs text-slate-400">
          Non-secret endpoint settings are saved to Application Support. Your WireGuard private key
          is stored strictly in macOS Keychain (`com.privatevpn.wireguard`) and never written to
          disk by the daemon.
        </p>

        <form onSubmit={handleSubmit} className="mt-3 grid grid-cols-1 gap-3 sm:grid-cols-2">
          <label className="block text-xs">
            <span className="text-slate-300">Oracle US Endpoint IP</span>
            <input
              type="text"
              value={endpointIp}
              onChange={(e) => setEndpointIp(e.target.value)}
              placeholder="129.146.x.x"
              className="mt-1 w-full rounded-lg border border-proton-border bg-proton-bg px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-600 focus:border-proton-accent focus:outline-none"
            />
          </label>

          <label className="block text-xs">
            <span className="text-slate-300">WireGuard UDP Port</span>
            <input
              type="number"
              value={port}
              onChange={(e) => setPort(e.target.value)}
              min={1}
              max={65535}
              className="mt-1 w-full rounded-lg border border-proton-border bg-proton-bg px-3 py-2 font-mono text-xs text-slate-100 focus:border-proton-accent focus:outline-none"
            />
          </label>

          <label className="block text-xs sm:col-span-2">
            <span className="text-slate-300">Server Public Key (base64)</span>
            <input
              type="text"
              value={serverPublicKey}
              onChange={(e) => setServerPublicKey(e.target.value)}
              placeholder="Base64 WireGuard server public key"
              className="mt-1 w-full rounded-lg border border-proton-border bg-proton-bg px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-600 focus:border-proton-accent focus:outline-none"
            />
          </label>

          <label className="block text-xs sm:col-span-2">
            <span className="text-slate-300">Client Private Key (saved directly to Keychain)</span>
            <input
              type="password"
              value={clientPrivateKey}
              onChange={(e) => setClientPrivateKey(e.target.value)}
              placeholder="Base64 WireGuard client private key"
              className="mt-1 w-full rounded-lg border border-proton-border bg-proton-bg px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-600 focus:border-proton-accent focus:outline-none"
            />
          </label>

          {formError && (
            <div className="sm:col-span-2 rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">
              {formError}
            </div>
          )}

          {savedNotice && (
            <div className="sm:col-span-2 rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-200">
              {savedNotice}
            </div>
          )}

          <div className="sm:col-span-2">
            <button
              type="submit"
              disabled={busy}
              className="rounded-lg bg-proton-accent px-4 py-2 text-xs font-medium text-white transition hover:bg-proton-accentHover disabled:opacity-50"
            >
              Save Oracle US Config
            </button>
          </div>
        </form>
      </section>

      <section className="rounded-xl border border-proton-border bg-proton-surface p-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <div className="flex items-center gap-2">
              <ShieldCheck className="h-4 w-4 text-emerald-400" />
              <h2 className="text-sm font-semibold text-white">AdGuard Home DNS Blocking</h2>
            </div>
            <p className="mt-1 text-xs text-slate-400">
              Bound strictly to `10.10.0.1:3000` inside your private `wg0` tunnel. Never exposed to
              the public internet.
            </p>
          </div>
          {onPrivateUs ? (
            <a
              href="http://10.10.0.1:3000"
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/40 bg-emerald-500/15 px-3 py-1.5 text-xs font-medium text-emerald-200 transition hover:bg-emerald-500/25"
            >
              Open AdGuard Home
              <ExternalLink className="h-3.5 w-3.5" />
            </a>
          ) : (
            <span className="rounded-lg border border-proton-border bg-proton-card px-3 py-1.5 text-xs text-slate-400">
              Connect to Private US Anchor to open `10.10.0.1:3000`
            </span>
          )}
        </div>
      </section>

      <section className="rounded-xl border border-proton-border bg-proton-surface p-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Stethoscope className="h-4 w-4 text-violet-400" />
            <h2 className="text-sm font-semibold text-white">Diagnostics &amp; DNS Leak Test</h2>
          </div>
          <button
            type="button"
            disabled={busy}
            onClick={() => void onRunDiagnostics()}
            className="rounded-lg border border-proton-border bg-proton-card px-3 py-1.5 text-xs font-medium text-slate-100 transition hover:border-proton-accent disabled:opacity-50"
          >
            Run Diagnostics
          </button>
        </div>

        <div className="mt-3 grid grid-cols-2 gap-2 text-xs sm:grid-cols-4">
          <div className="rounded-lg bg-proton-card/70 p-2.5">
            <div className="text-[11px] text-slate-400">Daemon</div>
            <div
              className={`mt-0.5 font-semibold ${
                (diagnostics?.daemon_reachable ?? status.daemon_connected)
                  ? "text-emerald-300"
                  : "text-rose-300"
              }`}
            >
              {(diagnostics?.daemon_reachable ?? status.daemon_connected)
                ? "Reachable"
                : "Offline"}
            </div>
          </div>

          <div className="rounded-lg bg-proton-card/70 p-2.5">
            <div className="text-[11px] text-slate-400">Homebrew OpenVPN</div>
            <div className="mt-0.5 font-semibold text-slate-200">
              {diagnostics
                ? diagnostics.openvpn_installed
                  ? "Installed"
                  : "Missing"
                : "Not checked"}
            </div>
          </div>

          <div className="rounded-lg bg-proton-card/70 p-2.5">
            <div className="text-[11px] text-slate-400">Exit IP</div>
            <div className="mt-0.5 font-mono text-slate-200">
              {diagnostics?.exit_ip ?? status.exit_ip ?? "—"}
            </div>
          </div>

          <div className="rounded-lg bg-proton-card/70 p-2.5">
            <div className="text-[11px] text-slate-400">DNS Leak Check</div>
            <div
              className={`mt-0.5 font-semibold ${
                diagnostics
                  ? diagnostics.dns_leak_ok
                    ? "text-emerald-300"
                    : "text-amber-300"
                  : "text-slate-400"
              }`}
            >
              {diagnostics ? (diagnostics.dns_leak_ok ? "Pass" : "Review DNS") : "Not run"}
            </div>
          </div>
        </div>

        {diagnostics && diagnostics.notes.length > 0 && (
          <ul className="mt-2.5 space-y-1 text-xs text-slate-300">
            {diagnostics.notes.map((note, idx) => (
              <li key={idx}>• {note}</li>
            ))}
          </ul>
        )}
      </section>

      <section className="rounded-xl border border-proton-border bg-proton-surface p-4">
        <div className="flex items-center gap-2">
          <Terminal className="h-4 w-4 text-amber-400" />
          <h2 className="text-sm font-semibold text-white">Emergency Network Recovery</h2>
        </div>
        <p className="mt-1 text-xs text-slate-400">
          If the daemon is killed while the Kill Switch is active, run this standalone recovery
          script to flush the `com.privatevpn.killswitch` `pf` anchor and restore macOS DNS:
        </p>
        <div className="mt-2.5 flex items-center justify-between gap-2 rounded-lg border border-proton-border bg-proton-bg px-3 py-2 font-mono text-xs text-slate-200">
          <code>{RECOVERY_CMD}</code>
          <button
            type="button"
            onClick={() => void handleCopyRecovery()}
            className="inline-flex items-center gap-1 rounded border border-proton-border bg-proton-card px-2 py-1 text-[11px] font-sans text-slate-200 hover:border-proton-accent"
          >
            {copied ? <Check className="h-3 w-3 text-emerald-400" /> : <Copy className="h-3 w-3" />}
            {copied ? "Copied" : "Copy"}
          </button>
        </div>
      </section>

      {onOpenOnboarding && (
        <section className="rounded-xl border border-proton-border bg-proton-surface p-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <div className="flex items-center gap-2">
                <Sparkles className="h-4 w-4 text-violet-400" />
                <h2 className="text-sm font-semibold text-white">First-Run Setup Wizard</h2>
              </div>
              <p className="mt-1 text-xs text-slate-400">
                Revisit the 4-step walkthrough for trust tiers, daemon checks, Oracle US setup, and
                emergency recovery.
              </p>
            </div>
            <button
              type="button"
              onClick={onOpenOnboarding}
              className="rounded-lg border border-proton-border bg-proton-card px-3 py-1.5 text-xs font-medium text-slate-100 transition hover:border-proton-accent"
            >
              Reopen Setup Wizard
            </button>
          </div>
        </section>
      )}
    </div>
  );
}
