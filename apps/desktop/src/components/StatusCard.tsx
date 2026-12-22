import {
  Activity,
  ArrowDown,
  ArrowUp,
  Clock,
  Globe,
  Power,
  Shield,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import type { ConnectionSnapshot } from "../types";

interface StatusCardProps {
  status: ConnectionSnapshot;
  rxHistory: number[];
  txHistory: number[];
  busy: boolean;
  onQuickConnect: () => void;
  onDisconnect: () => void;
  onToggleKillSwitch: (enabled: boolean) => void;
}

function formatRate(bps: number): string {
  if (bps >= 1_000_000) return `${(bps / 1_000_000).toFixed(1)} Mbps`;
  if (bps >= 1_000) return `${(bps / 1_000).toFixed(0)} Kbps`;
  return `${bps} bps`;
}

function formatUptime(secs: number): string {
  const h = Math.floor(secs / 3600);
  const m = Math.floor((secs % 3600) / 60);
  const s = secs % 60;
  return [h, m, s].map((v) => String(v).padStart(2, "0")).join(":");
}

function buildSparklinePoints(values: number[], width: number, height: number): string {
  if (values.length === 0) return `0,${height} ${width},${height}`;
  const max = Math.max(...values, 1);
  const step = values.length > 1 ? width / (values.length - 1) : width;
  return values
    .map((val, idx) => {
      const x = (idx * step).toFixed(1);
      const y = (height - (val / max) * (height - 4) - 2).toFixed(1);
      return `${x},${y}`;
    })
    .join(" ");
}

export function StatusCard({
  status,
  rxHistory,
  txHistory,
  busy,
  onQuickConnect,
  onDisconnect,
  onToggleKillSwitch,
}: StatusCardProps) {
  const isConnected = status.state === "Connected";
  const isDegraded = status.state === "Degraded";
  const isTransitioning =
    status.state === "Connecting" ||
    status.state === "Switching" ||
    status.state === "Disconnecting";
  const activeNode = status.active_node;
  const daemonMissing =
    !status.daemon_connected ||
    (status.error_message
      ? /daemon\s*unavailable|daemon_unavailable/i.test(status.error_message)
      : false);

  const stateColor = isConnected
    ? activeNode?.trust === "PrivateAnchor"
      ? "text-emerald-400"
      : "text-amber-400"
    : isDegraded
      ? "text-amber-400"
      : status.state === "Error"
        ? "text-rose-400"
        : isTransitioning
          ? "text-violet-300"
          : "text-slate-400";

  return (
    <section className="rounded-xl border border-proton-border bg-proton-surface p-4 shadow-lg">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="space-y-2">
          <div className="flex flex-wrap items-center gap-2.5">
            <span
              className={`inline-flex items-center gap-1.5 text-sm font-semibold tracking-wide ${stateColor}`}
            >
              <span
                className={`h-2.5 w-2.5 rounded-full ${
                  isConnected
                    ? activeNode?.trust === "PrivateAnchor"
                      ? "bg-emerald-400"
                      : "bg-amber-400"
                    : isDegraded
                      ? "bg-amber-400 animate-pulse"
                      : status.state === "Error"
                        ? "bg-rose-500"
                        : isTransitioning
                          ? "bg-violet-400 animate-pulse"
                          : "bg-slate-500"
                }`}
              />
              {status.state.toUpperCase()}
            </span>

            {activeNode && (
              <span
                data-testid="trust-badge"
                className={
                  activeNode.trust === "PrivateAnchor"
                    ? "inline-flex items-center gap-1 rounded-full border border-emerald-500/40 bg-emerald-500/15 px-2.5 py-0.5 text-xs font-semibold tracking-wider text-emerald-300"
                    : "inline-flex items-center gap-1 rounded-full border border-amber-500/40 bg-amber-500/15 px-2.5 py-0.5 text-xs font-semibold tracking-wider text-amber-300"
                }
              >
                {activeNode.trust === "PrivateAnchor" ? (
                  <>
                    <ShieldCheck className="h-3.5 w-3.5" />
                    PRIVATE ANCHOR
                  </>
                ) : (
                  <>
                    <ShieldAlert className="h-3.5 w-3.5" />
                    PUBLIC RELAY
                  </>
                )}
              </span>
            )}
          </div>

          <div>
            <h2 className="text-lg font-semibold text-white">
              {activeNode ? activeNode.label : "Not Protected"}
            </h2>
            <p className="text-xs text-slate-400">
              {activeNode
                ? `${activeNode.country_long} (${activeNode.country_short}) · ${activeNode.protocol}${
                    activeNode.operator ? ` · ${activeNode.operator}` : ""
                  }`
                : "Connect to your Oracle US Private Anchor for daily privacy or pick any of the 8 regions below."}
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2">
          {isConnected || isDegraded || isTransitioning ? (
            <button
              type="button"
              disabled={busy}
              onClick={onDisconnect}
              className="inline-flex items-center gap-2 rounded-lg border border-rose-500/40 bg-rose-500/15 px-4 py-2 text-sm font-medium text-rose-200 transition hover:bg-rose-500/25 disabled:opacity-50"
            >
              <Power className="h-4 w-4" />
              Disconnect
            </button>
          ) : (
            <button
              type="button"
              disabled={busy || !status.daemon_connected}
              onClick={onQuickConnect}
              className="inline-flex items-center gap-2 rounded-lg bg-proton-accent px-4 py-2 text-sm font-medium text-white shadow transition hover:bg-proton-accentHover disabled:opacity-50"
            >
              <Power className="h-4 w-4" />
              Quick Connect (Private US)
            </button>
          )}
        </div>
      </div>

      {isDegraded && (
        <div
          data-testid="degraded-banner"
          className="mt-3 rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs text-amber-200"
        >
          {status.error_message ??
            "Tunnel handshake is stale (>180s). Reconnect or switch servers if traffic has stalled."}
        </div>
      )}

      {status.error_message && !isDegraded && (
        <div className="mt-3 rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">
          {status.error_message}
        </div>
      )}

      {daemonMissing && (
        <div
          data-testid="daemon-setup-banner"
          className="mt-3 rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs text-amber-200"
        >
          Privileged daemon (`pvpn-daemon`) is unreachable. Run `sudo bash scripts/install-daemon.sh`
          or check Settings &amp; Diagnostics.
        </div>
      )}

      <div className="mt-4 grid grid-cols-1 gap-3 border-t border-proton-border pt-4 sm:grid-cols-3">
        <div className="rounded-lg bg-proton-card/70 px-3 py-2">
          <div className="flex items-center gap-1.5 text-[11px] uppercase tracking-wider text-slate-400">
            <Globe className="h-3.5 w-3.5" />
            Exit IP &amp; DNS
          </div>
          <div className="mt-1 font-mono text-sm text-slate-100">
            {status.exit_ip ?? "—"}
          </div>
          <div className="mt-0.5 text-[11px] text-slate-400">
            DNS: {status.dns_servers.length > 0 ? status.dns_servers.join(", ") : "System default"}
          </div>
        </div>

        <div className="rounded-lg bg-proton-card/70 px-3 py-2">
          <div className="flex items-center justify-between text-[11px] uppercase tracking-wider text-slate-400">
            <span className="inline-flex items-center gap-1.5">
              <Activity className="h-3.5 w-3.5" />
              Throughput
            </span>
            <span className="inline-flex items-center gap-1 font-mono text-[11px] text-slate-300">
              <Clock className="h-3 w-3" />
              {formatUptime(status.stats.uptime_secs)}
            </span>
          </div>
          <div className="mt-1 flex items-center gap-3 font-mono text-xs">
            <span className="inline-flex items-center gap-1 text-emerald-300">
              <ArrowDown className="h-3 w-3" />
              {formatRate(status.stats.rx_bps)}
            </span>
            <span className="inline-flex items-center gap-1 text-violet-300">
              <ArrowUp className="h-3 w-3" />
              {formatRate(status.stats.tx_bps)}
            </span>
          </div>
          <svg
            viewBox="0 0 120 24"
            className="mt-1.5 h-6 w-full overflow-visible"
            aria-label="Live throughput sparkline"
          >
            <polyline
              fill="none"
              stroke="#34d399"
              strokeWidth="1.5"
              points={buildSparklinePoints(rxHistory, 120, 24)}
            />
            <polyline
              fill="none"
              stroke="#a78bfa"
              strokeWidth="1.5"
              strokeDasharray="2 2"
              points={buildSparklinePoints(txHistory, 120, 24)}
            />
          </svg>
        </div>

        <div className="flex items-center justify-between rounded-lg bg-proton-card/70 px-3 py-2">
          <div>
            <div className="flex items-center gap-1.5 text-xs font-medium text-slate-100">
              <Shield className="h-3.5 w-3.5 text-proton-accent" />
              Kill Switch
            </div>
            <p className="mt-0.5 text-[11px] text-slate-400">
              macOS `pf` blocks non-VPN IPv4, IPv6, and DNS leaks.
            </p>
          </div>
          <button
            type="button"
            role="switch"
            aria-label="Kill Switch"
            aria-checked={status.kill_switch_enabled}
            disabled={busy}
            onClick={() => onToggleKillSwitch(!status.kill_switch_enabled)}
            className={`relative inline-flex h-6 w-11 shrink-0 cursor-pointer items-center rounded-full border transition ${
              status.kill_switch_enabled
                ? "border-emerald-400/50 bg-emerald-500"
                : "border-proton-border bg-slate-700"
            } disabled:opacity-50`}
          >
            <span
              className={`inline-block h-4 w-4 transform rounded-full bg-white transition ${
                status.kill_switch_enabled ? "translate-x-6" : "translate-x-1"
              }`}
            />
          </button>
        </div>
      </div>
    </section>
  );
}
