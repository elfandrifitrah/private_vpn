import { useState } from "react";
import {
  ChevronDown,
  ChevronRight,
  ExternalLink,
  ShieldAlert,
  ShieldCheck,
  Zap,
} from "lucide-react";
import {
  ALL_REGIONS,
  REGION_LABELS,
  type Region,
  type RegionCatalogPayload,
  type RelayNode,
} from "../types";

interface RegionListProps {
  catalog: RegionCatalogPayload | null;
  activeNodeId: string | null;
  busy: boolean;
  onConnectPrivateUs: () => void;
  onConnectRegionFastest: (region: Region) => void;
  onConnectRelay: (relayId: string) => void;
  onOpenBackupDrawer: () => void;
}

function formatMbps(bps: number): string {
  return `${(bps / 1_000_000).toFixed(1)} Mbps`;
}

function formatRelayUptime(ms: number): string {
  const hours = Math.floor(ms / 3_600_000);
  if (hours >= 24) return `${Math.floor(hours / 24)}d ${hours % 24}h`;
  return `${hours}h`;
}

export function RegionList({
  catalog,
  activeNodeId,
  busy,
  onConnectPrivateUs,
  onConnectRegionFastest,
  onConnectRelay,
  onOpenBackupDrawer,
}: RegionListProps) {
  const [expanded, setExpanded] = useState<Record<Region, boolean>>({
    Usa: true,
    NorthAmerica: false,
    Europe: false,
    MiddleEast: false,
    Latam: false,
    AsiaPacific: false,
    Australia: false,
    NewZealand: false,
  });

  const relaysByRegion = new Map<Region, RelayNode[]>();
  for (const r of ALL_REGIONS) {
    relaysByRegion.set(r, []);
  }
  if (catalog) {
    for (const group of catalog.regions) {
      relaysByRegion.set(group.region, group.relays);
    }
  }

  const toggleRegion = (region: Region) => {
    setExpanded((prev) => ({ ...prev, [region]: !prev[region] }));
  };

  return (
    <section className="space-y-2">
      <div className="flex items-center justify-between px-1">
        <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
          Regions (8)
        </h2>
        <span className="text-xs text-slate-500">
          USA pins Private Oracle Anchor first · Other regions use live VPN Gate relays
        </span>
      </div>

      <div className="space-y-2">
        {ALL_REGIONS.map((region) => {
          const label = REGION_LABELS[region];
          const relays = relaysByRegion.get(region) ?? [];
          const isOpen = expanded[region];
          const isUsa = region === "Usa";
          const oracleConfigured = catalog?.oracle_us_configured ?? false;
          const totalCount = relays.length + (isUsa && oracleConfigured ? 1 : 0);
          const canFastest = totalCount > 0;

          return (
            <div
              key={region}
              className="overflow-hidden rounded-xl border border-proton-border bg-proton-surface"
            >
              <div className="flex items-center justify-between gap-2 px-3.5 py-2.5">
                <button
                  type="button"
                  onClick={() => toggleRegion(region)}
                  aria-expanded={isOpen}
                  className="flex flex-1 items-center gap-2.5 text-left"
                >
                  {isOpen ? (
                    <ChevronDown className="h-4 w-4 text-slate-400" />
                  ) : (
                    <ChevronRight className="h-4 w-4 text-slate-400" />
                  )}
                  <h3 className="text-sm font-semibold text-slate-100">{label}</h3>
                  <span className="rounded-full bg-proton-card px-2 py-0.5 text-[11px] text-slate-400">
                    {totalCount === 0
                      ? "0 relays"
                      : `${totalCount} ${totalCount === 1 ? "node" : "nodes"}`}
                  </span>
                  {isUsa && (
                    <span className="inline-flex items-center gap-1 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wider text-emerald-300">
                      <ShieldCheck className="h-3 w-3" />
                      Private Anchor
                    </span>
                  )}
                </button>

                <button
                  type="button"
                  disabled={busy || !canFastest}
                  onClick={() => onConnectRegionFastest(region)}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-proton-border bg-proton-card px-3 py-1.5 text-xs font-medium text-slate-100 transition hover:border-proton-accent hover:bg-proton-accent/20 disabled:cursor-not-allowed disabled:opacity-40"
                >
                  <Zap className="h-3.5 w-3.5 text-proton-accent" />
                  Fastest
                </button>
              </div>

              {isOpen && (
                <div className="border-t border-proton-border bg-proton-bg/50 px-3.5 py-3">
                  {isUsa && (
                    <div className="mb-3 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-3 py-2.5">
                      <div>
                        <div className="flex items-center gap-2">
                          <span className="text-sm font-semibold text-white">
                            Oracle US Private Anchor (WireGuard)
                          </span>
                          <span className="rounded-full border border-emerald-500/40 bg-emerald-500/20 px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wider text-emerald-300">
                            PRIVATE ANCHOR
                          </span>
                        </div>
                        <p className="mt-0.5 text-xs text-slate-300">
                          Dedicated Oracle Always Free US West VM · UDP 443 · AdGuard Home DNS
                          blocking (`10.10.0.1`)
                        </p>
                      </div>
                      <button
                        type="button"
                        disabled={busy || !oracleConfigured}
                        onClick={onConnectPrivateUs}
                        className="rounded-lg bg-emerald-600 px-3 py-1.5 text-xs font-medium text-white transition hover:bg-emerald-500 disabled:opacity-40"
                      >
                        {activeNodeId === "oracle-us-anchor"
                          ? "Connected"
                          : oracleConfigured
                            ? "Connect Private US"
                            : "Configure in Settings"}
                      </button>
                    </div>
                  )}

                  {relays.length === 0 ? (
                    <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-proton-border/80 bg-proton-card/40 px-3 py-2.5 text-xs text-slate-300">
                      <span>
                        No live public relays available in {label} right now. Volunteer relays vary
                        by hour.
                      </span>
                      <button
                        type="button"
                        onClick={onOpenBackupDrawer}
                        className="inline-flex items-center gap-1 rounded-md border border-proton-accent/50 bg-proton-accent/15 px-2.5 py-1 text-xs font-medium text-violet-200 transition hover:bg-proton-accent/30"
                      >
                        <ExternalLink className="h-3 w-3" />
                        Open Backup Free Apps
                      </button>
                    </div>
                  ) : (
                    <div className="overflow-x-auto">
                      <table className="w-full text-left text-xs">
                        <thead>
                          <tr className="border-b border-proton-border text-[11px] uppercase tracking-wider text-slate-400">
                            <th className="pb-2 pr-3">Country / Relay</th>
                            <th className="pb-2 pr-3">Ping</th>
                            <th className="pb-2 pr-3">Speed</th>
                            <th className="pb-2 pr-3">Sessions</th>
                            <th className="pb-2 pr-3">Uptime</th>
                            <th className="pb-2 pr-3">Log Policy</th>
                            <th className="pb-2 text-right">Action</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-proton-border/60">
                          {relays.map((relay) => {
                            const ping = relay.measured_ping_ms ?? relay.reported_ping_ms;
                            const isActive = activeNodeId === relay.id;
                            return (
                              <tr key={relay.id} className="hover:bg-proton-card/40">
                                <td className="py-2 pr-3">
                                  <div className="flex items-center gap-1.5 font-medium text-slate-100">
                                    <span>
                                      {relay.country_long} ({relay.country_short})
                                    </span>
                                    <span className="inline-flex items-center gap-0.5 rounded border border-amber-500/30 bg-amber-500/10 px-1.5 py-0.5 text-[10px] font-medium text-amber-300">
                                      <ShieldAlert className="h-2.5 w-2.5" />
                                      Public
                                    </span>
                                  </div>
                                  <div className="font-mono text-[11px] text-slate-400">
                                    {relay.ip}:{relay.port} ({relay.proto.toUpperCase()}) ·{" "}
                                    {relay.operator}
                                  </div>
                                </td>
                                <td className="py-2 pr-3 font-mono text-slate-200">
                                  {ping !== null ? `${ping} ms` : "—"}
                                </td>
                                <td className="py-2 pr-3 font-mono text-slate-200">
                                  {formatMbps(relay.speed_bps)}
                                </td>
                                <td className="py-2 pr-3 text-slate-300">{relay.sessions}</td>
                                <td className="py-2 pr-3 text-slate-300">
                                  {formatRelayUptime(relay.uptime_ms)}
                                </td>
                                <td className="py-2 pr-3 text-slate-400">
                                  {relay.log_type || "unknown"}
                                </td>
                                <td className="py-2 text-right">
                                  <button
                                    type="button"
                                    disabled={busy || isActive}
                                    onClick={() => onConnectRelay(relay.id)}
                                    className="rounded-md border border-proton-border bg-proton-card px-2.5 py-1 text-xs font-medium text-slate-100 transition hover:border-proton-accent hover:bg-proton-accent/25 disabled:opacity-40"
                                  >
                                    {isActive ? "Active" : "Connect"}
                                  </button>
                                </td>
                              </tr>
                            );
                          })}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>
              )}
            </div>
          );
        })}
      </div>
    </section>
  );
}
