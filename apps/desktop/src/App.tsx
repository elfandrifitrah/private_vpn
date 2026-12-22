import { useCallback, useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import {
  AlertTriangle,
  LifeBuoy,
  RefreshCw,
  Settings,
  Shield,
} from "lucide-react";
import { BackupAppsDrawer } from "./components/BackupAppsDrawer";
import {
  ONBOARDING_COMPLETED_KEY,
  OnboardingWizard,
} from "./components/OnboardingWizard";
import { RegionList } from "./components/RegionList";
import { SettingsPanel } from "./components/SettingsPanel";
import { StatusCard } from "./components/StatusCard";
import {
  PVPN_STATE_EVENT,
  type ConnectionSnapshot,
  type DiagnosticsReport,
  type Region,
  type RegionCatalogPayload,
  type SaveOracleUsConfigArgs,
} from "./types";

const INITIAL_STATUS: ConnectionSnapshot = {
  state: "Disconnected",
  kill_switch_enabled: false,
  active_node: null,
  exit_ip: null,
  dns_servers: [],
  stats: {
    rx_bps: 0,
    tx_bps: 0,
    rx_bytes: 0,
    tx_bytes: 0,
    uptime_secs: 0,
    last_handshake_unix: null,
  },
  error_message: null,
  daemon_connected: true,
  oracle_us_configured: false,
};

function formatCacheTimestamp(unixSeconds: number): string {
  const date = new Date(unixSeconds * 1000);
  if (Number.isNaN(date.getTime())) return "unknown time";
  return date.toLocaleString("en-GB", {
    timeZone: "Asia/Jakarta",
    year: "numeric",
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    hour12: false,
  }) + " WIB";
}

function isDaemonUnavailableError(err: unknown): boolean {
  const msg = err instanceof Error ? err.message : String(err);
  return /daemon\s*unavailable|daemon_unavailable|enoent.*daemon\.sock/i.test(msg);
}

function isOnboardingCompleted(): boolean {
  try {
    return window.localStorage.getItem(ONBOARDING_COMPLETED_KEY) === "true";
  } catch {
    return false;
  }
}

export default function App() {
  const [status, setStatus] = useState<ConnectionSnapshot>(INITIAL_STATUS);
  const [catalog, setCatalog] = useState<RegionCatalogPayload | null>(null);
  const [diagnostics, setDiagnostics] = useState<DiagnosticsReport | null>(null);
  const [activeTab, setActiveTab] = useState<"vpn" | "settings">("vpn");
  const [backupOpen, setBackupOpen] = useState(false);
  const [onboardingOpen, setOnboardingOpen] = useState<boolean>(() => !isOnboardingCompleted());
  const [busy, setBusy] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [rxHistory, setRxHistory] = useState<number[]>([0]);
  const [txHistory, setTxHistory] = useState<number[]>([0]);

  const applyStatus = useCallback((next: ConnectionSnapshot | null) => {
    if (!next) return;
    setStatus(next);
    setRxHistory((prev) => [...prev.slice(-19), next.stats.rx_bps]);
    setTxHistory((prev) => [...prev.slice(-19), next.stats.tx_bps]);
  }, []);

  useEffect(() => {
    let mounted = true;
    let unlisten: (() => void) | undefined;

    async function loadInitial() {
      const [statusResult, catalogResult] = await Promise.allSettled([
        invoke<ConnectionSnapshot>("get_status"),
        invoke<RegionCatalogPayload>("list_regions"),
      ]);
      if (!mounted) return;

      if (catalogResult.status === "fulfilled" && catalogResult.value) {
        setCatalog(catalogResult.value);
      }

      if (statusResult.status === "fulfilled") {
        applyStatus(statusResult.value);
      } else {
        const err = statusResult.reason;
        setStatus((prev) => ({
          ...prev,
          daemon_connected: isDaemonUnavailableError(err) ? false : false,
          error_message: err instanceof Error ? err.message : String(err),
        }));
      }
    }

    void loadInitial();

    void listen<ConnectionSnapshot>(PVPN_STATE_EVENT, (event) => {
      if (mounted) applyStatus(event.payload);
    }).then((fn) => {
      if (mounted) {
        unlisten = fn;
      } else {
        fn();
      }
    });

    return () => {
      mounted = false;
      if (unlisten) unlisten();
    };
  }, [applyStatus]);

  const handleConnectPrivateUs = async () => {
    setBusy(true);
    try {
      const next = await invoke<ConnectionSnapshot>("connect_private_us", {
        killSwitch: status.kill_switch_enabled,
      });
      applyStatus(next);
    } finally {
      setBusy(false);
    }
  };

  const handleConnectRegionFastest = async (region: Region) => {
    setBusy(true);
    try {
      const next = await invoke<ConnectionSnapshot>("connect_region_fastest", {
        region,
        killSwitch: status.kill_switch_enabled,
      });
      applyStatus(next);
    } finally {
      setBusy(false);
    }
  };

  const handleConnectRelay = async (relayId: string) => {
    setBusy(true);
    try {
      const next = await invoke<ConnectionSnapshot>("connect_relay", {
        relayId,
        killSwitch: status.kill_switch_enabled,
      });
      applyStatus(next);
    } finally {
      setBusy(false);
    }
  };

  const handleDisconnect = async () => {
    setBusy(true);
    try {
      const next = await invoke<ConnectionSnapshot>("disconnect");
      applyStatus(next);
    } finally {
      setBusy(false);
    }
  };

  const handleToggleKillSwitch = async (enabled: boolean) => {
    setBusy(true);
    try {
      const next = await invoke<ConnectionSnapshot>("set_kill_switch", { enabled });
      applyStatus(next);
    } catch (err) {
      setStatus((prev) => ({
        ...prev,
        daemon_connected: isDaemonUnavailableError(err) ? false : prev.daemon_connected,
        error_message: err instanceof Error ? err.message : String(err),
      }));
    } finally {
      setBusy(false);
    }
  };

  const handleRefreshRelays = async () => {
    setRefreshing(true);
    try {
      const updated = await invoke<RegionCatalogPayload>("refresh_relays", {
        probeLatency: true,
      });
      if (updated) setCatalog(updated);
    } finally {
      setRefreshing(false);
    }
  };

  const handleRefreshViaPrivateUs = async () => {
    setRefreshing(true);
    setBusy(true);
    try {
      if (
        !(status.state === "Connected" && status.active_node?.trust === "PrivateAnchor")
      ) {
        const connected = await invoke<ConnectionSnapshot>("connect_private_us", {
          killSwitch: status.kill_switch_enabled,
        });
        applyStatus(connected);
      }
      const updated = await invoke<RegionCatalogPayload>("refresh_relays", {
        probeLatency: true,
      });
      if (updated) setCatalog(updated);
    } finally {
      setRefreshing(false);
      setBusy(false);
    }
  };

  const handleSaveOracleConfig = async (args: SaveOracleUsConfigArgs) => {
    setBusy(true);
    try {
      await invoke<void>("save_oracle_us_config", { ...args });
      const [refreshedStatus, refreshedCatalog] = await Promise.all([
        invoke<ConnectionSnapshot>("get_status"),
        invoke<RegionCatalogPayload>("list_regions"),
      ]);
      applyStatus(refreshedStatus);
      if (refreshedCatalog) setCatalog(refreshedCatalog);
    } finally {
      setBusy(false);
    }
  };

  const handleRunDiagnostics = async () => {
    setBusy(true);
    try {
      const report = await invoke<DiagnosticsReport>("run_diagnostics");
      if (report) setDiagnostics(report);
    } finally {
      setBusy(false);
    }
  };

  const handleCompleteOnboarding = () => {
    try {
      window.localStorage.setItem(ONBOARDING_COMPLETED_KEY, "true");
    } catch {
      // Ignore storage failures in restricted environments
    }
    setOnboardingOpen(false);
  };

  return (
    <div className="min-h-screen bg-proton-bg text-slate-100">
      <header className="sticky top-0 z-30 border-b border-proton-border bg-proton-bg/95 backdrop-blur">
        <div className="mx-auto flex max-w-4xl items-center justify-between gap-3 px-4 py-3">
          <div className="flex items-center gap-2.5">
            <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-proton-accent/20 text-proton-accent">
              <Shield className="h-4 w-4" />
            </div>
            <div>
              <h1 className="text-sm font-semibold tracking-tight text-white">Private VPN</h1>
              <p className="text-[11px] text-slate-400">
                Oracle US Anchor + 8-Region Live Relay Switcher
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2">
            <nav className="flex rounded-lg border border-proton-border bg-proton-surface p-0.5 text-xs">
              <button
                type="button"
                onClick={() => setActiveTab("vpn")}
                className={`rounded-md px-3 py-1 font-medium transition ${
                  activeTab === "vpn"
                    ? "bg-proton-accent text-white"
                    : "text-slate-400 hover:text-slate-100"
                }`}
              >
                VPN
              </button>
              <button
                type="button"
                onClick={() => setActiveTab("settings")}
                className={`inline-flex items-center gap-1 rounded-md px-3 py-1 font-medium transition ${
                  activeTab === "settings"
                    ? "bg-proton-accent text-white"
                    : "text-slate-400 hover:text-slate-100"
                }`}
              >
                <Settings className="h-3.5 w-3.5" />
                Settings
              </button>
            </nav>

            <button
              type="button"
              disabled={refreshing}
              onClick={() => void handleRefreshRelays()}
              className="inline-flex items-center gap-1.5 rounded-lg border border-proton-border bg-proton-surface px-2.5 py-1.5 text-xs text-slate-200 transition hover:border-proton-accent disabled:opacity-50"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${refreshing ? "animate-spin" : ""}`} />
              Refresh
            </button>

            <button
              type="button"
              onClick={() => setBackupOpen(true)}
              className="inline-flex items-center gap-1.5 rounded-lg border border-proton-border bg-proton-surface px-2.5 py-1.5 text-xs text-slate-200 transition hover:border-proton-accent"
            >
              <LifeBuoy className="h-3.5 w-3.5 text-violet-300" />
              Backup Apps
            </button>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-4xl space-y-4 px-4 py-4">
        {catalog?.from_cache && (
          <div
            data-testid="stale-cache-banner"
            className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-amber-500/40 bg-amber-500/10 px-4 py-3 text-xs text-amber-100"
          >
            <div className="flex items-start gap-2.5">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
              <div>
                <div className="font-semibold text-amber-200">
                  Using cached relay list (vpngate.net unreachable)
                </div>
                <div className="text-amber-100/80">
                  Last updated: {formatCacheTimestamp(catalog.fetched_at_unix)}
                </div>
              </div>
            </div>
            <button
              type="button"
              disabled={busy || refreshing}
              onClick={() => void handleRefreshViaPrivateUs()}
              className="rounded-lg bg-amber-500 px-3 py-1.5 text-xs font-semibold text-slate-950 transition hover:bg-amber-400 disabled:opacity-50"
            >
              Refresh via Private US Anchor
            </button>
          </div>
        )}

        <StatusCard
          status={status}
          rxHistory={rxHistory}
          txHistory={txHistory}
          busy={busy}
          onQuickConnect={() => void handleConnectPrivateUs()}
          onDisconnect={() => void handleDisconnect()}
          onToggleKillSwitch={(enabled) => void handleToggleKillSwitch(enabled)}
        />

        {activeTab === "vpn" ? (
          <RegionList
            catalog={catalog}
            activeNodeId={status.active_node?.id ?? null}
            busy={busy}
            onConnectPrivateUs={() => void handleConnectPrivateUs()}
            onConnectRegionFastest={(region) => void handleConnectRegionFastest(region)}
            onConnectRelay={(relayId) => void handleConnectRelay(relayId)}
            onOpenBackupDrawer={() => setBackupOpen(true)}
          />
        ) : (
          <SettingsPanel
            status={status}
            diagnostics={diagnostics}
            busy={busy}
            onSaveOracleConfig={handleSaveOracleConfig}
            onRunDiagnostics={handleRunDiagnostics}
            onOpenOnboarding={() => setOnboardingOpen(true)}
          />
        )}
      </main>

      <BackupAppsDrawer
        open={backupOpen}
        providers={catalog?.backup_providers ?? []}
        onClose={() => setBackupOpen(false)}
      />

      <OnboardingWizard
        open={onboardingOpen}
        diagnostics={diagnostics}
        busy={busy}
        onRunDiagnostics={handleRunDiagnostics}
        onSaveOracleConfig={handleSaveOracleConfig}
        onComplete={handleCompleteOnboarding}
      />
    </div>
  );
}
