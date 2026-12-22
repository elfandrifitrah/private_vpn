import { useEffect, useState } from "react";
import {
  AlertTriangle,
  ArrowLeft,
  ArrowRight,
  Check,
  CheckCircle2,
  Clock,
  Copy,
  KeyRound,
  LifeBuoy,
  RefreshCw,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  X,
} from "lucide-react";
import type { DiagnosticsReport, SaveOracleUsConfigArgs } from "../types";

export const ONBOARDING_COMPLETED_KEY = "pvpn_onboarding_completed";

const BREW_OPENVPN_CMD = "brew install openvpn";
const INSTALL_DAEMON_CMD = "sudo bash scripts/install-daemon.sh";
const RECOVERY_CMD = "sudo bash scripts/pvpn-recover.sh";
const TOTAL_STEPS = 4;

interface OnboardingWizardProps {
  open: boolean;
  diagnostics: DiagnosticsReport | null;
  busy: boolean;
  onRunDiagnostics: () => Promise<void>;
  onSaveOracleConfig: (args: SaveOracleUsConfigArgs) => Promise<void>;
  onComplete: () => void;
}

interface CopyableCommandProps {
  label: string;
  command: string;
}

function CopyableCommand({ label, command }: CopyableCommandProps) {
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(command);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      // Clipboard may be unavailable in headless tests
    }
  };

  return (
    <div className="space-y-1">
      <div className="text-[11px] font-medium text-slate-400">{label}</div>
      <div className="flex items-center justify-between gap-2 rounded-lg border border-proton-border bg-proton-bg px-3 py-2 font-mono text-xs text-slate-200">
        <code className="overflow-x-auto">{command}</code>
        <button
          type="button"
          onClick={() => void handleCopy()}
          aria-label={`Copy ${label}`}
          className="inline-flex shrink-0 items-center gap-1 rounded border border-proton-border bg-proton-card px-2 py-1 text-[11px] font-sans text-slate-200 transition hover:border-proton-accent"
        >
          {copied ? (
            <Check className="h-3 w-3 text-emerald-400" />
          ) : (
            <Copy className="h-3 w-3" />
          )}
          {copied ? "Copied" : "Copy"}
        </button>
      </div>
    </div>
  );
}

export function OnboardingWizard({
  open,
  diagnostics,
  busy,
  onRunDiagnostics,
  onSaveOracleConfig,
  onComplete,
}: OnboardingWizardProps) {
  const [step, setStep] = useState<number>(1);
  const [checkingSystem, setCheckingSystem] = useState(false);
  const [diagError, setDiagError] = useState<string | null>(null);

  const [endpointIp, setEndpointIp] = useState("");
  const [port, setPort] = useState("443");
  const [serverPublicKey, setServerPublicKey] = useState("");
  const [clientPrivateKey, setClientPrivateKey] = useState("");
  const [savingOracle, setSavingOracle] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);
  const [savedNotice, setSavedNotice] = useState<string | null>(null);

  useEffect(() => {
    if (open) {
      setStep(1);
      setDiagError(null);
      setFormError(null);
      setSavedNotice(null);
    }
  }, [open]);

  if (!open) return null;

  const handleCheckSystem = async () => {
    setCheckingSystem(true);
    setDiagError(null);
    try {
      await onRunDiagnostics();
    } catch (err) {
      setDiagError(err instanceof Error ? err.message : String(err));
    } finally {
      setCheckingSystem(false);
    }
  };

  const handleSaveOracle = async (e: React.FormEvent) => {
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

    setSavingOracle(true);
    try {
      await onSaveOracleConfig({
        endpointIp: endpointIp.trim(),
        port: parsedPort,
        serverPublicKey: serverPublicKey.trim(),
        clientPrivateKey: clientPrivateKey.trim(),
      });
      setClientPrivateKey("");
      setSavedNotice(
        "Oracle US WireGuard config saved. Private key stored in macOS Keychain."
      );
    } catch (err) {
      setFormError(err instanceof Error ? err.message : String(err));
    } finally {
      setSavingOracle(false);
    }
  };

  const daemonPassed = diagnostics?.daemon_reachable === true;
  const openvpnPassed = diagnostics?.openvpn_installed === true;

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label="Private VPN Setup Wizard"
      data-testid="onboarding-wizard"
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-sm"
    >
      <div className="flex max-h-[90vh] w-full max-w-2xl flex-col overflow-hidden rounded-2xl border border-proton-border bg-proton-surface shadow-2xl">
        {/* Header */}
        <div className="flex items-center justify-between border-b border-proton-border px-5 py-4">
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-proton-accent/20 text-proton-accent">
              <Shield className="h-5 w-5" />
            </div>
            <div>
              <h2 className="text-base font-semibold text-white">Private VPN Setup</h2>
              <p className="text-xs text-slate-400" data-testid="onboarding-step-indicator">
                Step {step} of {TOTAL_STEPS}
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={onComplete}
            className="inline-flex items-center gap-1 rounded-lg border border-proton-border bg-proton-card px-3 py-1.5 text-xs font-medium text-slate-300 transition hover:border-proton-accent hover:text-white"
          >
            Skip
            <X className="h-3.5 w-3.5" />
          </button>
        </div>

        {/* Progress Bar */}
        <div className="grid grid-cols-4 gap-1.5 bg-proton-bg/60 px-5 py-2.5">
          {[1, 2, 3, 4].map((num) => (
            <div
              key={num}
              className={`h-1.5 rounded-full transition-colors ${
                num <= step ? "bg-proton-accent" : "bg-proton-border"
              }`}
            />
          ))}
        </div>

        {/* Body */}
        <div className="flex-1 overflow-y-auto px-5 py-4">
          {step === 1 && (
            <div className="space-y-4">
              <div>
                <h3 className="text-sm font-semibold text-white">
                  Welcome &amp; Trust Model
                </h3>
                <p className="mt-1 text-xs text-slate-400">
                  Private VPN combines your own self-hosted US anchor with live public relays and
                  vetted free backups. Every connection clearly displays its trust level.
                </p>
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div className="rounded-xl border border-emerald-500/40 bg-emerald-500/10 p-3.5">
                  <div className="flex items-center gap-2">
                    <ShieldCheck className="h-4 w-4 text-emerald-400" />
                    <span className="rounded-full bg-emerald-500/20 px-2 py-0.5 text-[10px] font-bold tracking-wider text-emerald-300">
                      PRIVATE ANCHOR
                    </span>
                  </div>
                  <h4 className="mt-2 text-xs font-semibold text-white">
                    Oracle Cloud Always Free US (WireGuard)
                  </h4>
                  <p className="mt-1 text-xs text-emerald-100/85">
                    Your own dedicated US WireGuard server paired with AdGuard Home DNS
                    ad/tracker blocking on <code className="font-mono">10.10.0.1</code>.
                    Trusted for daily browsing, logins, and sensitive traffic.
                  </p>
                </div>

                <div className="rounded-xl border border-amber-500/40 bg-amber-500/10 p-3.5">
                  <div className="flex items-center gap-2">
                    <AlertTriangle className="h-4 w-4 text-amber-400" />
                    <span className="rounded-full bg-amber-500/20 px-2 py-0.5 text-[10px] font-bold tracking-wider text-amber-300">
                      PUBLIC RELAY
                    </span>
                  </div>
                  <h4 className="mt-2 text-xs font-semibold text-white">
                    VPN Gate 8-Region OpenVPN Relays
                  </h4>
                  <p className="mt-1 text-xs text-amber-100/85">
                    Volunteer-operated OpenVPN nodes across 8 regions. Ideal for quick
                    geo-switching and bypassing blocks; avoid entering sensitive credentials on
                    untrusted relays.
                  </p>
                </div>
              </div>

              <div className="rounded-xl border border-proton-border bg-proton-card p-3.5">
                <div className="flex items-center gap-2 text-xs font-semibold text-white">
                  <LifeBuoy className="h-4 w-4 text-violet-300" />
                  Vetted Free Backup Apps
                </div>
                <p className="mt-1 text-xs text-slate-300">
                  When a region has no live public relays, open the{" "}
                  <span className="font-medium text-white">Backup Apps</span> drawer for vetted
                  $0/mo non-P2P fallbacks (Windscribe Free and PrivadoVPN Free).
                </p>
              </div>
            </div>
          )}

          {step === 2 && (
            <div className="space-y-4">
              <div>
                <h3 className="text-sm font-semibold text-white">
                  Daemon &amp; OpenVPN Setup
                </h3>
                <p className="mt-1 text-xs text-slate-400">
                  Install Homebrew OpenVPN for public relays and the privileged local{" "}
                  <code className="font-mono text-slate-300">pvpn-daemon</code> for tunnel and
                  Kill Switch management. You can continue even if you prefer to run these later.
                </p>
              </div>

              <div className="space-y-3">
                <CopyableCommand
                  label="1. Install OpenVPN via Homebrew"
                  command={BREW_OPENVPN_CMD}
                />
                <CopyableCommand
                  label="2. Install & start the privileged daemon"
                  command={INSTALL_DAEMON_CMD}
                />
              </div>

              <div className="rounded-xl border border-proton-border bg-proton-card p-3.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <div className="text-xs font-semibold text-white">System Readiness Check</div>
                    <div className="text-[11px] text-slate-400">
                      Runs live diagnostics against the local daemon and OpenVPN binary.
                    </div>
                  </div>
                  <button
                    type="button"
                    disabled={busy || checkingSystem}
                    onClick={() => void handleCheckSystem()}
                    className="inline-flex items-center gap-1.5 rounded-lg bg-proton-accent px-3 py-1.5 text-xs font-medium text-white transition hover:bg-proton-accentHover disabled:opacity-50"
                  >
                    <RefreshCw
                      className={`h-3.5 w-3.5 ${checkingSystem ? "animate-spin" : ""}`}
                    />
                    Check System
                  </button>
                </div>

                <div className="mt-3 grid grid-cols-1 gap-2 sm:grid-cols-2">
                  <div
                    data-testid="diag-daemon-status"
                    className="flex items-center justify-between rounded-lg border border-proton-border bg-proton-bg px-3 py-2.5 text-xs"
                  >
                    <span className="text-slate-300">Daemon Reachable</span>
                    {daemonPassed ? (
                      <span className="inline-flex items-center gap-1 rounded-full bg-emerald-500/20 px-2 py-0.5 text-[11px] font-semibold text-emerald-300">
                        <CheckCircle2 className="h-3 w-3" />
                        Pass
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1 rounded-full bg-amber-500/20 px-2 py-0.5 text-[11px] font-semibold text-amber-300">
                        <Clock className="h-3 w-3" />
                        Pending
                      </span>
                    )}
                  </div>

                  <div
                    data-testid="diag-openvpn-status"
                    className="flex items-center justify-between rounded-lg border border-proton-border bg-proton-bg px-3 py-2.5 text-xs"
                  >
                    <span className="text-slate-300">OpenVPN Installed</span>
                    {openvpnPassed ? (
                      <span className="inline-flex items-center gap-1 rounded-full bg-emerald-500/20 px-2 py-0.5 text-[11px] font-semibold text-emerald-300">
                        <CheckCircle2 className="h-3 w-3" />
                        Pass
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1 rounded-full bg-amber-500/20 px-2 py-0.5 text-[11px] font-semibold text-amber-300">
                        <Clock className="h-3 w-3" />
                        Pending
                      </span>
                    )}
                  </div>
                </div>

                {diagError && (
                  <div className="mt-2.5 rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">
                    {diagError}
                  </div>
                )}
              </div>
            </div>
          )}

          {step === 3 && (
            <div className="space-y-4">
              <div className="flex flex-wrap items-start justify-between gap-2">
                <div>
                  <div className="flex items-center gap-2">
                    <KeyRound className="h-4 w-4 text-emerald-400" />
                    <h3 className="text-sm font-semibold text-white">
                      Private US Anchor (Optional)
                    </h3>
                  </div>
                  <p className="mt-1 text-xs text-slate-400">
                    Provision your Oracle Cloud Always Free US WireGuard server by following{" "}
                    <code className="rounded bg-proton-bg px-1.5 py-0.5 font-mono text-[11px] text-emerald-300">
                      infra/oracle-us/setup-oracle-us.md
                    </code>
                    , then enter your credentials below. Your client private key is saved straight
                    to macOS Keychain.
                  </p>
                </div>
              </div>

              <form onSubmit={handleSaveOracle} className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <label className="block text-xs">
                  <span className="text-slate-300">Endpoint IP</span>
                  <input
                    type="text"
                    value={endpointIp}
                    onChange={(e) => setEndpointIp(e.target.value)}
                    placeholder="129.146.x.x"
                    className="mt-1 w-full rounded-lg border border-proton-border bg-proton-bg px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-600 focus:border-proton-accent focus:outline-none"
                  />
                </label>

                <label className="block text-xs">
                  <span className="text-slate-300">UDP Port</span>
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
                  <span className="text-slate-300">Server Public Key</span>
                  <input
                    type="text"
                    value={serverPublicKey}
                    onChange={(e) => setServerPublicKey(e.target.value)}
                    placeholder="Base64 WireGuard server public key"
                    className="mt-1 w-full rounded-lg border border-proton-border bg-proton-bg px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-600 focus:border-proton-accent focus:outline-none"
                  />
                </label>

                <label className="block text-xs sm:col-span-2">
                  <span className="text-slate-300">Client Private Key (macOS Keychain)</span>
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

                <div className="flex flex-wrap items-center gap-2 sm:col-span-2">
                  <button
                    type="submit"
                    disabled={busy || savingOracle}
                    className="rounded-lg bg-emerald-600 px-4 py-2 text-xs font-semibold text-white transition hover:bg-emerald-500 disabled:opacity-50"
                  >
                    Save to Keychain
                  </button>
                  <button
                    type="button"
                    onClick={() => setStep(4)}
                    className="rounded-lg border border-proton-border bg-proton-card px-3 py-2 text-xs font-medium text-slate-300 transition hover:border-proton-accent hover:text-white"
                  >
                    Skip for now (use Public Relays)
                  </button>
                </div>
              </form>
            </div>
          )}

          {step === 4 && (
            <div className="space-y-4">
              <div>
                <div className="flex items-center gap-2">
                  <ShieldAlert className="h-4 w-4 text-amber-400" />
                  <h3 className="text-sm font-semibold text-white">
                    Kill Switch &amp; Emergency Recovery
                  </h3>
                </div>
                <p className="mt-1 text-xs text-slate-400">
                  Private VPN protects your Mac with a kernel-level macOS{" "}
                  <code className="font-mono text-slate-300">pf</code> firewall anchor and strict
                  DNS/IPv6 leak guards.
                </p>
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div className="rounded-xl border border-proton-border bg-proton-card p-3.5">
                  <div className="text-xs font-semibold text-white">macOS pf Kill Switch</div>
                  <p className="mt-1 text-xs text-slate-300">
                    When enabled, the <code className="font-mono">com.privatevpn.killswitch</code>{" "}
                    anchor blocks all non-tunnel traffic so your real IP is never exposed if the
                    VPN drops.
                  </p>
                </div>

                <div className="rounded-xl border border-proton-border bg-proton-card p-3.5">
                  <div className="text-xs font-semibold text-white">
                    DNS &amp; IPv6 Leak Protection
                  </div>
                  <p className="mt-1 text-xs text-slate-300">
                    Routes DNS exclusively through <code className="font-mono">10.10.0.1</code>{" "}
                    (Private Anchor) or clean resolvers (Public Relay) while blocking unencrypted
                    IPv6 leaks.
                  </p>
                </div>
              </div>

              <div className="rounded-xl border border-amber-500/30 bg-amber-500/10 p-3.5 space-y-2.5">
                <div className="flex items-center gap-2 text-xs font-semibold text-amber-200">
                  <Terminal className="h-4 w-4 text-amber-400" />
                  Emergency Network Reset
                </div>
                <p className="text-xs text-amber-100/85">
                  If the daemon exits unexpectedly while Kill Switch is enabled and your internet
                  stays blocked, run this standalone recovery command in Terminal:
                </p>
                <CopyableCommand label="Emergency Recovery Command" command={RECOVERY_CMD} />
              </div>
            </div>
          )}
        </div>

        {/* Footer Navigation */}
        <div className="flex items-center justify-between border-t border-proton-border bg-proton-bg/60 px-5 py-3.5">
          <button
            type="button"
            disabled={step === 1}
            onClick={() => setStep((s) => Math.max(1, s - 1))}
            className="inline-flex items-center gap-1.5 rounded-lg border border-proton-border bg-proton-card px-3.5 py-2 text-xs font-medium text-slate-200 transition hover:border-proton-accent disabled:cursor-not-allowed disabled:opacity-40"
          >
            <ArrowLeft className="h-3.5 w-3.5" />
            Back
          </button>

          {step < TOTAL_STEPS ? (
            <button
              type="button"
              onClick={() => setStep((s) => Math.min(TOTAL_STEPS, s + 1))}
              className="inline-flex items-center gap-1.5 rounded-lg bg-proton-accent px-4 py-2 text-xs font-semibold text-white transition hover:bg-proton-accentHover"
            >
              Next
              <ArrowRight className="h-3.5 w-3.5" />
            </button>
          ) : (
            <button
              type="button"
              onClick={onComplete}
              className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-4 py-2 text-xs font-semibold text-white transition hover:bg-emerald-500"
            >
              <Check className="h-3.5 w-3.5" />
              Finish Setup
            </button>
          )}
        </div>
      </div>
    </div>
  );
}
