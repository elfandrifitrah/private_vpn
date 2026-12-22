import { ExternalLink, ShieldCheck, X } from "lucide-react";
import {
  DEFAULT_BACKUP_PROVIDERS,
  REGION_LABELS,
  type BackupProviderInfo,
} from "../types";

interface BackupAppsDrawerProps {
  open: boolean;
  providers: BackupProviderInfo[];
  onClose: () => void;
}

export function BackupAppsDrawer({ open, providers, onClose }: BackupAppsDrawerProps) {
  if (!open) return null;

  const list = providers.length > 0 ? providers : DEFAULT_BACKUP_PROVIDERS;

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label="Backup Free Apps"
      className="fixed inset-0 z-50 flex justify-end bg-black/60 backdrop-blur-sm"
    >
      <div className="flex h-full w-full max-w-md flex-col border-l border-proton-border bg-proton-surface shadow-2xl">
        <div className="flex items-center justify-between border-b border-proton-border px-4 py-3.5">
          <div>
            <h2 className="text-base font-semibold text-white">Backup Free Apps</h2>
            <p className="text-xs text-slate-400">
              Vetted $0/mo fallbacks when volunteer relays are slow or empty
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close Backup Free Apps"
            className="rounded-lg p-1.5 text-slate-400 transition hover:bg-proton-card hover:text-white"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="flex-1 space-y-3 overflow-y-auto p-4">
          {list.map((provider) => (
            <article
              key={provider.name}
              className="rounded-xl border border-proton-border bg-proton-card p-3.5"
            >
              <div className="flex items-start justify-between gap-2">
                <div>
                  <h3 className="text-sm font-semibold text-white">{provider.name}</h3>
                  <span className="mt-0.5 inline-block rounded-full bg-proton-accent/20 px-2 py-0.5 text-[11px] font-medium text-violet-200">
                    {provider.monthly_quota}
                  </span>
                </div>
                <a
                  href={provider.url}
                  target="_blank"
                  rel="noreferrer"
                  className="inline-flex items-center gap-1 text-xs text-violet-300 hover:text-violet-200"
                >
                  Website
                  <ExternalLink className="h-3 w-3" />
                </a>
              </div>

              <p className="mt-2 text-xs text-slate-300">{provider.notes}</p>

              <div className="mt-3 space-y-1.5">
                <div className="text-[11px] font-medium uppercase tracking-wider text-slate-400">
                  Free Locations
                </div>
                <div className="flex flex-wrap gap-1">
                  {provider.countries.map((code) => (
                    <span
                      key={code}
                      className="rounded bg-proton-bg px-1.5 py-0.5 font-mono text-[11px] text-slate-200"
                    >
                      {code}
                    </span>
                  ))}
                </div>
              </div>

              <div className="mt-2.5 flex flex-wrap gap-1.5">
                {provider.covered_regions.map((region) => (
                  <span
                    key={region}
                    className="rounded-full border border-proton-border px-2 py-0.5 text-[10px] text-slate-400"
                  >
                    {REGION_LABELS[region]}
                  </span>
                ))}
              </div>
            </article>
          ))}

          <div className="rounded-xl border border-emerald-500/30 bg-emerald-500/10 p-3 text-xs text-emerald-200">
            <div className="flex items-center gap-1.5 font-semibold">
              <ShieldCheck className="h-4 w-4" />
              Safety Policy
            </div>
            <p className="mt-1 text-emerald-100/90">
              P2P residential-proxy VPNs (such as Urban VPN) are excluded so your Mac is never used
              as an exit node for strangers.
            </p>
          </div>
        </div>
      </div>
    </div>
  );
}
