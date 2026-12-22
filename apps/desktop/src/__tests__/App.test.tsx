import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import App from "../App";
import type { ConnectionSnapshot, RegionCatalogPayload } from "../types";

const invokeMock = vi.fn();
const listenMock = vi.fn();

vi.mock("@tauri-apps/api/core", () => ({
  invoke: (...args: unknown[]) => invokeMock(...args),
}));

vi.mock("@tauri-apps/api/event", () => ({
  listen: (...args: unknown[]) => listenMock(...args),
}));

function makeStatus(overrides: Partial<ConnectionSnapshot> = {}): ConnectionSnapshot {
  return {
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
    oracle_us_configured: true,
    ...overrides,
  };
}

function makeCatalog(overrides: Partial<RegionCatalogPayload> = {}): RegionCatalogPayload {
  return {
    fetched_at_unix: 1766390400, // 2025-12-22 08:00:00 UTC
    from_cache: false,
    oracle_us_configured: true,
    regions: [
      {
        region: "Usa",
        relays: [
          {
            id: "us-relay-1",
            host_name: "vpn-us-1",
            ip: "198.51.100.10",
            port: 1195,
            proto: "Tcp",
            region: "Usa",
            country_short: "US",
            country_long: "United States",
            score: 500000,
            reported_ping_ms: 185,
            measured_ping_ms: 192,
            speed_bps: 45_000_000,
            sessions: 42,
            uptime_ms: 3600_000,
            log_type: "2weeks",
            operator: "US Volunteer",
            trust: "PublicRelay",
          },
        ],
      },
      {
        region: "NorthAmerica",
        relays: [
          {
            id: "ca-relay-1",
            host_name: "vpn-ca-1",
            ip: "198.51.100.20",
            port: 1195,
            proto: "Tcp",
            region: "NorthAmerica",
            country_short: "CA",
            country_long: "Canada",
            score: 400000,
            reported_ping_ms: 210,
            measured_ping_ms: 215,
            speed_bps: 35_000_000,
            sessions: 18,
            uptime_ms: 7200_000,
            log_type: "2weeks",
            operator: "CA Volunteer",
            trust: "PublicRelay",
          },
        ],
      },
      {
        region: "Europe",
        relays: [
          {
            id: "de-relay-1",
            host_name: "vpn-de-1",
            ip: "198.51.100.30",
            port: 1195,
            proto: "Tcp",
            region: "Europe",
            country_short: "DE",
            country_long: "Germany",
            score: 420000,
            reported_ping_ms: 165,
            measured_ping_ms: 170,
            speed_bps: 60_000_000,
            sessions: 31,
            uptime_ms: 5400_000,
            log_type: "2weeks",
            operator: "DE Volunteer",
            trust: "PublicRelay",
          },
        ],
      },
      { region: "MiddleEast", relays: [] },
      {
        region: "Latam",
        relays: [
          {
            id: "br-relay-1",
            host_name: "vpn-br-1",
            ip: "198.51.100.40",
            port: 1195,
            proto: "Tcp",
            region: "Latam",
            country_short: "BR",
            country_long: "Brazil",
            score: 300000,
            reported_ping_ms: 280,
            measured_ping_ms: 295,
            speed_bps: 25_000_000,
            sessions: 12,
            uptime_ms: 1800_000,
            log_type: "2weeks",
            operator: "BR Volunteer",
            trust: "PublicRelay",
          },
        ],
      },
      {
        region: "AsiaPacific",
        relays: [
          {
            id: "jp-relay-1",
            host_name: "vpn-jp-1",
            ip: "203.0.113.55",
            port: 1195,
            proto: "Tcp",
            region: "AsiaPacific",
            country_short: "JP",
            country_long: "Japan",
            score: 800000,
            reported_ping_ms: 78,
            measured_ping_ms: 82,
            speed_bps: 120_000_000,
            sessions: 90,
            uptime_ms: 14400_000,
            log_type: "2weeks",
            operator: "JP University",
            trust: "PublicRelay",
          },
        ],
      },
      {
        region: "Australia",
        relays: [
          {
            id: "au-relay-1",
            host_name: "vpn-au-1",
            ip: "203.0.113.70",
            port: 1195,
            proto: "Tcp",
            region: "Australia",
            country_short: "AU",
            country_long: "Australia",
            score: 350000,
            reported_ping_ms: 115,
            measured_ping_ms: 121,
            speed_bps: 40_000_000,
            sessions: 20,
            uptime_ms: 3600_000,
            log_type: "2weeks",
            operator: "AU Volunteer",
            trust: "PublicRelay",
          },
        ],
      },
      { region: "NewZealand", relays: [] },
    ],
    backup_providers: [
      {
        name: "Windscribe Free",
        monthly_quota: "10 GB/mo",
        countries: ["US", "CA", "UK", "FR", "DE", "NL", "CH", "NO", "RO", "HK"],
        covered_regions: ["Usa", "NorthAmerica", "Europe", "AsiaPacific"],
        notes: "No P2P residential proxy. Reliable backup for North America, Europe, and Hong Kong.",
        url: "https://windscribe.com",
      },
      {
        name: "PrivadoVPN Free",
        monthly_quota: "10 GB/mo",
        countries: ["US", "CA", "MX", "AR", "BR", "UK", "FR", "DE", "NL", "CH"],
        covered_regions: ["Usa", "NorthAmerica", "Latam", "Europe"],
        notes: "Swiss-based free tier covering LATAM (AR, BR), Mexico, and Europe.",
        url: "https://privadovpn.com",
      },
    ],
    ...overrides,
  };
}

describe("Private VPN Desktop App", () => {
  beforeEach(() => {
    localStorage.setItem("pvpn_onboarding_completed", "true");
    invokeMock.mockReset();
    listenMock.mockReset();
    listenMock.mockResolvedValue(() => {});
  });

  it("renders_private_anchor_and_public_relay_trust_badges", async () => {
    const privateStatus = makeStatus({
      state: "Connected",
      exit_ip: "129.146.10.22",
      dns_servers: ["10.10.0.1"],
      active_node: {
        id: "oracle-us-anchor",
        label: "Oracle US Anchor (WireGuard)",
        region: "Usa",
        country_short: "US",
        country_long: "United States",
        ip: "129.146.10.22",
        trust: "PrivateAnchor",
        protocol: "WireGuard",
      },
    });

    invokeMock.mockImplementation(async (cmd: string) => {
      if (cmd === "get_status") return privateStatus;
      if (cmd === "list_regions") return makeCatalog();
      return null;
    });

    const { unmount } = render(<App />);

    const privateBadge = await screen.findByTestId("trust-badge");
    expect(privateBadge).toHaveTextContent("PRIVATE ANCHOR");
    expect(privateBadge.className).toMatch(/emerald|green/);
    unmount();

    const publicStatus = makeStatus({
      state: "Connected",
      exit_ip: "203.0.113.55",
      dns_servers: ["1.1.1.1", "9.9.9.9"],
      active_node: {
        id: "jp-relay-1",
        label: "Japan (vpn-jp-1)",
        region: "AsiaPacific",
        country_short: "JP",
        country_long: "Japan",
        ip: "203.0.113.55",
        trust: "PublicRelay",
        protocol: "OpenVpn",
        operator: "JP University",
        log_type: "2weeks",
      },
    });

    invokeMock.mockImplementation(async (cmd: string) => {
      if (cmd === "get_status") return publicStatus;
      if (cmd === "list_regions") return makeCatalog();
      return null;
    });

    render(<App />);

    const publicBadge = await screen.findByTestId("trust-badge");
    expect(publicBadge).toHaveTextContent("PUBLIC RELAY");
    expect(publicBadge.className).toMatch(/amber|yellow/);
  });

  it("renders_all_eight_regions_and_handles_empty_region_gracefully", async () => {
    const user = userEvent.setup();

    invokeMock.mockImplementation(async (cmd: string) => {
      if (cmd === "get_status") return makeStatus();
      if (cmd === "list_regions") return makeCatalog();
      return null;
    });

    render(<App />);

    const expectedRegions = [
      "USA",
      "North America",
      "Europe",
      "Middle East",
      "LATAM",
      "Asia Pacific",
      "Australia",
      "New Zealand",
    ];

    for (const heading of expectedRegions) {
      expect(await screen.findByRole("heading", { name: heading })).toBeInTheDocument();
    }

    // Expand Middle East (empty region)
    await user.click(screen.getByRole("button", { name: /Middle East/i }));
    expect(screen.getByText(/No live public relays available in Middle East/i)).toBeInTheDocument();

    // Expand New Zealand (empty region)
    await user.click(screen.getByRole("button", { name: /New Zealand/i }));
    expect(screen.getByText(/No live public relays available in New Zealand/i)).toBeInTheDocument();

    // Open Backup Free Apps drawer from empty-region guidance link
    const backupLinks = screen.getAllByRole("button", { name: /Backup Free Apps/i });
    await user.click(backupLinks[0]);

    expect(await screen.findByText(/Windscribe Free/i)).toBeInTheDocument();
    expect(screen.getByText(/PrivadoVPN Free/i)).toBeInTheDocument();
  });

  it("shows_stale_cache_banner_and_refresh_via_us_anchor_when_offline_cache_used", async () => {
    const user = userEvent.setup();
    const staleCatalog = makeCatalog({ from_cache: true, fetched_at_unix: 1766390400 });
    const freshCatalog = makeCatalog({ from_cache: false, fetched_at_unix: 1766394000 });

    invokeMock.mockImplementation(async (cmd: string) => {
      if (cmd === "get_status") return makeStatus();
      if (cmd === "list_regions") return staleCatalog;
      if (cmd === "connect_private_us") {
        return makeStatus({ state: "Connected" });
      }
      if (cmd === "refresh_relays") return freshCatalog;
      return null;
    });

    render(<App />);

    const banner = await screen.findByTestId("stale-cache-banner");
    expect(banner).toBeInTheDocument();
    expect(banner).toHaveTextContent(/cached/i);

    const refreshBtn = screen.getByRole("button", { name: /Refresh via Private US Anchor/i });
    expect(refreshBtn).toBeInTheDocument();

    await user.click(refreshBtn);

    await waitFor(() => {
      expect(invokeMock).toHaveBeenCalledWith("connect_private_us", { killSwitch: false });
      expect(invokeMock).toHaveBeenCalledWith("refresh_relays", { probeLatency: true });
    });
  });

  it("kill_switch_toggle_invokes_set_kill_switch_and_missing_daemon_shows_setup_banner", async () => {
    const user = userEvent.setup();

    invokeMock.mockImplementation(async (cmd: string, args?: Record<string, unknown>) => {
      if (cmd === "get_status") return makeStatus({ kill_switch_enabled: false });
      if (cmd === "list_regions") return makeCatalog();
      if (cmd === "set_kill_switch") {
        return makeStatus({ kill_switch_enabled: Boolean(args?.enabled) });
      }
      return null;
    });

    const { unmount } = render(<App />);

    const toggle = await screen.findByRole("switch", { name: /Kill Switch/i });
    expect(toggle).toHaveAttribute("aria-checked", "false");

    await user.click(toggle);

    await waitFor(() => {
      expect(invokeMock).toHaveBeenCalledWith("set_kill_switch", { enabled: true });
    });

    unmount();

    // T30: DaemonUnavailable renders clear setup banner referencing scripts/install-daemon.sh
    invokeMock.mockImplementation(async (cmd: string) => {
      if (cmd === "get_status") {
        throw new Error("DaemonUnavailable: /var/run/pvpn/daemon.sock not found");
      }
      if (cmd === "list_regions") return makeCatalog();
      return null;
    });

    render(<App />);

    const setupBanner = await screen.findByTestId("daemon-setup-banner");
    expect(setupBanner).toBeInTheDocument();
    expect(setupBanner).toHaveTextContent(/scripts\/install-daemon\.sh/);
  });

  it("renders_degraded_state_warning_instead_of_green_connected", async () => {
    invokeMock.mockImplementation(async (cmd: string) => {
      if (cmd === "get_status") {
        return makeStatus({
          state: "Degraded",
          error_message: "WireGuard handshake stale (>180s)",
          active_node: {
            id: "oracle-us-anchor",
            label: "Oracle US Anchor (WireGuard)",
            region: "Usa",
            country_short: "US",
            country_long: "United States",
            ip: "129.146.10.22",
            trust: "PrivateAnchor",
            protocol: "WireGuard",
          },
        });
      }
      if (cmd === "list_regions") return makeCatalog();
      return null;
    });

    render(<App />);

    const degradedBanner = await screen.findByTestId("degraded-banner");
    expect(degradedBanner).toBeInTheDocument();
    expect(degradedBanner).toHaveTextContent(/handshake stale/i);
    expect(screen.getByText("DEGRADED")).toBeInTheDocument();
  });
});
