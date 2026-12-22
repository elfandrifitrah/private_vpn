import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import App from "../App";
import { ONBOARDING_COMPLETED_KEY } from "../components/OnboardingWizard";
import type {
  ConnectionSnapshot,
  DiagnosticsReport,
  RegionCatalogPayload,
} from "../types";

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
    oracle_us_configured: false,
    ...overrides,
  };
}

function makeCatalog(): RegionCatalogPayload {
  return {
    fetched_at_unix: 1766390400,
    from_cache: false,
    oracle_us_configured: false,
    regions: [],
    backup_providers: [],
  };
}

describe("OnboardingWizard", () => {
  beforeEach(() => {
    localStorage.clear();
    invokeMock.mockReset();
    listenMock.mockReset();
    listenMock.mockResolvedValue(() => {});

    invokeMock.mockImplementation(async (cmd: string) => {
      if (cmd === "get_status") return makeStatus();
      if (cmd === "list_regions") return makeCatalog();
      return null;
    });
  });

  it("auto_opens_on_first_run_and_steps_through_all_four_steps_to_finish", async () => {
    const user = userEvent.setup();
    render(<App />);

    const dialog = await screen.findByTestId("onboarding-wizard");
    expect(dialog).toBeInTheDocument();
    expect(within(dialog).getByTestId("onboarding-step-indicator")).toHaveTextContent(
      "Step 1 of 4"
    );

    // Step 1: Welcome & Trust Model
    expect(within(dialog).getByText("PRIVATE ANCHOR")).toBeInTheDocument();
    expect(within(dialog).getByText("PUBLIC RELAY")).toBeInTheDocument();
    expect(within(dialog).getByRole("button", { name: /Back/i })).toBeDisabled();

    // Advance to Step 2
    await user.click(within(dialog).getByRole("button", { name: /^Next$/i }));
    expect(within(dialog).getByTestId("onboarding-step-indicator")).toHaveTextContent(
      "Step 2 of 4"
    );
    expect(within(dialog).getByText("brew install openvpn")).toBeInTheDocument();
    expect(within(dialog).getByText("sudo bash scripts/install-daemon.sh")).toBeInTheDocument();

    // Verify Back navigation works
    await user.click(within(dialog).getByRole("button", { name: /Back/i }));
    expect(within(dialog).getByTestId("onboarding-step-indicator")).toHaveTextContent(
      "Step 1 of 4"
    );
    await user.click(within(dialog).getByRole("button", { name: /^Next$/i }));

    // Advance to Step 3 even without installing daemon/OpenVPN
    await user.click(within(dialog).getByRole("button", { name: /^Next$/i }));
    expect(within(dialog).getByTestId("onboarding-step-indicator")).toHaveTextContent(
      "Step 3 of 4"
    );
    expect(within(dialog).getByText("infra/oracle-us/setup-oracle-us.md")).toBeInTheDocument();

    // Use "Skip for now (use Public Relays)" to advance to Step 4
    await user.click(
      within(dialog).getByRole("button", { name: /Skip for now \(use Public Relays\)/i })
    );
    expect(within(dialog).getByTestId("onboarding-step-indicator")).toHaveTextContent(
      "Step 4 of 4"
    );
    expect(within(dialog).getByText("sudo bash scripts/pvpn-recover.sh")).toBeInTheDocument();
    expect(within(dialog).getByText(/macOS pf Kill Switch/i)).toBeInTheDocument();

    // Finish Setup saves localStorage and closes modal
    await user.click(within(dialog).getByRole("button", { name: /Finish Setup/i }));
    expect(localStorage.getItem(ONBOARDING_COMPLETED_KEY)).toBe("true");
    expect(screen.queryByTestId("onboarding-wizard")).not.toBeInTheDocument();
  });

  it("runs_live_diagnostics_on_step_2_and_renders_daemon_and_openvpn_badges", async () => {
    const user = userEvent.setup();
    const diagReport: DiagnosticsReport = {
      daemon_reachable: true,
      openvpn_installed: false,
      openvpn_path: null,
      exit_ip: null,
      dns_servers: [],
      dns_leak_ok: true,
      notes: [],
    };

    invokeMock.mockImplementation(async (cmd: string) => {
      if (cmd === "get_status") return makeStatus();
      if (cmd === "list_regions") return makeCatalog();
      if (cmd === "run_diagnostics") return diagReport;
      return null;
    });

    render(<App />);

    const dialog = await screen.findByTestId("onboarding-wizard");
    await user.click(within(dialog).getByRole("button", { name: /^Next$/i }));

    // Before clicking Check System, both badges show Pending
    expect(within(dialog).getByTestId("diag-daemon-status")).toHaveTextContent("Pending");
    expect(within(dialog).getByTestId("diag-openvpn-status")).toHaveTextContent("Pending");

    // Click Check System
    await user.click(within(dialog).getByRole("button", { name: /Check System/i }));

    await waitFor(() => {
      expect(invokeMock).toHaveBeenCalledWith("run_diagnostics");
    });

    expect(within(dialog).getByTestId("diag-daemon-status")).toHaveTextContent("Pass");
    expect(within(dialog).getByTestId("diag-openvpn-status")).toHaveTextContent("Pending");

    // Still allowed to proceed to Step 3 even when OpenVPN is pending
    const nextBtn = within(dialog).getByRole("button", { name: /^Next$/i });
    expect(nextBtn).toBeEnabled();
    await user.click(nextBtn);
    expect(within(dialog).getByTestId("onboarding-step-indicator")).toHaveTextContent(
      "Step 3 of 4"
    );
  });

  it("saves_oracle_us_config_on_step_3_via_save_oracle_us_config_invoke", async () => {
    const user = userEvent.setup();

    invokeMock.mockImplementation(async (cmd: string) => {
      if (cmd === "get_status") return makeStatus({ oracle_us_configured: true });
      if (cmd === "list_regions") return makeCatalog();
      if (cmd === "save_oracle_us_config") return undefined;
      return null;
    });

    render(<App />);

    const dialog = await screen.findByTestId("onboarding-wizard");
    await user.click(within(dialog).getByRole("button", { name: /^Next$/i }));
    await user.click(within(dialog).getByRole("button", { name: /^Next$/i }));

    await user.type(within(dialog).getByLabelText(/Endpoint IP/i), "129.146.10.22");
    const portInput = within(dialog).getByLabelText(/UDP Port/i);
    await user.clear(portInput);
    await user.type(portInput, "443");
    await user.type(
      within(dialog).getByLabelText(/Server Public Key/i),
      "SERVER_PUB_KEY_BASE64=="
    );
    await user.type(
      within(dialog).getByLabelText(/Client Private Key/i),
      "CLIENT_PRIV_KEY_BASE64=="
    );

    await user.click(within(dialog).getByRole("button", { name: /Save to Keychain/i }));

    await waitFor(() => {
      expect(invokeMock).toHaveBeenCalledWith("save_oracle_us_config", {
        endpointIp: "129.146.10.22",
        port: 443,
        serverPublicKey: "SERVER_PUB_KEY_BASE64==",
        clientPrivateKey: "CLIENT_PRIV_KEY_BASE64==",
      });
    });

    expect(
      await within(dialog).findByText(/Private key stored in macOS Keychain/i)
    ).toBeInTheDocument();
  });

  it("skip_button_persists_localStorage_and_closes_wizard_and_settings_reopens_it", async () => {
    const user = userEvent.setup();
    render(<App />);

    const dialog = await screen.findByTestId("onboarding-wizard");
    await user.click(within(dialog).getByRole("button", { name: /^Skip$/i }));

    expect(localStorage.getItem(ONBOARDING_COMPLETED_KEY)).toBe("true");
    expect(screen.queryByTestId("onboarding-wizard")).not.toBeInTheDocument();

    // Navigate to Settings tab and reopen wizard
    await user.click(screen.getByRole("button", { name: /^Settings$/i }));
    const reopenBtn = await screen.findByRole("button", { name: /Reopen Setup Wizard/i });
    await user.click(reopenBtn);

    const reopenedDialog = await screen.findByTestId("onboarding-wizard");
    expect(reopenedDialog).toBeInTheDocument();
    expect(
      within(reopenedDialog).getByTestId("onboarding-step-indicator")
    ).toHaveTextContent("Step 1 of 4");
  });
});
