import type { Endpoint } from "./api.ts";

// Deterministic public URLs keep SSR and client hydration identical (no window.location mismatch).
export const CLI_INSTALL_SCRIPT_URL = "https://hooktap.duckdns.org/install.sh";
export const CLI_INSTALL_COMMAND = `curl -fsSL ${CLI_INSTALL_SCRIPT_URL} | sh`;
export const CLI_LOGIN_COMMAND = "hooktap login";
export const CLI_CONNECT_COMMAND = "hooktap connect 4000";
export const CLI_RELEASES_URL = "https://github.com/BurhaanAshraf/HookTap/releases/latest";

export interface CliSetupStep {
  step: number;
  label: string;
  command: string;
  copyLabel: string;
}

export const CLI_SETUP_STEPS: readonly CliSetupStep[] = [
  {
    step: 1,
    label: "Install the CLI",
    command: CLI_INSTALL_COMMAND,
    copyLabel: "Copy install command",
  },
  {
    step: 2,
    label: "Authenticate with GitHub",
    command: CLI_LOGIN_COMMAND,
    copyLabel: "Copy login command",
  },
  {
    step: 3,
    label: "Forward webhooks to localhost",
    command: CLI_CONNECT_COMMAND,
    copyLabel: "Copy connect command",
  },
] as const;

/** Returns true if at least one endpoint currently has an active CLI tunnel connected. */
export function hasActiveTunnel(endpoints: readonly Pick<Endpoint, "tunnel_online">[]): boolean {
  return endpoints.some((ep) => ep.tunnel_online);
}

/**
 * The logged-in dashboard displays the 3-step CLI setup card only while no CLI tunnel is active,
 * keeping the workspace clean once a tunnel connects.
 */
export function shouldShowDashboardCliSetup(
  endpoints: readonly Pick<Endpoint, "tunnel_online">[]
): boolean {
  return !hasActiveTunnel(endpoints);
}

export interface ClipboardWriter {
  writeText(value: string): Promise<void>;
}

/**
 * Writes text to the browser clipboard and returns true on success.
 * Gracefully returns false if the Clipboard API is unavailable or rejects.
 */
export async function copyToClipboard(
  text: string,
  clipboard?: ClipboardWriter | null
): Promise<boolean> {
  const writer =
    clipboard !== undefined
      ? clipboard
      : typeof navigator !== "undefined"
        ? navigator.clipboard
        : null;

  if (!writer || typeof writer.writeText !== "function") {
    return false;
  }

  try {
    await writer.writeText(text);
    return true;
  } catch {
    return false;
  }
}
