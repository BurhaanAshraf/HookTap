import type { HMACProvider } from "./api.ts";

export function resolveEffectiveHmacSecret(
  hasStoredSecret: boolean,
  newSecretInput: string,
  clearStoredSecret = false
): boolean {
  if (clearStoredSecret) {
    return false;
  }
  return hasStoredSecret || newSecretInput !== "";
}

export function canEnableHmacEnforce(
  provider: HMACProvider | undefined,
  hasEffectiveSecret: boolean
): boolean {
  return Boolean(provider && provider !== "none" && hasEffectiveSecret);
}

export function getHmacEnforceExplanation(
  provider: HMACProvider | undefined,
  hasEffectiveSecret: boolean
): string {
  if (!provider || provider === "none") {
    return "Select an HMAC provider and configure a signing secret to enforce strict signature verification.";
  }
  if (!hasEffectiveSecret) {
    return "Configure a signing secret above before enabling strict HMAC verification.";
  }
  return "Reject missing or invalid webhook signatures with HTTP 401 before storing events or forwarding to your CLI.";
}
