import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { resolve } from "node:path";
import test from "node:test";
import vm from "node:vm";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import ts from "typescript";
import * as cliInstall from "./cli-install.ts";

const nodeRequire = createRequire(import.meta.url);

function loadTSXDefaultComponent<P extends object>(relPath: string): React.ComponentType<P> {
  const absPath = resolve(import.meta.dirname, relPath);
  const source = readFileSync(absPath, "utf8");
  const { outputText } = ts.transpileModule(source, {
    fileName: absPath,
    compilerOptions: {
      module: ts.ModuleKind.CommonJS,
      jsx: ts.JsxEmit.ReactJSX,
      target: ts.ScriptTarget.ES2022,
      esModuleInterop: true,
    },
  });

  const mod: { exports: Record<string, unknown> } = { exports: {} };
  const customRequire = (specifier: string): unknown => {
    if (specifier === "@/lib/cli-install") {
      return cliInstall;
    }
    return nodeRequire(specifier);
  };

  const script = new vm.Script(`(function(exports, require, module) {\n${outputText}\n})`, {
    filename: absPath,
  });
  const runner = script.runInThisContext() as (
    exportsObj: Record<string, unknown>,
    req: (specifier: string) => unknown,
    moduleObj: { exports: Record<string, unknown> }
  ) => void;
  runner(mod.exports, customRequire, mod);

  return mod.exports.default as React.ComponentType<P>;
}

const CliInstallCard = loadTSXDefaultComponent<{
  variant?: "default" | "compact";
  title?: string;
  description?: string;
  showNextSteps?: boolean;
  className?: string;
}>("../components/CliInstallCard.tsx");

const DashboardCliSetup = loadTSXDefaultComponent<{
  endpoints: readonly { tunnel_online: boolean }[];
}>("../components/DashboardCliSetup.tsx");

test("copyToClipboard copies text on success and degrades gracefully on missing/failing clipboard", async () => {
  let written = "";
  const ok = await cliInstall.copyToClipboard(cliInstall.CLI_INSTALL_COMMAND, {
    async writeText(value: string) {
      written = value;
    },
  });
  assert.equal(ok, true);
  assert.equal(written, "curl -fsSL https://hooktap.duckdns.org/install.sh | sh");

  const rejected = await cliInstall.copyToClipboard(cliInstall.CLI_INSTALL_COMMAND, {
    async writeText() {
      throw new Error("permission denied");
    },
  });
  assert.equal(rejected, false);

  const unavailable = await cliInstall.copyToClipboard(cliInstall.CLI_INSTALL_COMMAND, null);
  assert.equal(unavailable, false);
});

test("CliInstallCard renders install command, accessible Copy button, releases link, and next steps", () => {
  const html = renderToStaticMarkup(
    React.createElement(CliInstallCard, { showNextSteps: true })
  );

  assert.equal(html.includes(cliInstall.CLI_INSTALL_COMMAND), true);
  assert.match(html, /<button[^>]*type="button"[^>]*aria-label="Copy CLI install command"[^>]*>Copy<\/button>/);
  assert.equal(html.includes(`href="${cliInstall.CLI_RELEASES_URL}"`), true);
  assert.match(html, /Windows,\s*\.deb.*&amp;\s*\.rpm/);
  assert.equal(html.includes("hooktap login"), true);
  assert.equal(html.includes("hooktap connect 4000"), true);

  const compactHtml = renderToStaticMarkup(
    React.createElement(CliInstallCard, {
      variant: "compact",
      title: "Don't have the CLI installed yet?",
    })
  );
  assert.equal(compactHtml.includes("Don&#x27;t have the CLI installed yet?"), true);
  assert.equal(compactHtml.includes(cliInstall.CLI_INSTALL_COMMAND), true);
});

test("DashboardCliSetup renders 3-step setup card when no tunnel is active and hides when any tunnel is online", () => {
  assert.equal(cliInstall.shouldShowDashboardCliSetup([]), true);
  assert.equal(cliInstall.shouldShowDashboardCliSetup([{ tunnel_online: false }]), true);
  assert.equal(
    cliInstall.shouldShowDashboardCliSetup([{ tunnel_online: false }, { tunnel_online: true }]),
    false
  );

  const noEndpointsHtml = renderToStaticMarkup(
    React.createElement(DashboardCliSetup, { endpoints: [] })
  );
  assert.equal(noEndpointsHtml.includes(cliInstall.CLI_INSTALL_COMMAND), true);
  assert.equal(noEndpointsHtml.includes("hooktap login"), true);
  assert.equal(noEndpointsHtml.includes("hooktap connect 4000"), true);
  assert.equal(noEndpointsHtml.includes(`href="${cliInstall.CLI_RELEASES_URL}"`), true);
  const copyButtons = noEndpointsHtml.match(/<button[^>]*type="button"[^>]*>Copy<\/button>/g) ?? [];
  assert.equal(copyButtons.length, 3, "expected 3 accessible Copy buttons for the 3 setup steps");

  const offlineHtml = renderToStaticMarkup(
    React.createElement(DashboardCliSetup, {
      endpoints: [{ tunnel_online: false }, { tunnel_online: false }],
    })
  );
  assert.equal(offlineHtml.includes(cliInstall.CLI_INSTALL_COMMAND), true);

  const activeHtml = renderToStaticMarkup(
    React.createElement(DashboardCliSetup, {
      endpoints: [{ tunnel_online: false }, { tunnel_online: true }],
    })
  );
  assert.equal(activeHtml, "", "setup card must stay hidden once a CLI tunnel is connected");
});
