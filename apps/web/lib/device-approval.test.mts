import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { resolve } from "node:path";
import test from "node:test";
import vm from "node:vm";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import ts from "typescript";
import * as api from "./api.ts";

const nodeRequire = createRequire(import.meta.url);

interface DeviceApprovalCardProps {
  user: { github_handle: string };
  initialCode?: string;
  onApprove?: (userCode: string, tokenName: string) => Promise<{ status: string; user_code: string }>;
  onDeny?: (userCode: string) => Promise<{ status: string; user_code: string }>;
}

function loadDeviceApprovalCard(): {
  Component: React.ComponentType<DeviceApprovalCardProps>;
  warning: string;
} {
  const absPath = resolve(import.meta.dirname, "../components/DeviceApprovalCard.tsx");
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
    if (specifier === "@/lib/api") {
      return api;
    }
    if (specifier === "next/link") {
      return function MockLink({ href, children, ...rest }: Record<string, unknown>) {
        return React.createElement("a", { href, ...rest }, children as React.ReactNode);
      };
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

  return {
    Component: mod.exports.default as React.ComponentType<DeviceApprovalCardProps>,
    warning: mod.exports.DEVICE_APPROVAL_WARNING as string,
  };
}

const { Component: DeviceApprovalCard, warning: DEVICE_APPROVAL_WARNING } =
  loadDeviceApprovalCard();

test("DeviceApprovalCard renders confirmation, warning, token name, Approve & Deny buttons and never auto-approves on mount", () => {
  let approveCalls = 0;
  let denyCalls = 0;

  const html = renderToStaticMarkup(
    React.createElement(DeviceApprovalCard, {
      user: { github_handle: "octocat" },
      initialCode: "abcd-efgh",
      onApprove: async () => {
        approveCalls++;
        return { status: "approved", user_code: "ABCD-EFGH" };
      },
      onDeny: async () => {
        denyCalls++;
        return { status: "denied", user_code: "ABCD-EFGH" };
      },
    })
  );

  assert.equal(approveCalls, 0, "must never auto-approve on mount");
  assert.equal(denyCalls, 0, "must never auto-deny on mount");

  assert.equal(html.includes("@octocat"), true, "expected signed-in GitHub handle");
  assert.equal(html.includes('value="ABCD-EFGH"'), true, "expected prefilled normalized user_code");
  assert.equal(html.includes('id="token_name"'), true, "expected optional token name input");
  assert.equal(html.includes('maxLength="64"') || html.includes('maxlength="64"'), true, "expected 64-char max token name");
  assert.equal(
    DEVICE_APPROVAL_WARNING,
    "Only approve if you just ran hooktap login on a machine you control. This grants that machine access to your account's endpoints."
  );
  assert.equal(
    html.includes("Only approve if you just ran hooktap login on a machine you control."),
    true,
    "expected anti-phishing warning in rendered markup"
  );
  assert.match(html, /<button[^>]*type="submit"[^>]*>Approve<\/button>/);
  assert.match(html, /<button[^>]*type="button"[^>]*>Deny<\/button>/);

  // Also verify /device page itself does not auto-invoke approveDeviceCode on load.
  const pageSource = readFileSync(resolve(import.meta.dirname, "../app/device/page.tsx"), "utf8");
  assert.equal(
    pageSource.includes("approveDeviceCode"),
    false,
    "/device page must delegate approval exclusively to explicit user clicks in DeviceApprovalCard"
  );
});
