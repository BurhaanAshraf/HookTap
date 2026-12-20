import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { resolve } from "node:path";
import test from "node:test";
import vm from "node:vm";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import ts from "typescript";
import type { HMACProvider, PatchEndpointInput } from "./api.ts";
import * as hmacEnforce from "./hmac-enforce.ts";

const nodeRequire = createRequire(import.meta.url);

interface HmacEnforceToggleProps {
  provider: HMACProvider | undefined;
  hasEffectiveSecret: boolean;
  enforced: boolean;
  onChange: (next: boolean) => void;
  id?: string;
}

function loadHmacEnforceToggle(): React.ComponentType<HmacEnforceToggleProps> {
  const absPath = resolve(import.meta.dirname, "../components/HmacEnforceToggle.tsx");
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
    if (specifier === "@/lib/hmac-enforce") {
      return hmacEnforce;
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

  return mod.exports.default as React.ComponentType<HmacEnforceToggleProps>;
}

const HmacEnforceToggle = loadHmacEnforceToggle();

test("HMAC enforcement state helpers gate on non-none provider and effective secret", () => {
  assert.equal(hmacEnforce.resolveEffectiveHmacSecret(false, "", false), false);
  assert.equal(hmacEnforce.resolveEffectiveHmacSecret(true, "", false), true);
  assert.equal(hmacEnforce.resolveEffectiveHmacSecret(true, "", true), false);
  assert.equal(hmacEnforce.resolveEffectiveHmacSecret(false, "whsec_123", false), true);
  assert.equal(hmacEnforce.resolveEffectiveHmacSecret(false, "whsec_123", true), false);

  assert.equal(hmacEnforce.canEnableHmacEnforce("none", true), false);
  assert.equal(hmacEnforce.canEnableHmacEnforce(undefined, true), false);
  assert.equal(hmacEnforce.canEnableHmacEnforce("stripe", false), false);
  assert.equal(hmacEnforce.canEnableHmacEnforce("stripe", true), true);
  assert.equal(hmacEnforce.canEnableHmacEnforce("github", true), true);
  assert.equal(hmacEnforce.canEnableHmacEnforce("razorpay", true), true);
  assert.equal(hmacEnforce.canEnableHmacEnforce("generic", true), true);

  // Verify PatchEndpointInput accepts hmac_enforce cleanly at type/runtime level.
  const patch: PatchEndpointInput = { hmac_enforce: true };
  assert.equal(patch.hmac_enforce, true);
});

test("HmacEnforceToggle renders disabled with guidance when provider is none or secret is missing", () => {
  const noneHtml = renderToStaticMarkup(
    React.createElement(HmacEnforceToggle, {
      provider: "none",
      hasEffectiveSecret: true,
      enforced: true,
      onChange: () => {},
    })
  );
  assert.match(noneHtml, /Enforce HMAC verification/);
  assert.match(noneHtml, /<input[^>]*type="checkbox"[^>]*disabled=""/);
  assert.equal(noneHtml.includes('checked=""'), false, "disabled toggle must never render checked");
  assert.match(noneHtml, /Select an HMAC provider and configure a signing secret/);

  const noSecretHtml = renderToStaticMarkup(
    React.createElement(HmacEnforceToggle, {
      provider: "stripe",
      hasEffectiveSecret: false,
      enforced: true,
      onChange: () => {},
    })
  );
  assert.match(noSecretHtml, /<input[^>]*type="checkbox"[^>]*disabled=""/);
  assert.equal(noSecretHtml.includes('checked=""'), false);
  assert.match(noSecretHtml, /Configure a signing secret above/);
});

test("HmacEnforceToggle renders enabled and reflects checked state when provider and secret are configured", () => {
  const uncheckedHtml = renderToStaticMarkup(
    React.createElement(HmacEnforceToggle, {
      provider: "github",
      hasEffectiveSecret: true,
      enforced: false,
      onChange: () => {},
    })
  );
  assert.equal(uncheckedHtml.includes('disabled=""'), false);
  assert.equal(uncheckedHtml.includes('checked=""'), false);
  assert.match(uncheckedHtml, /Reject missing or invalid webhook signatures with HTTP 401/);

  const checkedHtml = renderToStaticMarkup(
    React.createElement(HmacEnforceToggle, {
      provider: "stripe",
      hasEffectiveSecret: true,
      enforced: true,
      onChange: () => {},
    })
  );
  assert.equal(checkedHtml.includes('disabled=""'), false);
  assert.match(checkedHtml, /<input[^>]*type="checkbox"[^>]*checked=""/);
  assert.match(checkedHtml, /Reject missing or invalid webhook signatures with HTTP 401/);
});
