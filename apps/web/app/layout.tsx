import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "HookTap — Webhook Tunnel, Live Inspector & Replay Gateway",
  description:
    "Tunnel live webhooks to localhost with raw-byte capture, offline buffering, HMAC verification, and instant replay.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en">
      <body className="min-h-screen antialiased">{children}</body>
    </html>
  );
}
