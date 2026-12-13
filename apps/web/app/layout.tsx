import type { Metadata } from "next";
import type { ReactNode } from "react";
import "@xyflow/react/dist/style.css";
import "./globals.css";
import { bootScript, themeStylesheet } from "@/lib/themes";
import { Providers } from "./providers";

export const metadata: Metadata = {
  title: "Cartographer",
  description: "Network intelligence for defensive analysts",
};

// Both strings are built from fixed theme data in lib/themes.ts, never from user input.
const themeCss = themeStylesheet();
const themeBoot = bootScript();

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    // The boot script sets data-theme and data-mode before hydration.
    <html lang="en" suppressHydrationWarning>
      <head>
        <style id="cartographer-themes" dangerouslySetInnerHTML={{ __html: themeCss }} />
        <script dangerouslySetInnerHTML={{ __html: themeBoot }} />
      </head>
      <body>
        <Providers>{children}</Providers>
      </body>
    </html>
  );
}
