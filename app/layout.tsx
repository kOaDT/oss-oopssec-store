import type { Metadata } from "next";
import { Poppins } from "next/font/google";
import "./globals.css";
import FlagCheckerWrapper from "./components/FlagCheckerWrapper";
import HintPanelWrapper from "./components/HintPanelWrapper";
import ConsoleWelcome from "./components/ConsoleWelcome";
import VisitorTracker from "./components/VisitorTracker";
import OnboardingGuide from "./components/OnboardingGuide";
import AnniversaryRibbon from "./components/AnniversaryRibbon";

const poppins = Poppins({
  weight: ["100", "200", "300", "400", "500", "600", "700", "800", "900"],
  subsets: ["latin"],
  variable: "--font-poppins",
});

export const metadata: Metadata = {
  title: "OSS – OopsSec Store",
  description:
    "OSS – OopsSec Store, a vulnerable e-commerce app for modern web security training.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en">
      <body className={`${poppins.variable} font-poppins antialiased`}>
        <AnniversaryRibbon />
        {children}
        <FlagCheckerWrapper />
        <HintPanelWrapper />
        <ConsoleWelcome />
        <VisitorTracker />
        <OnboardingGuide />
      </body>
    </html>
  );
}
