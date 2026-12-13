"use client";

import { useSyncExternalStore } from "react";
import { GITHUB_REPO } from "@/lib/config";
import { getAnniversaryAge } from "@/lib/anniversary";
import {
  SEEN_EVENT as ONBOARDING_SEEN_EVENT,
  STORAGE_KEY as ONBOARDING_SEEN_KEY,
} from "./OnboardingGuide";

const DISMISSED_EVENT = "oss:anniversary-dismissed";

function dismissedKey(year: number): string {
  return `oss_anniversary_dismissed_${year}`;
}

function subscribe(callback: () => void) {
  window.addEventListener("storage", callback);
  window.addEventListener(DISMISSED_EVENT, callback);
  window.addEventListener(ONBOARDING_SEEN_EVENT, callback);
  return () => {
    window.removeEventListener("storage", callback);
    window.removeEventListener(DISMISSED_EVENT, callback);
    window.removeEventListener(ONBOARDING_SEEN_EVENT, callback);
  };
}

// Waits for the onboarding card to be gone: it is pinned where the ribbon pushes the header.
function getVisibleAge(): number | null {
  const now = new Date();
  const age = getAnniversaryAge(now);
  if (age === null) return null;
  if (localStorage.getItem(ONBOARDING_SEEN_KEY) === null) return null;
  return localStorage.getItem(dismissedKey(now.getFullYear())) ? null : age;
}

// The date must be read in the browser: a server render can be frozen at build time.
function getServerAge(): null {
  return null;
}

export default function AnniversaryRibbon() {
  const age = useSyncExternalStore(subscribe, getVisibleAge, getServerAge);

  if (age === null) return null;

  const handleDismiss = () => {
    localStorage.setItem(dismissedKey(new Date().getFullYear()), "1");
    window.dispatchEvent(new Event(DISMISSED_EVENT));
  };

  return (
    <aside
      aria-label="Lab anniversary"
      className="grid animate-[anniversary-enter_400ms_ease-out] grid-rows-[1fr] bg-slate-950 text-slate-300 motion-reduce:animate-none"
    >
      <div className="min-h-0 overflow-hidden">
        <div className="relative mx-auto max-w-7xl px-10 py-2 text-xs leading-5 sm:text-sm">
          <p className="text-center sm:flex sm:items-center sm:justify-center sm:gap-3">
            <span>
              <span aria-hidden="true">🎂</span>{" "}
              <span className="anniversary-sheen font-semibold">
                {age} {age === 1 ? "year" : "years"}
              </span>{" "}
              of breaking things on purpose.{" "}
              <span className="whitespace-nowrap">Thank you for playing!</span>
            </span>{" "}
            <span
              aria-hidden="true"
              className="hidden h-3.5 w-px bg-white/20 sm:block"
            />
            <a
              href={GITHUB_REPO}
              target="_blank"
              rel="noopener noreferrer"
              className="group whitespace-nowrap font-medium text-white underline-offset-4 hover:underline focus-visible:rounded focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400"
            >
              <span aria-hidden="true">★ </span>Star on GitHub{" "}
              <span
                aria-hidden="true"
                className="inline-block transition-transform group-hover:translate-x-0.5 motion-reduce:transition-none"
              >
                →
              </span>
            </a>
          </p>
          <button
            type="button"
            onClick={handleDismiss}
            aria-label="Dismiss anniversary message"
            className="absolute right-3 top-1/2 -translate-y-1/2 cursor-pointer rounded p-1 text-slate-500 transition-colors hover:text-white focus-visible:outline-2 focus-visible:outline-primary-400"
          >
            <svg
              className="h-4 w-4"
              fill="none"
              stroke="currentColor"
              viewBox="0 0 24 24"
            >
              <path
                strokeLinecap="round"
                strokeLinejoin="round"
                strokeWidth={2}
                d="M6 18L18 6M6 6l12 12"
              />
            </svg>
          </button>
        </div>
      </div>
    </aside>
  );
}
