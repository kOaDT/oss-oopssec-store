# Public Environment Variable Exposure

## Overview

In Next.js, the `NEXT_PUBLIC_` prefix decides which environment variables are inlined into the client bundle. Leaving it off keeps a variable out of the bundle, not out of the browser. A Server Component can read any variable, and whatever it passes as a prop to a Client Component is serialized into the React Server Components payload that ships inside the page HTML.

In this challenge, the checkout page reads `PAYMENT_SECRET`, a server-only variable, and hands it to the checkout client, which sends it as the `X-Payment-Auth` header on every order request. The "secret" travels both inside the page and on every outbound checkout request.

## Why This Is Dangerous

- **The prefix is not the only way out** — a variable without `NEXT_PUBLIC_` is safe only as long as no Server Component passes it to client code.
- **Visible in two places** — the RSC payload inlined in the page HTML, and the network tab of any user's browser.
- **Served to every visitor** — the server renders the page, prop included, before the client-side redirect to the login page runs.
- **Nothing looks wrong** — reading `process.env` in a Server Component is legitimate; the leak is one prop further down, in a component that may live in another file.

## Vulnerable Code

```tsx
// app/checkout/page.tsx (Server Component)
export default function CheckoutPage() {
  const paymentSecret = process.env.PAYMENT_SECRET;
  return <CheckoutClient paymentSecret={paymentSecret} />;
}
```

```tsx
// app/checkout/CheckoutClient.tsx
"use client";

await api.post("/api/orders", payload, {
  headers: { "X-Payment-Auth": paymentSecret },
});
```

To hydrate a Client Component, React serializes its props into the RSC payload. The value is in the HTML of the page before any script runs, and the client then attaches it to every checkout request, where any user can copy it from DevTools.

## Secure Implementation

Anything secret stays server-side; only what the client needs to render crosses the boundary.

**Use the secret where it is needed, on the server.** The payment authentication header belongs in the route handler that calls the payment processor, not in the React component that runs in the browser:

```typescript
// app/api/orders/route.ts (server-only)
const paymentSecret = process.env.PAYMENT_SECRET;
// add the header here, where the value never leaves the server
```

**Review every prop a Server Component passes to a Client Component.** Each one is sent to the browser. Pass the fields the component displays, never a whole configuration or user object.

**Taint the values that must never reach the client.** With `experimental.taint` enabled in `next.config`, `experimental_taintUniqueValue` makes React throw when a tainted value is passed to a Client Component. It is a safety net on top of the review, not a replacement for it.

**Keep secret-reading modules server-only.** `import "server-only"` makes the build fail when client code imports the module. It does not catch a value that a Server Component passes down as a prop.

**Rotate after the fact.** If a secret has reached the browser, assume it is leaked: rotate it at the source (payment provider, auth provider). Removing the prop from the next deployment does not revoke the value already copied.

## References

- [Next.js — Data Security: passing data from server to client](https://nextjs.org/docs/app/guides/data-security)
- [React — `experimental_taintUniqueValue`](https://react.dev/reference/react/experimental_taintUniqueValue)
- [Next.js — Environment Variables (`NEXT_PUBLIC_`)](https://nextjs.org/docs/app/guides/environment-variables#bundling-environment-variables-for-the-browser)
- [CWE-200: Exposure of Sensitive Information to an Unauthorized Actor](https://cwe.mitre.org/data/definitions/200.html)
- [OWASP Top 10 — A02:2025 Security Misconfiguration](https://owasp.org/Top10/2025/A02_2025-Security_Misconfiguration/)
