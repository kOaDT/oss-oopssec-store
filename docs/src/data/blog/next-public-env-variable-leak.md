---
author: kOaDT
authorGithubUrl: https://github.com/kOaDT
authorGithubAvatar: https://avatars.githubusercontent.com/u/17499022?v=4
pubDatetime: 2026-04-18T10:00:00Z
title: "Reading Secrets From the Browser: A Server-Only Variable Leaked Through Props in Next.js"
slug: next-public-env-variable-leak
draft: false
tags:
  - writeup
  - information-disclosure
  - nextjs
  - ctf
description: Recovering a server-only payment secret that an OopsSec Store Server Component passes to a Client Component, and that ships in the page HTML.
---

Next.js keeps an environment variable out of the client bundle unless its name starts with `NEXT_PUBLIC_`. That rule says nothing about what server code does with the value once it has read it. The OopsSec Store checkout page reads a server-only payment credential and passes it to a client component, which forwards it as a custom HTTP header. Recovering the value takes a single request inspection in the browser, or a look at the page source.

## Table of contents

## Lab setup

From an empty directory:

```bash
npx create-oss-store oss-store
cd oss-store
npm start
```

Or with Docker (no Node.js required):

```bash
docker run -p 127.0.0.1:3000:3000 leogra/oss-oopssec-store
```

The application runs at `http://localhost:3000`.

## Vulnerability overview

The checkout page is a Server Component. It reads `process.env.PAYMENT_SECRET`, a variable without the `NEXT_PUBLIC_` prefix, and passes it as a prop to `CheckoutClient`, the Client Component that renders the payment form. To hydrate a Client Component, React sends its props to the browser: the value is serialized into the React Server Components (RSC) payload inlined in the HTML of `/checkout`. Every visitor who loads the checkout page receives the credential, whether or not they ever click "Complete Payment". The client then attaches it to the order request as the `X-Payment-Auth` header.

The mistake is common in production codebases. The `NEXT_PUBLIC_` prefix is read as the boundary between server and client, when the props of every Client Component cross that boundary too.

## Locating the attack surface

The vulnerability is reachable from the checkout page at `/checkout`. After adding a product to the cart and proceeding through the flow, the payment summary is displayed.

![OopsSec Store checkout page with order summary and payment button](../../assets/images/next-public-env-variable-leak/checkout-page.png)

Submitting the form sends a `POST /api/orders` request. The UI itself shows nothing sensitive, so the leak is not observable from the rendered page.

## Exploitation

### 1. Authenticate and reach the checkout page

Sign in with a seeded account (for example `alice@example.com` / `iloveduck`), add at least one product to the cart, and navigate to `/checkout`.

### 2. Open DevTools and capture the order request

Open the browser developer tools (`F12`, or `Cmd+Option+I` on macOS) and switch to the **Network** tab. Click **Complete Payment** and locate the `POST /api/orders` entry in the request list.

### 3. Inspect the outgoing request headers

In the **Headers** panel, scroll to **Request Headers**. The frontend has attached a custom header that does not belong to a normal browser request:

```
X-Payment-Auth: T1NTe3B1YmxpY18zbnZpcjBubWVudF92NHJpNGJsM1••••••••••••••••••
```

![Network tab showing the X-Payment-Auth request header on POST /api/orders](../../assets/images/next-public-env-variable-leak/network-header.png)

### 4. Decode the captured value

The value is base64-encoded. Decode it from the **Console** tab, pasting the header value you captured:

```javascript
atob("<X-Payment-Auth value>");
```

The decoded output is the flag:

```
OSS{public_3nvir0nment_v4ri4bl3_••••••••••••}
```

### 5. Find the value in the page source

The same string can be retrieved without sending any order, and without logging in. The checkout page is rendered on the server, prop included, before the client-side redirect to the login page runs:

```bash
curl -s http://localhost:3000/checkout | grep -o 'paymentSecret[^}]*'
```

The match sits in one of the inline `self.__next_f.push(...)` scripts of the page: the RSC payload React reads to hydrate `CheckoutClient`. In the browser, **View Page Source** on `/checkout` and a search for `paymentSecret` lead to the same place.

## Vulnerable code analysis

The checkout page reads the environment variable on the server and hands it to the client component:

```tsx
// app/checkout/page.tsx (Server Component)
export default function CheckoutPage() {
  const paymentSecret = process.env.PAYMENT_SECRET;
  // ...
  return <CheckoutClient paymentSecret={paymentSecret} />;
}
```

The client component attaches it to the order request:

```typescript
const order = await api.post(
  "/api/orders",
  {
    total: discountedTotal ?? cartData.total,
  },
  {
    headers: { "X-Payment-Auth": paymentSecret },
  }
);
```

Reading `process.env` in a Server Component is legitimate: the code runs on the server and so does the value, as long as it stays there. The leak is the prop. React serializes the props of a Client Component into the RSC payload so the browser can render it, and a string passed down is sent as is. Nothing in the bundle gives it away: the value is not in any static chunk, only in the HTML of the page that renders the component.

The Next.js documentation warns about this case in its data security guide: anything a Server Component passes to a Client Component reaches the client. Because the prop is often added one file away from the `process.env` read, the review that would catch it rarely looks at both at once.

## Remediation

### Keep the credential on the server

Code that needs the payment secret must run on the server, in a route handler or a server action that calls the payment processor:

```typescript
// app/api/orders/route.ts
import { NextResponse } from "next/server";

export async function POST(req: Request) {
  const order = await req.json();
  const paymentSecret = process.env.PAYMENT_SECRET;

  const result = await fetch("https://payments.example.com/charge", {
    method: "POST",
    headers: { Authorization: `Bearer ${paymentSecret}` },
    body: JSON.stringify(order),
  });

  return NextResponse.json(await result.json());
}
```

The browser then calls the application's own endpoint, and the upstream credential never leaves the server:

```typescript
await fetch("/api/orders", {
  method: "POST",
  body: JSON.stringify(order),
});
```

The checkout page passes `CheckoutClient` only what it renders: the cart, the totals, the user's address.

### Taint the values that must never reach the client

React can refuse to send a value to a Client Component. Enable the taint APIs in `next.config.ts` (an experimental option):

```typescript
const nextConfig: NextConfig = {
  experimental: {
    taint: true,
  },
};
```

Then taint the secret where it is read. React throws if the value is later passed as a prop:

```typescript
import { experimental_taintUniqueValue } from "react";

experimental_taintUniqueValue(
  "Do not pass the payment secret to the client.",
  process,
  process.env.PAYMENT_SECRET
);
```

Tainting is a safety net on top of the review, not a replacement for it: a value derived from the secret, such as a substring, is not tainted.

### Treat exposed values as compromised

Any credential that has reached a browser should be rotated. Rendered pages are cached by CDNs and proxies, saved by browsers and archived by crawlers, so the value cannot be assumed to disappear when the next build is deployed.

## References

- [CWE-200: Exposure of Sensitive Information to an Unauthorized Actor](https://cwe.mitre.org/data/definitions/200.html)
- [Next.js documentation: Data Security](https://nextjs.org/docs/app/guides/data-security)
- [React documentation: experimental_taintUniqueValue](https://react.dev/reference/react/experimental_taintUniqueValue)
- [Next.js documentation: Bundling Environment Variables for the Browser](https://nextjs.org/docs/app/guides/environment-variables#bundling-environment-variables-for-the-browser)
