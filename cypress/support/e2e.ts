import "./commands";

// Re-seed the database before each spec file to ensure a clean state
before(() => {
  cy.task("seedDatabase");
});

// Every flag assertion compares against a value the getFlag task derives: a
// server on another key would fail them all, one by one.
before(() => {
  cy.task<string>("getFlag", "cross-site-scripting-xss").then((flag) => {
    cy.request("/xss-flag.txt").then(({ body }) => {
      expect(
        String(body).trim(),
        "the server derives its flags from the key the tests use (same CTF_KEY, or same DATABASE_URL)"
      ).to.eq(flag);
    });
  });
});

// Ignore React hydration errors globally (SSR/client mismatch in production builds)
Cypress.on("uncaught:exception", (err) => {
  if (err.message.includes("Minified React error #418")) {
    return false;
  }
});
