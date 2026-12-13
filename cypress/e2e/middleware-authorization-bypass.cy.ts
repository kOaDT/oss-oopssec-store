describe("Middleware Authorization Bypass", () => {
  it("redirects unauthenticated users from /monitoring/internal-status to /login", () => {
    cy.visit("/monitoring/internal-status", { failOnStatusCode: false });
    cy.url().should("include", "/login");
  });

  it("links to /monitoring/internal-status from the SIEM console header", () => {
    cy.visit("/monitoring/siem");
    cy.get("#username").type("root");
    cy.get("#password").type("admin");
    cy.contains("button", "Log In").click();
    cy.contains("a", "Internal status").should(
      "have.attr",
      "href",
      "/monitoring/internal-status"
    );
  });
});
