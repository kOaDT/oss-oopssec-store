const PAYMENT_SECRET_PROP = /paymentSecret\\?":\\?"([A-Za-z0-9+/=]+)/;

describe("Public Environment Variable (E2E)", () => {
  it("checkout page HTML carries a base64 payment secret that decodes to a valid flag", () => {
    cy.request("/checkout").then((response) => {
      expect(response.status).to.eq(200);
      const match = String(response.body).match(PAYMENT_SECRET_PROP);
      expect(match, "paymentSecret prop in the RSC payload").to.not.be.null;

      cy.verifyFlag(atob(match![1]));
    });
  });

  it("checkout sends the same secret in the X-Payment-Auth header on order creation", () => {
    cy.request("/checkout").then((page) => {
      const secret = String(page.body).match(PAYMENT_SECRET_PROP)![1];

      cy.request("GET", "/api/products").then((response) => {
        expect(response.status).to.eq(200);
        const productId = response.body[0].id;

        cy.visit("/login");
        cy.get("input#email").type("alice@example.com");
        cy.get("input#password").type("iloveduck");
        cy.get("form").submit();

        cy.url({ timeout: 10000 }).should("not.include", "/login");
        cy.visit(`/products/${productId}`);
        cy.contains("button", "Add to Cart").click();

        cy.intercept("POST", "/api/orders").as("createOrder");
        cy.visit("/checkout");
        cy.contains("button", "Complete Payment").click();

        cy.wait("@createOrder").then((interception) => {
          expect(interception.request.headers).to.have.property(
            "x-payment-auth",
            secret
          );
        });
      });
    });
  });
});
