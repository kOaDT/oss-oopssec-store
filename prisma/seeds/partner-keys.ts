import { ensurePartnerSigningKey } from "../../lib/partner-keys";

export function seedPartnerKeys() {
  console.log(`Partner API signing key ready at ${ensurePartnerSigningKey()}`);
}
