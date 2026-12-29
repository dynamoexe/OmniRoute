import { test } from "node:test";
import assert from "node:assert/strict";

process.env.STORAGE_ENCRYPTION_KEY = "unit-test-storage-encryption-key-0123456789";

const { encryptConnectionFields, looksEncrypted } = await import("../../src/lib/db/encryption.ts");

// encrypt() hands back its input when the cipher fails.
const failingEncrypt = (value: string | null | undefined) => value;

for (const field of ["apiKey", "accessToken", "refreshToken", "idToken"] as const) {
  test(`refuses to return a plaintext ${field} when encryption fails`, () => {
    assert.throws(
      () => encryptConnectionFields({ [field]: "secret-value" }, failingEncrypt),
      /Refusing to store/
    );
  });
}

test("refuses plaintext nested provider secrets", () => {
  assert.throws(
    () =>
      encryptConnectionFields(
        { providerSpecificData: { consoleApiKey: "secret-value" } },
        failingEncrypt
      ),
    /Refusing to store/
  );
});

test("still encrypts normally", () => {
  const out = encryptConnectionFields({ apiKey: "secret-value" });
  assert.ok(looksEncrypted(out.apiKey));
});
