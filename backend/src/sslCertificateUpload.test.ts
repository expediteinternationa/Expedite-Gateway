import assert from "node:assert/strict";
import test from "node:test";
import { CertificateUploadError, validateCertificateUpload } from "./sslCertificateUpload.js";

test("rejects malformed base64 before accessing certificate storage", () => {
  assert.throws(
    () => validateCertificateUpload({
      format: "pem",
      hostname: "app.example.com",
      certificateBase64: "not-base64!",
      privateKeyBase64: "bm90IGEga2V5",
    }),
    (error: unknown) => error instanceof CertificateUploadError && error.message.includes("valid certificate file"),
  );
});

test("rejects PEM input without an X.509 certificate", () => {
  assert.throws(
    () => validateCertificateUpload({
      format: "pem",
      hostname: "app.example.com",
      certificateBase64: Buffer.from("not a certificate").toString("base64"),
      privateKeyBase64: Buffer.from("not a private key").toString("base64"),
    }),
    (error: unknown) => error instanceof CertificateUploadError && error.message.includes("valid PEM certificate"),
  );
});
