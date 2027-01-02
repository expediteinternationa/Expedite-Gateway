import { createHash, createPrivateKey, randomUUID, X509Certificate, type KeyObject } from "node:crypto";
import { spawnSync } from "node:child_process";
import {
  chmodSync,
  chownSync,
  existsSync,
  mkdirSync,
  readFileSync,
  renameSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { isIP } from "node:net";

const certificateDirectory = process.env.WAF_CERTIFICATE_DIR ?? "/waf-certificates";
const certificatePath = join(certificateDirectory, "server.crt");
const keyPath = join(certificateDirectory, "server.key");
const runtimeDirectory = join(certificateDirectory, ".runtime");
const reloadStatusPath = join(runtimeDirectory, "reloaded.sha256");
const maxUploadBytes = 512 * 1024;
const wafUid = Number(process.env.WAF_CERTIFICATE_UID ?? 101);
const wafGid = Number(process.env.WAF_CERTIFICATE_GID ?? 101);

export type CertificateUpload = {
  format: "pem" | "pfx";
  hostname: string;
  certificateBase64?: string;
  privateKeyBase64?: string;
  bundleBase64?: string;
  password?: string;
};

export class CertificateUploadError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CertificateUploadError";
  }
}

export class WafCertificateReloadError extends CertificateUploadError {
  constructor() {
    super("Certificate files were staged, but the live WAF did not confirm reload. Check the WAF logs.");
    this.name = "WafCertificateReloadError";
  }
}

export function prepareCertificateStorage(): void {
  mkdirSync(certificateDirectory, { recursive: true, mode: 0o750 });
  mkdirSync(runtimeDirectory, { recursive: true, mode: 0o750 });
  chownSync(runtimeDirectory, wafUid, wafGid);
  chmodSync(runtimeDirectory, 0o750);
}

export function getActiveCertificateId(): string | null {
  const activeIdPath = join(runtimeDirectory, "active-certificate-id");
  return existsSync(activeIdPath) ? readFileSync(activeIdPath, "utf8").trim() || null : null;
}

export async function activateUploadedCertificate(upload: CertificateUpload, id: string): Promise<() => Promise<void>> {
  prepareCertificateStorage();
  const { certificate, privateKey } = parseUploadedCertificate(upload);
  const certificateBackup = existsSync(certificatePath) ? readFileSync(certificatePath) : null;
  const keyBackup = existsSync(keyPath) ? readFileSync(keyPath) : null;
  const activeIdPath = join(runtimeDirectory, "active-certificate-id");
  const previousActiveId = existsSync(activeIdPath) ? readFileSync(activeIdPath) : null;
  const suffix = randomUUID();
  const temporaryCertificatePath = join(certificateDirectory, `.server.crt.${suffix}.tmp`);
  const temporaryKeyPath = join(certificateDirectory, `.server.key.${suffix}.tmp`);
  const temporaryActiveIdPath = join(runtimeDirectory, `.active-certificate-id.${suffix}.tmp`);

  try {
    writeFileSync(temporaryCertificatePath, certificate, { mode: 0o644 });
    writeFileSync(temporaryKeyPath, privateKey, { mode: 0o600 });
    writeFileSync(temporaryActiveIdPath, id, { mode: 0o640 });
    chownSync(temporaryCertificatePath, wafUid, wafGid);
    chownSync(temporaryKeyPath, wafUid, wafGid);
    chownSync(temporaryActiveIdPath, wafUid, wafGid);
    renameSync(temporaryKeyPath, keyPath);
    renameSync(temporaryCertificatePath, certificatePath);
    renameSync(temporaryActiveIdPath, activeIdPath);
    await waitForReload(certificate, privateKey);
  } catch (error) {
    restoreFiles(certificateBackup, keyBackup, previousActiveId);
    throw error;
  } finally {
    rmSync(temporaryCertificatePath, { force: true });
    rmSync(temporaryKeyPath, { force: true });
    rmSync(temporaryActiveIdPath, { force: true });
  }

  return async () => {
    restoreFiles(certificateBackup, keyBackup, previousActiveId);
    if (certificateBackup && keyBackup) await waitForReload(certificateBackup, keyBackup);
  };
}

export function validateActiveCertificateHostname(hostname: string): void {
  if (!existsSync(certificatePath) || !existsSync(keyPath)) {
    throw new CertificateUploadError("The live HTTPS certificate is unavailable.");
  }
  validatePair(readFileSync(certificatePath), readFileSync(keyPath), hostname);
}

export function validateCertificateUpload(upload: CertificateUpload): void {
  parseUploadedCertificate(upload);
}

function parseUploadedCertificate(upload: CertificateUpload): { certificate: Buffer; privateKey: Buffer } {
  const certificateInput = upload.format === "pem"
    ? decodeBase64(upload.certificateBase64, "certificate")
    : decodeBase64(upload.bundleBase64, "PFX/PKCS#12 bundle");
  let certificate: Buffer;
  let privateKey: Buffer;

  if (upload.format === "pem") {
    certificate = certificateInput;
    privateKey = decodeBase64(upload.privateKeyBase64, "private key");
  } else {
    const bundlePath = join(certificateDirectory, `.upload-${randomUUID()}.p12`);
    writeFileSync(bundlePath, certificateInput, { mode: 0o600 });
    try {
      const passphrase = upload.password ?? "";
      certificate = runOpenSsl(["pkcs12", "-in", bundlePath, "-nokeys", "-passin", "stdin"], passphrase);
      privateKey = runOpenSsl(["pkcs12", "-in", bundlePath, "-nocerts", "-nodes", "-passin", "stdin"], passphrase);
    } finally {
      rmSync(bundlePath, { force: true });
    }
  }

  validatePair(certificate, privateKey, upload.hostname, upload.format === "pem" ? upload.password : undefined);
  return { certificate, privateKey };
}

function decodeBase64(value: string | undefined, label: string): Buffer {
  if (!value || value.length > Math.ceil(maxUploadBytes * 4 / 3) + 4 || !/^[A-Za-z0-9+/]+={0,2}$/.test(value)) {
    throw new CertificateUploadError(`Upload a valid ${label} file smaller than 512 KB.`);
  }
  const result = Buffer.from(value, "base64");
  if (result.length === 0 || result.length > maxUploadBytes || result.toString("base64") !== value) {
    throw new CertificateUploadError(`Upload a valid ${label} file smaller than 512 KB.`);
  }
  return result;
}

function runOpenSsl(args: string[], passphrase: string): Buffer {
  const result = spawnSync("openssl", args, {
    input: `${passphrase}\n`,
    maxBuffer: 1024 * 1024,
  });
  if (result.error || result.status !== 0 || !result.stdout?.length) {
    throw new CertificateUploadError("Could not read the PFX/PKCS#12 bundle. Check its password and contents.");
  }
  return result.stdout;
}

function validatePair(certificatePem: Buffer, privateKeyPem: Buffer, hostname: string, passphrase?: string): void {
  let certificate: X509Certificate;
  try {
    certificate = new X509Certificate(certificatePem);
  } catch {
    throw new CertificateUploadError("The certificate file is not a valid PEM certificate.");
  }

  let privateKey: KeyObject;
  try {
    privateKey = createPrivateKey({
      key: privateKeyPem,
      ...(passphrase ? { passphrase } : {}),
    });
  } catch {
    throw new CertificateUploadError("The private key is invalid or its passphrase is incorrect.");
  }

  if (!certificate.checkPrivateKey(privateKey)) {
    throw new CertificateUploadError("The certificate does not match the uploaded private key.");
  }
  const now = Date.now();
  if (now < Date.parse(certificate.validFrom) || now > Date.parse(certificate.validTo)) {
    throw new CertificateUploadError("The certificate is not currently valid.");
  }
  const hostMatch = isIP(hostname) ? certificate.checkIP(hostname) : certificate.checkHost(hostname);
  if (!hostMatch) {
    throw new CertificateUploadError(`The certificate does not cover ${hostname}.`);
  }
}

function restoreFiles(certificate: Buffer | null, privateKey: Buffer | null, activeId: Buffer | null): void {
  if (certificate) {
    const temporaryPath = join(certificateDirectory, `.restore-cert-${randomUUID()}`);
    writeFileSync(temporaryPath, certificate, { mode: 0o644 });
    chownSync(temporaryPath, wafUid, wafGid);
    renameSync(temporaryPath, certificatePath);
  } else {
    rmSync(certificatePath, { force: true });
  }
  if (privateKey) {
    const temporaryPath = join(certificateDirectory, `.restore-key-${randomUUID()}`);
    writeFileSync(temporaryPath, privateKey, { mode: 0o600 });
    chownSync(temporaryPath, wafUid, wafGid);
    renameSync(temporaryPath, keyPath);
  } else {
    rmSync(keyPath, { force: true });
  }
  const activeIdPath = join(runtimeDirectory, "active-certificate-id");
  if (activeId) {
    const temporaryPath = join(runtimeDirectory, `.restore-id-${randomUUID()}`);
    writeFileSync(temporaryPath, activeId, { mode: 0o640 });
    chownSync(temporaryPath, wafUid, wafGid);
    renameSync(temporaryPath, activeIdPath);
  } else {
    rmSync(activeIdPath, { force: true });
  }
}

async function waitForReload(certificate: Buffer, privateKey: Buffer): Promise<void> {
  const expected = fingerprint(certificate, privateKey);
  for (let attempt = 0; attempt < 40; attempt += 1) {
    if (existsSync(reloadStatusPath) && readFileSync(reloadStatusPath, "utf8").trim() === expected) return;
    await delay(250);
  }
  throw new WafCertificateReloadError();
}

export function fingerprint(certificate: Buffer, privateKey: Buffer): string {
  const certificateHash = createHash("sha256").update(certificate).digest("hex");
  const keyHash = createHash("sha256").update(privateKey).digest("hex");
  return `${certificateHash}:${keyHash}`;
}
