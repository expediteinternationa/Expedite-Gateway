import assert from "node:assert/strict";
import test from "node:test";
import { normalizeWafAuditRecord } from "./wafAudit.js";

test("normalizes blocked WAF events without forwarding headers, cookies, bodies, or query values", () => {
  const record = {
    transaction: {
      time_stamp: "2025-01-02T03:04:05Z",
      client_ip: "203.0.113.8",
      client_port: 51000,
      host_ip: "10.0.0.12",
      host_port: 8443,
      transaction_id: "179892184177.958869",
      is_interrupted: true,
      request: {
        method: "GET",
        hostname: "Gateway.Example.com",
        uri: "/login?token=private-value&search=private-term",
        headers: {
          "User-Agent": "Mozilla/5.0",
          Cookie: "gateway_session=private-cookie",
          Authorization: "Bearer private-authorization",
        },
        body: "private-request-body",
      },
      response: {
        http_code: 403,
        headers: { "Set-Cookie": "private-response-cookie" },
        body: "private-response-body",
      },
      messages: [{
        message: "SQL Injection Attack Detected",
        details: {
          ruleId: "942100",
          severity: "2",
          tags: ["attack-sqli", "paranoia-level/1"],
          data: "Matched Data: private-body-secret found within ARGS:password",
        },
      }],
    },
    producer: {
      modsecurity: "ModSecurity v3.0.19",
      components: ["OWASP_CRS/4.32.0"],
    },
  };

  const normalized = normalizeWafAuditRecord(record);

  assert.deepEqual(normalized, {
    source: "nginx",
    component: "waf",
    eventType: "waf",
    action: "blocked",
    sourceIp: "203.0.113.8",
    sourcePort: 51000,
    destinationIp: "10.0.0.12",
    destinationPort: 443,
    protocol: "https",
    requestUri: "/login",
    requestMethod: "GET",
    statusCode: 403,
    message: "CRS 942100: SQL Injection Attack Detected",
    ruleDescription: "SQL Injection Attack Detected",
    matchedPattern: "Rule match in ARGS (matched value redacted)",
    userAgent: "Mozilla/5.0",
    resourceName: "gateway.example.com",
    timestamp: "2025-01-02T03:04:05.000Z",
    ruleId: "942100",
    attackCategory: "SQLi",
    severity: 2,
    engineVersion: "ModSecurity v3.0.19",
    crsVersion: "4.32.0",
    transactionId: "179892184177.958869",
  });
  const serialized = JSON.stringify(normalized);
  for (const privateValue of [
    "private-value",
    "private-term",
    "private-cookie",
    "private-authorization",
    "private-request-body",
    "private-response-cookie",
    "private-response-body",
    "private-body-secret",
  ]) {
    assert.equal(serialized.includes(privateValue), false);
  }
});

test("rejects malformed audit records and out-of-range response codes", () => {
  assert.equal(normalizeWafAuditRecord({ transaction: {} }), null);
  const normalized = normalizeWafAuditRecord({
    transaction: {
      request: { uri: "/" },
      response: { http_code: 700 },
      messages: [],
    },
  });
  assert.equal(normalized?.statusCode, undefined);
  assert.equal(normalized?.action, "unknown");
});
