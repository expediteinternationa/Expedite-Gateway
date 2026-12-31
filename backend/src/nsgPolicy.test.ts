import assert from "node:assert/strict";
import test from "node:test";
import { evaluateNsgPolicies, ipMatchesPrefix, type AppliedNsgPolicy } from "./nsgPolicy.js";

test("matches IPv4, IPv6, and IPv4-mapped IPv6 CIDRs", () => {
  assert.equal(ipMatchesPrefix("192.0.2.9", "192.0.2.0/24"), true);
  assert.equal(ipMatchesPrefix("192.0.3.9", "192.0.2.0/24"), false);
  assert.equal(ipMatchesPrefix("2001:db8::9", "2001:db8::/32"), true);
  assert.equal(ipMatchesPrefix("::ffff:192.0.2.9", "192.0.2.0/24"), true);
});

test("blocks a matching path even when an IP rule allows the source", () => {
  const policy: AppliedNsgPolicy = {
    deploymentId: "deployment-1",
    snapshot: {
      id: "group-1",
      name: "Production",
      config: { resourceScope: "gateway_ingress", defaultAction: "deny" },
      ipRules: [{
        id: "ip-1",
        name: "Allow HTTPS",
        config: {
          direction: "inbound",
          priority: 1,
          protocol: "tcp",
          sourceAddressPrefix: "192.0.2.0/24",
          sourcePortRange: "*",
          destinationAddressPrefix: "*",
          destinationPortRange: "443",
          action: "allow",
          enabled: true,
        },
      }],
      urlRules: [{
        id: "url-1",
        name: "Block admin",
        config: { direction: "inbound", priority: 2, matchType: "path", matchValue: "/admin/*", action: "block", enabled: true },
      }],
    },
  };
  const policies = new Map([[policy.snapshot.id, policy]]);
  const blocked = evaluateNsgPolicies(policies, {
    sourceIp: "192.0.2.9",
    destinationPort: 443,
    host: "gateway.example.com",
    path: "/admin/users",
    query: "",
    scheme: "https",
  });
  const allowed = evaluateNsgPolicies(policies, {
    sourceIp: "192.0.2.9",
    destinationPort: 443,
    host: "gateway.example.com",
    path: "/health",
    query: "",
    scheme: "https",
  });
  assert.equal(blocked.allowed, false);
  assert.equal(blocked.ruleName, "Block admin");
  assert.equal(allowed.allowed, true);
});
