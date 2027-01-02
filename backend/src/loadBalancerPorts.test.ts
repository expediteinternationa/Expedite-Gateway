import assert from "node:assert/strict";
import test from "node:test";
import { LOAD_BALANCER_PORT_END, LOAD_BALANCER_PORT_START, NoRuntimePortsError, withRuntimePorts } from "./loadBalancerPorts.js";

test("runtime ports are assigned uniquely and preserved when available", () => {
  const usedPorts = new Set<number>();
  const loadBalancer = withRuntimePorts("load_balancer", {}, usedPorts);
  assert.deepEqual(loadBalancer.runtimePorts, { http: LOAD_BALANCER_PORT_START, https: LOAD_BALANCER_PORT_START + 1 });
  const rule = withRuntimePorts("load_balancer_rule", { runtimePort: LOAD_BALANCER_PORT_START }, usedPorts);
  assert.equal(rule.runtimePort, LOAD_BALANCER_PORT_START + 2);

  const existing = withRuntimePorts("load_balancer", loadBalancer, new Set<number>());
  assert.deepEqual(existing.runtimePorts, loadBalancer.runtimePorts);
});

test("runtime port allocation reports exhaustion", () => {
  const usedPorts = new Set<number>();
  for (let port = LOAD_BALANCER_PORT_START; port <= LOAD_BALANCER_PORT_END; port += 1) usedPorts.add(port);
  assert.throws(() => withRuntimePorts("load_balancer_rule", {}, usedPorts), NoRuntimePortsError);
});
