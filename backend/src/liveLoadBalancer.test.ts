import assert from "node:assert/strict";
import dgram from "node:dgram";
import http from "node:http";
import net from "node:net";
import { setTimeout as delay } from "node:timers/promises";
import test from "node:test";
import { LiveLoadBalancerRuntime, type LiveLoadBalancer, type LiveLoadBalancerRule } from "./liveLoadBalancer.js";
import { LOAD_BALANCER_PORT_END, LOAD_BALANCER_PORT_START } from "./loadBalancerPorts.js";

async function listen(server: net.Server | http.Server, port = 0): Promise<void> {
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, "127.0.0.1", resolve);
  });
}

async function findRuntimePort(used: Set<number>): Promise<number> {
  for (let attempt = 0; attempt < LOAD_BALANCER_PORT_END - LOAD_BALANCER_PORT_START + 1; attempt += 1) {
    const port = LOAD_BALANCER_PORT_START + Math.floor(Math.random() * (LOAD_BALANCER_PORT_END - LOAD_BALANCER_PORT_START + 1));
    if (used.has(port)) continue;
    const probe = net.createServer();
    try {
      await new Promise<void>((resolve, reject) => {
        probe.once("error", reject);
        probe.listen(port, "127.0.0.1", () => probe.close((error) => error ? reject(error) : resolve()));
      });
      used.add(port);
      return port;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "EADDRINUSE") throw error;
    }
  }
  throw new Error("No free listener port is available for the test");
}

async function closeServer(server: net.Server | http.Server): Promise<void> {
  if (!server.listening) return;
  await new Promise<void>((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
}

async function waitForStatus(readStatus: () => string): Promise<void> {
  for (let attempt = 0; attempt < 50; attempt += 1) {
    if (readStatus() === "active") return;
    await delay(20);
  }
  assert.equal(readStatus(), "active");
}

function runtimeLoadBalancer(targets: LiveLoadBalancer["targets"], runtimePorts: LiveLoadBalancer["runtimePorts"]): LiveLoadBalancer {
  return { id: "lb-test", name: "test", algorithm: "round_robin", targets, runtimePorts };
}

test("HTTP listeners route requests to backend targets in round-robin order", async (t) => {
  const first = http.createServer((_request, response) => response.end("first"));
  const second = http.createServer((_request, response) => response.end("second"));
  await Promise.all([listen(first), listen(second)]);
  const firstPort = (first.address() as net.AddressInfo).port;
  const secondPort = (second.address() as net.AddressInfo).port;
  const usedPorts = new Set<number>();
  const runtimePorts = { http: await findRuntimePort(usedPorts), https: await findRuntimePort(usedPorts) };
  const runtime = new LiveLoadBalancerRuntime();
  t.after(async () => {
    runtime.close();
    await Promise.all([closeServer(first), closeServer(second)]);
  });
  runtime.sync([runtimeLoadBalancer([
    { host: "127.0.0.1", port: firstPort, protocol: "http", weight: 1 },
    { host: "127.0.0.1", port: secondPort, protocol: "http", weight: 1 },
  ], runtimePorts)], []);

  await waitForStatus(() => runtime.getStatus().loadBalancers[0]?.httpStatus ?? "starting");
  const request = () => new Promise<string>((resolve, reject) => {
    http.get(`http://127.0.0.1:${runtimePorts.http}/`, (response) => {
      const chunks: Buffer[] = [];
      response.on("data", (chunk: Buffer) => chunks.push(chunk));
      response.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    }).on("error", reject);
  });
  assert.deepEqual(await Promise.all([request(), request(), request(), request()]), ["first", "second", "first", "second"]);
});

test("TCP and UDP rules forward traffic through their assigned listeners", async (t) => {
  const tcpBackend = net.createServer((client) => client.pipe(client));
  await listen(tcpBackend);
  const tcpBackendPort = (tcpBackend.address() as net.AddressInfo).port;
  const udpBackend = dgram.createSocket("udp4");
  await new Promise<void>((resolve, reject) => {
    udpBackend.once("error", reject);
    udpBackend.bind(0, "127.0.0.1", resolve);
  });
  udpBackend.on("message", (message, client) => {
    udpBackend.send(message, client.port, client.address);
  });
  const udpBackendPort = (udpBackend.address() as net.AddressInfo).port;
  const usedPorts = new Set<number>();
  const tcpRuntimePort = await findRuntimePort(usedPorts);
  const udpRuntimePort = await findRuntimePort(usedPorts);
  const runtime = new LiveLoadBalancerRuntime();
  const loadBalancer = runtimeLoadBalancer([
    { host: "127.0.0.1", port: tcpBackendPort, protocol: "tcp", weight: 1 },
  ], { http: await findRuntimePort(usedPorts), https: await findRuntimePort(usedPorts) });
  const rules: LiveLoadBalancerRule[] = [
    { id: "tcp-rule", name: "tcp", loadBalancerId: loadBalancer.id, protocol: "tcp", frontendPort: 1000, backendPort: tcpBackendPort, runtimePort: tcpRuntimePort },
    { id: "udp-rule", name: "udp", loadBalancerId: loadBalancer.id, protocol: "udp", frontendPort: 1001, backendPort: udpBackendPort, runtimePort: udpRuntimePort },
  ];
  t.after(async () => {
    runtime.close();
    await closeServer(tcpBackend);
    udpBackend.close();
  });
  runtime.sync([loadBalancer], rules);

  await waitForStatus(() => runtime.getStatus().rules.every((rule) => rule.status === "active") ? "active" : "starting");
  const tcpResponse = new Promise<string>((resolve, reject) => {
    const client = net.createConnection({ host: "127.0.0.1", port: tcpRuntimePort }, () => client.write("tcp"));
    client.once("data", (data) => {
      client.end();
      resolve(data.toString("utf8"));
    });
    client.once("error", reject);
  });
  const udpResponse = new Promise<string>((resolve, reject) => {
    const client = dgram.createSocket("udp4");
    const timeout = setTimeout(() => {
      client.close();
      reject(new Error("UDP response timed out"));
    }, 2_000);
    client.once("message", (message) => {
      clearTimeout(timeout);
      client.close();
      resolve(message.toString("utf8"));
    });
    client.send(Buffer.from("udp"), udpRuntimePort, "127.0.0.1", (error) => {
      if (error) {
        clearTimeout(timeout);
        client.close();
        reject(error);
      }
    });
  });
  assert.equal(await tcpResponse, "tcp");
  assert.equal(await udpResponse, "udp");
});
