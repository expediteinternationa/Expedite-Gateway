export type PermissionModule =
  | "applications"
  | "application_gateway"
  | "network_security"
  | "ip_management"
  | "port_management"
  | "waf"
  | "load_balancer"
  | "api_management"
  | "edge_delivery"
  | "traffic_manager"
  | "monitoring";
export type PermissionLevel = "none" | "read" | "operate" | "admin";
export type ModulePermissions = Record<PermissionModule, PermissionLevel>;

export type SessionUser = {
  id: string;
  email: string;
  role: "super_admin" | "network_admin" | "security_admin" | "application_admin" | "monitoring_user" | "custom_user";
  permissions: ModulePermissions;
  mustChangePassword: boolean;
};

export class ApiError extends Error {
  constructor(message: string, public readonly status?: number) {
    super(message);
    this.name = "ApiError";
  }
}

export async function apiRequest<T>(path: string, init: RequestInit = {}): Promise<T> {
  let response: Response;
  try {
    response = await fetch(path, {
      ...init,
      credentials: "include",
      headers: {
        ...(init.body ? { "Content-Type": "application/json" } : {}),
        ...init.headers,
      },
    });
  } catch {
    throw new ApiError("Cannot reach the API. Start the Docker Compose services and try again.");
  }

  if (response.status === 204) return undefined as T;
  const responseText = await response.text();
  let body: { error?: string } & T;
  try {
    body = responseText ? JSON.parse(responseText) as { error?: string } & T : {} as { error?: string } & T;
  } catch {
    throw new ApiError(`The API returned an unreadable response (HTTP ${response.status}).`, response.status);
  }
  if (!response.ok) {
    if (response.status >= 500) {
      throw new ApiError("The API service failed. Check that the backend and database are running.", response.status);
    }
    throw new ApiError(body.error ?? "The API request failed", response.status);
  }
  return body;
}
