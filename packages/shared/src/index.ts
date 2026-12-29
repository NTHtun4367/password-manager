export {
  API_PREFIX,
  API_VERSION,
  apiErrorCodeSchema,
  apiErrorResponseSchema,
  type ApiErrorCode,
  type ApiErrorResponse,
} from "./api.js";

export {
  DESKTOP_IPC_CHANNELS,
  desktopAppInfoSchema,
  type DesktopAppInfo,
  type DesktopBridge,
  type DesktopIpcChannel,
} from "./desktop.js";

export {
  dependencyStatusSchema,
  healthResponseSchema,
  healthStatusSchema,
  type DependencyStatus,
  type HealthResponse,
  type HealthStatus,
} from "./health.js";
