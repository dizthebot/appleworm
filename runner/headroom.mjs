// Evidence-preserving Headroom routing for APPLEWORM model runners.
// launchd owns the singleton proxy; runners only health-check and attach.

const DEFAULT_PROXY_URL = "http://127.0.0.1:8787";
const DEFAULT_K3_PROXY_URL = "http://127.0.0.1:8789";

export function isHeadroomEnabled() {
  const value = (process.env.APPLEWORM_HEADROOM || "").toLowerCase();
  return value === "1" || value === "true" || value === "required";
}

export function headroomProxyUrl() {
  return (process.env.APPLEWORM_HEADROOM_URL || DEFAULT_PROXY_URL).replace(/\/+$/, "");
}

export function headroomK3ProxyUrl() {
  return (process.env.APPLEWORM_HEADROOM_K3_URL || DEFAULT_K3_PROXY_URL).replace(/\/+$/, "");
}

export function headroomEnv(provider) {
  const url = headroomProxyUrl();
  if (provider === "anthropic") return { ANTHROPIC_BASE_URL: url, ENABLE_TOOL_SEARCH: "true" };
  if (provider === "openai") return { OPENAI_BASE_URL: `${url}/v1` };
  // Route Kimi K3 through the dedicated headroom K3 proxy for caching and
  // token accounting. The proxy forwards to the Moonshot OpenAI-compatible
  // endpoint and supplies the API key from ~/.appleworm_k3_key.
  if (provider === "k3") return { APPLEWORM_K3_BASE_URL: `${headroomK3ProxyUrl()}/v1` };
  return {};
}

export async function proxyReachable(url, timeoutMs = 5000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetch(`${url}/readyz`, { signal: controller.signal });
    return response.ok;
  } catch {
    return false;
  } finally {
    clearTimeout(timer);
  }
}

export async function ensureHeadroomProxy(provider) {
  if (!isHeadroomEnabled()) return {};
  const url = provider === "k3" ? headroomK3ProxyUrl() : headroomProxyUrl();
  if (await proxyReachable(url)) {
    console.log(`[headroom] proxy ready at ${url} provider=${provider}`);
    return headroomEnv(provider);
  }
  const message = `[headroom] proxy unreachable at ${url}`;
  if ((process.env.APPLEWORM_HEADROOM || "").toLowerCase() === "required") {
    throw new Error(message);
  }
  console.warn(`${message}; falling back to direct ${provider} traffic`);
  return {};
}
