"use strict";

const minRefreshInterval = 5000;
const maxRefreshInterval = 300000;
const defaultRefreshInterval = 15000;
const requestTimeout = 12000;
const exportTimeout = 180000;
const exportRevokeDelay = 60000;
const etagCacheMaxEntries = 64;
const historicalRangeMarginMs = 60000;
const slowPanelTtlShort = 30000;
const slowPanelTtlLong = 60000;
const syncChannelName = "sing-box-audit-sync";
const tabId = `${Math.random().toString(36).slice(2)}${Date.now().toString(36)}`;

const state = {
  token: sessionStorage.getItem("auditToken") || "", range: "24h", customStart: "", customEnd: "",
  page: 1, pages: 1, usagePage: 1, usagePages: 1, configUsagePage: 1, configUsagePages: 1,
  timer: null, refreshInterval: defaultRefreshInterval, consecutiveFailures: 0,
  lastDashboardAt: 0, bootReady: false, authRequired: false, healthLoaded: false,
  dashboardLoading: false, detailsLoading: false,
  dashboardRequestId: 0, dashboardController: null,
  detailRequestId: 0, detailController: null,
  activeRecordTab: "connections", optionsRangeKey: "",
  slowPanelCache: { rangeKey: "", activityAt: 0, flowAt: 0, destinationsAt: 0 },
  lastDashboardSnapshots: { rangeKey: "", summary: null, series: null, destinations: null, activity: null, flow: null, configs: null },
  renderedKeys: {
    summary: "", series: "", destinations: "", activity: "", flow: "", configs: "",
    connections: "", usage: "", configUsage: "", options: "",
  },
  series: [], flowItems: [], chartHover: null, chartHoverFrame: null,
};
const $ = (id) => document.getElementById(id);
const rangeLabels = { "1h": "最近 1 小时", "6h": "最近 6 小时", "24h": "最近 24 小时", "7d": "最近 7 天", "30d": "最近 30 天", all: "全部时间" };
const svgNamespace = "http://www.w3.org/2000/svg";
const htmlEscapeMap = { "&": "&amp;", "<": "&lt;", ">": "&gt;", "\"": "&quot;", "'": "&#39;" };
// 复用模块级 Intl 单例，避免在表格与图表热路径中反复构造 ICU formatter。
const timeFormatter = new Intl.DateTimeFormat("zh-CN", {
  month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false,
});
const numberFormatter = new Intl.NumberFormat("zh-CN");
const chartTimeFormatter = new Intl.DateTimeFormat("zh-CN", { hour: "2-digit", minute: "2-digit", hour12: false });
const chartDateFormatter = new Intl.DateTimeFormat("zh-CN", { month: "2-digit", day: "2-digit" });
const etagCache = new Map();
const inFlightExports = new Set();

function createSyncChannel() {
  if (typeof window.BroadcastChannel !== "function") return null;
  try {
    return new window.BroadcastChannel(syncChannelName);
  } catch (_ignored) {
    return null;
  }
}

const syncChannel = createSyncChannel();

function formatNumber(value) {
  const number = Number(value);
  return numberFormatter.format(Number.isFinite(number) ? number : 0);
}

function parseLocalDate(value) {
  if (!value) return null;
  const date = value instanceof Date ? value : new Date(value);
  return Number.isNaN(date.getTime()) ? null : date;
}

function clearEtagCache() {
  etagCache.clear();
}

function getCachedEtag(key) {
  const entry = etagCache.get(key);
  if (!entry) return null;
  etagCache.delete(key);
  etagCache.set(key, entry);
  return entry;
}

function setCachedEtag(key, etag, data) {
  if (!etag) return;
  if (etagCache.has(key)) etagCache.delete(key);
  etagCache.set(key, { etag, data });
  while (etagCache.size > etagCacheMaxEntries) {
    const oldestKey = etagCache.keys().next().value;
    etagCache.delete(oldestKey);
  }
}

function resetPanelCaches() {
  state.optionsRangeKey = "";
  state.slowPanelCache = { rangeKey: "", activityAt: 0, flowAt: 0, destinationsAt: 0 };
  state.lastDashboardSnapshots = { rangeKey: "", summary: null, series: null, destinations: null, activity: null, flow: null, configs: null };
  Object.keys(state.renderedKeys).forEach((key) => { state.renderedKeys[key] = ""; });
}

function formatBytes(value, suffix = "") {
  let number = Number(value) || 0;
  const units = ["B", "KB", "MB", "GB", "TB", "PB"];
  let unit = 0;
  while (Math.abs(number) >= 1024 && unit < units.length - 1) { number /= 1024; unit += 1; }
  const digits = unit === 0 ? 0 : number >= 100 ? 0 : number >= 10 ? 1 : 2;
  return `${number.toFixed(digits)} ${units[unit]}${suffix}`;
}

function formatTime(value) {
  const date = parseLocalDate(value);
  if (!date) return "—";
  return timeFormatter.format(date);
}

function localInputValue(date) {
  const offset = date.getTimezoneOffset() * 60000;
  return new Date(date.getTime() - offset).toISOString().slice(0, 16);
}

function timeParams() {
  const params = new URLSearchParams({ range: state.range === "custom" ? "24h" : state.range });
  if (state.range === "custom" && state.customStart && state.customEnd) {
    const startDate = parseLocalDate(state.customStart);
    const endDate = parseLocalDate(state.customEnd);
    if (startDate && endDate) {
      params.set("start", startDate.toISOString());
      params.set("end", endDate.toISOString());
    }
  }
  return params;
}

function timeLabel() {
  if (state.range !== "custom") return rangeLabels[state.range] || rangeLabels["24h"];
  return `${formatTime(state.customStart)} 至 ${formatTime(state.customEnd)}`;
}

function escapeHtml(value) {
  return value == null ? "" : String(value).replace(/[&<>"']/g, (char) => htmlEscapeMap[char]);
}

function shortLabel(value, length = 16) {
  const label = String(value || "—");
  return label.length > length ? `${label.slice(0, length - 1)}…` : label;
}

function parseRetryAfterMs(headerValue) {
  if (!headerValue) return 0;
  const trimmed = String(headerValue).trim();
  if (!trimmed) return 0;
  const seconds = Number(trimmed);
  if (Number.isFinite(seconds) && seconds > 0) {
    return Math.min(maxRefreshInterval, Math.ceil(seconds * 1000));
  }
  const timestamp = Date.parse(trimmed);
  if (Number.isFinite(timestamp)) {
    return Math.min(maxRefreshInterval, Math.max(0, timestamp - Date.now()));
  }
  return 0;
}

function isCancelledError(error) {
  return Boolean(error && error.cancelled);
}

function failureMessage(error) {
  const message = String((error && error.message) || "");
  if (error && error.name === "AbortError") return "请求超时";
  if (/failed to fetch|networkerror|load failed|network error/i.test(message)) return "无法连接审计服务";
  return message || "无法连接审计服务";
}

function runAction(promise) {
  promise.catch((error) => {
    if (!isCancelledError(error)) toast(failureMessage(error));
  });
}

function createAbortError(cancelled) {
  const error = new Error(cancelled ? "请求已取消" : "请求超时");
  error.name = "AbortError";
  error.cancelled = Boolean(cancelled);
  return error;
}

function stopRefreshTimer() {
  if (state.timer) {
    window.clearTimeout(state.timer);
    state.timer = null;
  }
}

function abortDetailRequest() {
  state.detailRequestId += 1;
  if (state.detailController) {
    state.detailController.abort();
    state.detailController = null;
  }
  state.detailsLoading = false;
}

function handleUnauthorized() {
  sessionStorage.removeItem("auditToken");
  state.token = "";
  state.authRequired = true;
  clearEtagCache();
  resetPanelCaches();
  stopRefreshTimer();
  abortDetailRequest();
  showTokenDialog();
}

async function fetchJsonWithTimeout(path, fetchOptions = {}, timeout = requestTimeout) {
  const controller = new AbortController();
  let timedOut = false;
  const timer = window.setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, timeout);
  try {
    let response;
    try {
      response = await fetch(path, { ...fetchOptions, cache: "no-store", signal: controller.signal });
    } catch (error) {
      if (timedOut) throw createAbortError(false);
      throw new Error(failureMessage(error));
    }
    let body = null;
    try {
      body = await response.json();
    } catch (error) {
      if (timedOut) throw createAbortError(false);
      if (error && error.name === "AbortError") throw createAbortError(false);
      body = null;
    }
    return { response, body };
  } finally {
    window.clearTimeout(timer);
  }
}

async function api(path, options = {}) {
  const {
    signal: externalSignal,
    timeout = requestTimeout,
    useEtag = true,
    withMeta = false,
    ...fetchOptions
  } = options;
  const method = String(fetchOptions.method || "GET").toUpperCase();
  const allowEtag = useEtag && method === "GET";
  const requestToken = state.token;
  const cached = allowEtag ? getCachedEtag(path) : null;
  const headers = new Headers(fetchOptions.headers || {});
  if (requestToken) headers.set("Authorization", `Bearer ${requestToken}`);
  if (cached && cached.etag && !headers.has("If-None-Match")) {
    headers.set("If-None-Match", cached.etag);
  }
  const controller = new AbortController();
  let timedOut = false;
  let externallyAborted = Boolean(externalSignal && externalSignal.aborted);
  const onExternalAbort = () => {
    externallyAborted = true;
    controller.abort();
  };
  if (externalSignal) {
    if (externalSignal.aborted) {
      throw createAbortError(true);
    }
    externalSignal.addEventListener("abort", onExternalAbort, { once: true });
  }
  const timer = window.setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, timeout);
  try {
    let response;
    try {
      response = await fetch(path, {
        ...fetchOptions,
        method,
        headers,
        cache: allowEtag ? "no-cache" : "no-store",
        signal: controller.signal,
      });
    } catch (error) {
      if (externallyAborted) throw createAbortError(true);
      if (timedOut) throw createAbortError(false);
      throw new Error(failureMessage(error));
    }
    if (response.status === 304 && cached) {
      const nextEtag = response.headers.get("ETag") || cached.etag;
      if (requestToken === state.token) setCachedEtag(path, nextEtag, cached.data);
      return withMeta ? { data: cached.data, notModified: true } : cached.data;
    }
    if (response.status === 401) {
      handleUnauthorized();
      const error = new Error("访问令牌无效");
      error.unauthorized = true;
      throw error;
    }
    if (response.status === 429) {
      const error = new Error("请求过于频繁，已自动降频");
      error.status = 429;
      error.retryAfterMs = parseRetryAfterMs(response.headers.get("Retry-After"));
      throw error;
    }
    if (response.status === 503) {
      const error = new Error("审计服务繁忙，已自动降频");
      error.status = 503;
      error.retryAfterMs = parseRetryAfterMs(response.headers.get("Retry-After"));
      throw error;
    }
    if (!response.ok) {
      const error = new Error(`请求失败 (${response.status})`);
      error.status = response.status;
      throw error;
    }
    // 超时与外部取消监听需覆盖读体阶段，防止流中断永久挂死或误报无效数据。
    let payload;
    try {
      payload = await response.json();
    } catch (error) {
      if (externallyAborted) throw createAbortError(true);
      if (timedOut) throw createAbortError(false);
      if (error && error.name === "AbortError") {
        throw createAbortError(Boolean(externalSignal && externalSignal.aborted));
      }
      throw new Error("审计服务返回了无效数据");
    }
    if (allowEtag && requestToken === state.token) {
      const etag = response.headers.get("ETag");
      if (etag) setCachedEtag(path, etag, payload);
    }
    return withMeta ? { data: payload, notModified: false } : payload;
  } finally {
    window.clearTimeout(timer);
    if (externalSignal) externalSignal.removeEventListener("abort", onExternalAbort);
  }
}

function showTokenDialog(message = "") {
  $("tokenError").textContent = message;
  const dialog = $("tokenDialog");
  if (!dialog.open) dialog.showModal();
}

function applyRefreshInterval(seconds) {
  const value = Number(seconds);
  if (!Number.isFinite(value) || value <= 0) return;
  state.refreshInterval = Math.min(maxRefreshInterval, Math.max(minRefreshInterval, value * 1000));
}

function isHistoricalCustomRange() {
  if (state.range !== "custom" || !state.customEnd) return false;
  const endDate = parseLocalDate(state.customEnd);
  return Boolean(endDate && endDate.getTime() < Date.now() - historicalRangeMarginMs);
}

function isUnauthenticatedLocked() {
  const dialog = $("tokenDialog");
  return (!state.token && Boolean(dialog && dialog.open)) || (state.authRequired && !state.token);
}

function canAutoPoll() {
  if (!state.bootReady || document.hidden) return false;
  if (isUnauthenticatedLocked()) return false;
  if (isHistoricalCustomRange()) return false;
  return true;
}

function computeBackoffDelay(retryAfterMs = 0) {
  const base = Math.min(
    maxRefreshInterval,
    state.refreshInterval * (2 ** Math.min(state.consecutiveFailures, 6)),
  );
  const jittered = Math.round(base * (0.8 + 0.4 * Math.random()));
  return Math.min(maxRefreshInterval, Math.max(minRefreshInterval, jittered, Number(retryAfterMs) || 0));
}

function scheduleNextRefresh(outcome, elapsed = 0) {
  if (!canAutoPoll()) {
    stopRefreshTimer();
    return;
  }
  if (outcome && outcome.unauthorized) {
    stopRefreshTimer();
    return;
  }
  if (outcome && outcome.cancelled) return;
  if (outcome && !outcome.ok) {
    state.consecutiveFailures += 1;
    startRefreshTimer(computeBackoffDelay(outcome.retryAfterMs));
    return;
  }
  state.consecutiveFailures = 0;
  const delay = elapsed > state.refreshInterval
    ? Math.min(maxRefreshInterval, elapsed * 2)
    : state.refreshInterval;
  startRefreshTimer(delay);
}

async function ensureHealthLoaded() {
  if (state.healthLoaded) return { ok: true, unauthorized: false, retryAfterMs: 0 };
  const { response, body } = await fetchJsonWithTimeout("/api/health");
  if (response.status === 429 || response.status === 503) {
    const error = new Error(response.status === 429 ? "请求过于频繁，已自动降频" : "审计服务繁忙，已自动降频");
    error.status = response.status;
    error.retryAfterMs = parseRetryAfterMs(response.headers.get("Retry-After"));
    throw error;
  }
  if (!response.ok) throw new Error(`请求失败 (${response.status})`);
  if (!body || typeof body !== "object") throw new Error("审计服务返回了无效数据");
  state.healthLoaded = true;
  state.authRequired = Boolean(body.auth_required);
  applyRefreshInterval(body.refresh_interval);
  if (state.authRequired && !state.token) {
    showTokenDialog();
    return { ok: false, unauthorized: true, retryAfterMs: 0 };
  }
  return { ok: true, unauthorized: false, retryAfterMs: 0 };
}

function startRefreshTimer(delay = state.refreshInterval) {
  stopRefreshTimer();
  if (!canAutoPoll()) return;
  const waitMs = Math.max(0, Number(delay) || 0);
  state.timer = window.setTimeout(async () => {
    state.timer = null;
    if (!canAutoPoll()) return;
    const started = Date.now();
    let outcome = { ok: false, unauthorized: false, retryAfterMs: 0, cancelled: false };
    try {
      const healthOutcome = await ensureHealthLoaded();
      if (healthOutcome.unauthorized) {
        outcome = healthOutcome;
        return;
      }
      outcome = await loadDashboard(false, { force: false });
    } catch (error) {
      if (isCancelledError(error)) {
        outcome = { ok: true, unauthorized: false, retryAfterMs: 0, cancelled: true };
      } else {
        outcome = {
          ok: false,
          unauthorized: Boolean(error && error.unauthorized),
          retryAfterMs: Number(error && error.retryAfterMs) || 0,
          cancelled: false,
        };
        if (!outcome.unauthorized) setServiceHealth(failureMessage(error));
      }
    } finally {
      if (!outcome.cancelled) {
        scheduleNextRefresh(outcome, Date.now() - started);
      }
    }
  }, waitMs);
}

async function triggerManualDashboard(showNotice) {
  stopRefreshTimer();
  const started = Date.now();
  let outcome = { ok: false, unauthorized: false, retryAfterMs: 0, cancelled: false };
  try {
    const healthOutcome = await ensureHealthLoaded();
    if (healthOutcome.unauthorized) {
      outcome = healthOutcome;
      return outcome;
    }
    outcome = await loadDashboard(showNotice, { force: true });
    return outcome;
  } catch (error) {
    if (isCancelledError(error)) {
      outcome = { ok: true, unauthorized: false, retryAfterMs: 0, cancelled: true };
      return outcome;
    }
    outcome = {
      ok: false,
      unauthorized: Boolean(error && error.unauthorized),
      retryAfterMs: Number(error && error.retryAfterMs) || 0,
      cancelled: false,
    };
    if (!outcome.unauthorized) {
      const message = failureMessage(error);
      setServiceHealth(message);
      if (showNotice) toast(message);
    }
    return outcome;
  } finally {
    if (!outcome.cancelled) {
      scheduleNextRefresh(outcome, Date.now() - started);
    }
  }
}

document.addEventListener("visibilitychange", () => {
  if (document.hidden) {
    stopRefreshTimer();
    return;
  }
  if (!canAutoPoll() || state.dashboardLoading) return;
  if (state.consecutiveFailures > 0) {
    startRefreshTimer(computeBackoffDelay(0));
    return;
  }
  const age = state.lastDashboardAt ? Date.now() - state.lastDashboardAt : state.refreshInterval;
  if (age < state.refreshInterval) {
    startRefreshTimer(state.refreshInterval - age);
    return;
  }
  startRefreshTimer(0);
});

let lastToast = { message: "", at: 0 };
let toastTimer = null;

function toast(message) {
  const text = String(message || "");
  const now = Date.now();
  if (text === lastToast.message && now - lastToast.at < 5000) return;
  lastToast = { message: text, at: now };
  const element = $("toast");
  element.textContent = text;
  element.classList.add("show");
  if (toastTimer) window.clearTimeout(toastTimer);
  toastTimer = window.setTimeout(() => {
    toastTimer = null;
    element.classList.remove("show");
  }, 2200);
}

function collectorDetail(collector) {
  const reason = (collector && collector.last_error) || "无法连接 sing-box API";
  const failures = Number(collector && collector.failures) || 0;
  return failures > 1 ? `${reason} · 已连续失败 ${failures} 次，重试中` : reason;
}

function setHealth(collector) {
  const safeCollector = collector && typeof collector === "object" ? collector : null;
  const element = $("health");
  const connected = Boolean(safeCollector && safeCollector.connected);
  const interval = Number(safeCollector && safeCollector.interval);
  const intervalCopy = Number.isFinite(interval) && interval > 0 ? `每 ${interval} 秒` : "定时";
  const detail = connected ? `${intervalCopy}采集` : collectorDetail(safeCollector);
  element.className = `health ${connected ? "ok" : "error"}`;
  const label = element.querySelector("span");
  if (label) label.textContent = connected ? "采集正常" : "采集异常";
  element.title = detail;
  $("collectorStatus").textContent = connected ? "采集正常" : "采集异常";
  $("collectorCopy").textContent = connected ? `所有节点正常 · ${intervalCopy}更新` : detail;
  const pulsePanel = document.querySelector(".pulse-panel");
  if (pulsePanel) pulsePanel.classList.toggle("error", !connected);
}

function setServiceHealth(message) {
  const element = $("health");
  element.className = "health error";
  const label = element.querySelector("span");
  if (label) label.textContent = "服务异常";
  element.title = message || "无法连接审计服务";
}

function renderSummary(data) {
  if (!data || typeof data !== "object") return;
  const total = Math.max(0, Number(data.total) || 0);
  const download = Math.max(0, Number(data.download) || 0);
  const upload = Math.max(0, Number(data.upload) || 0);
  const downloadSpeed = Math.max(0, Number(data.download_speed) || 0);
  const uploadSpeed = Math.max(0, Number(data.upload_speed) || 0);
  const downloadPercent = total ? download / total * 100 : 50;
  $("totalTraffic").textContent = formatBytes(total);
  $("downloadTraffic").textContent = formatBytes(download);
  $("uploadTraffic").textContent = formatBytes(upload);
  $("activeConnections").textContent = formatNumber(data.active_connections);
  $("allConnections").textContent = formatNumber(data.connections);
  $("uniqueClients").textContent = formatNumber(data.unique_clients);
  $("uniqueDestinations").textContent = formatNumber(data.unique_destinations);
  $("downRate").textContent = formatBytes(downloadSpeed, "/s");
  $("upRate").textContent = formatBytes(uploadSpeed, "/s");
  $("liveRate").textContent = formatBytes(uploadSpeed + downloadSpeed, "/s");
  $("downloadShare").style.width = `${downloadPercent}%`;
  $("uploadShare").style.width = `${100 - downloadPercent}%`;
  $("rangeCopy").textContent = timeLabel();
  setHealth(data.collector);
}

function cancelHoverFrame() {
  if (state.chartHoverFrame != null) {
    window.cancelAnimationFrame(state.chartHoverFrame);
    state.chartHoverFrame = null;
  }
}

function drawTrafficChart(points = state.series, hoverIndex = state.chartHover) {
  state.series = Array.isArray(points) ? points.filter((point) => point && typeof point === "object") : [];
  const canvas = $("trafficChart");
  const empty = $("emptyChart");
  const rect = canvas.getBoundingClientRect();
  const dpr = Math.min(window.devicePixelRatio || 1, 2);
  const targetWidth = Math.max(1, Math.floor(rect.width * dpr));
  const targetHeight = Math.max(1, Math.floor(rect.height * dpr));
  // 尺寸未变化时不重置 canvas.width/height，避免频繁重建底层绘图缓冲区。
  if (canvas.width !== targetWidth || canvas.height !== targetHeight) {
    canvas.width = targetWidth;
    canvas.height = targetHeight;
  }
  const context = canvas.getContext("2d");
  context.setTransform(dpr, 0, 0, dpr, 0, 0);
  const width = rect.width;
  const height = rect.height;
  const pad = { top: 16, right: 14, bottom: 27, left: 52 };
  context.clearRect(0, 0, width, height);
  let max = 0;
  for (let index = 0; index < state.series.length; index += 1) {
    const point = state.series[index];
    const upload = Math.max(0, Number(point.upload) || 0);
    const download = Math.max(0, Number(point.download) || 0);
    if (upload > max) max = upload;
    if (download > max) max = download;
  }
  if (!state.series.length || max <= 0) {
    empty.hidden = false;
    return;
  }
  empty.hidden = true;
  const baseline = height - pad.bottom;
  const x = (index) => pad.left + index * (width - pad.left - pad.right) / Math.max(1, state.series.length - 1);
  const y = (value) => pad.top + (1 - Math.max(0, Number(value) || 0) / max) * (height - pad.top - pad.bottom);
  context.font = "9px ui-monospace, monospace";
  context.textAlign = "left";
  context.lineWidth = 1;
  for (let index = 0; index <= 4; index += 1) {
    const gridY = pad.top + index * (height - pad.top - pad.bottom) / 4;
    context.strokeStyle = "rgba(37,57,91,.09)";
    context.beginPath();
    context.moveTo(pad.left, gridY);
    context.lineTo(width - pad.right, gridY);
    context.stroke();
    context.fillStyle = "#7a8498";
    context.fillText(formatBytes(max * (4 - index) / 4), 0, gridY + 3);
  }

  const series = [
    { key: "download", color: "#3568d4", fill: "rgba(53,104,212,.2)" },
    { key: "upload", color: "#3a9de0", fill: "rgba(58,157,224,.13)" },
  ];
  series.forEach(({ key, color, fill }) => {
    context.beginPath();
    context.moveTo(x(0), baseline);
    state.series.forEach((point, index) => context.lineTo(x(index), y(point[key])));
    context.lineTo(x(state.series.length - 1), baseline);
    context.closePath();
    const gradient = context.createLinearGradient(0, pad.top, 0, baseline);
    gradient.addColorStop(0, fill);
    gradient.addColorStop(1, "rgba(255,255,255,0)");
    context.fillStyle = gradient;
    context.fill();
    context.beginPath();
    state.series.forEach((point, index) => index ? context.lineTo(x(index), y(point[key])) : context.moveTo(x(index), y(point[key])));
    context.strokeStyle = color;
    context.lineWidth = 1.8;
    context.lineJoin = "round";
    context.lineCap = "round";
    context.stroke();
  });

  const labelCount = Math.min(6, state.series.length);
  const useTimeLabel = state.range === "1h" || state.range === "6h" || state.range === "24h";
  for (let index = 0; index < labelCount; index += 1) {
    const pointIndex = Math.round(index * (state.series.length - 1) / Math.max(1, labelCount - 1));
    const ts = Number(state.series[pointIndex].ts);
    const date = Number.isFinite(ts) ? parseLocalDate(ts * 1000) : null;
    const label = date ? (useTimeLabel ? chartTimeFormatter.format(date) : chartDateFormatter.format(date)) : "—";
    context.fillStyle = "#7a8498";
    context.textAlign = index === 0 ? "left" : index === labelCount - 1 ? "right" : "center";
    context.fillText(label, x(pointIndex), height - 4);
  }

  if (hoverIndex != null && state.series[hoverIndex]) {
    const hoverX = x(hoverIndex);
    context.strokeStyle = "rgba(53,104,212,.3)";
    context.lineWidth = 1;
    context.beginPath();
    context.moveTo(hoverX, pad.top);
    context.lineTo(hoverX, baseline);
    context.stroke();
    series.forEach(({ key, color }) => {
      context.fillStyle = "#fff";
      context.strokeStyle = color;
      context.lineWidth = 2;
      context.beginPath();
      context.arc(hoverX, y(state.series[hoverIndex][key]), 4, 0, Math.PI * 2);
      context.fill();
      context.stroke();
    });
  }
}

function renderDestinations(items) {
  const container = $("destinations");
  const sorted = (Array.isArray(items) ? items : [])
    .filter((item) => item && typeof item === "object")
    .map((item) => {
      const upload = Math.max(0, Number(item.upload) || 0);
      const download = Math.max(0, Number(item.download) || 0);
      return { name: item.name, upload, download, total: upload + download };
    })
    .filter((item) => item.total > 0)
    .sort((a, b) => b.total - a.total);
  container.replaceChildren();
  if (!sorted.length) {
    const empty = document.createElement("div");
    empty.className = "visual-empty";
    empty.textContent = "暂无目标记录";
    container.append(empty);
    return;
  }
  const rows = [[], []];
  const sums = [0, 0];
  sorted.forEach((item) => {
    const rowIndex = sums[0] <= sums[1] ? 0 : 1;
    rows[rowIndex].push(item);
    sums[rowIndex] += item.total;
  });
  const grandTotal = sums[0] + sums[1];
  const colors = ["#315fca", "#3e70d6", "#557fe0", "#6689e3", "#7897e6", "#8ba7e8", "#9ab3ea", "#a9beeb"];
  const fragment = document.createDocumentFragment();
  rows.filter((row) => row.length).forEach((row, rowIndex) => {
    const rowElement = document.createElement("div");
    rowElement.className = "treemap-row";
    const rowTotal = sums[rowIndex] || 1;
    row.forEach((item, itemIndex) => {
      const total = item.total;
      const cell = document.createElement("div");
      cell.className = "treemap-cell";
      cell.style.flexGrow = String(Math.max(1, total / rowTotal * 100));
      cell.style.flexBasis = "0";
      cell.style.background = colors[(itemIndex + rowIndex * 3) % colors.length];
      cell.title = `${item.name || "未知目标"} · ${formatBytes(total)}`;
      const name = document.createElement("strong");
      name.textContent = item.name || "未知目标";
      const value = document.createElement("small");
      value.textContent = `${(total / grandTotal * 100).toFixed(1)}% · ${formatBytes(total)}`;
      cell.append(name, value);
      rowElement.append(cell);
    });
    fragment.append(rowElement);
  });
  container.append(fragment);
}

function renderConfigChart(items) {
  const container = $("configChart");
  const rows = (Array.isArray(items) ? items : [])
    .filter((item) => item && typeof item === "object")
    .map((item) => ({
      config_name: item.config_name,
      total: Math.max(0, Number(item.total) || 0),
      download: Math.max(0, Number(item.download) || 0),
      upload: Math.max(0, Number(item.upload) || 0),
    }))
    .filter((item) => item.total > 0)
    .slice(0, 6);
  container.replaceChildren();
  if (!rows.length) {
    const empty = document.createElement("div");
    empty.className = "visual-empty";
    empty.textContent = "等待配置流量数据";
    container.append(empty);
    return;
  }
  const maximum = Math.max(...rows.map((item) => item.total), 1);
  const fragment = document.createDocumentFragment();
  rows.forEach((item) => {
    const row = document.createElement("div");
    row.className = "config-row";
    const name = document.createElement("span");
    name.className = "config-name";
    name.textContent = item.config_name || "未识别";
    name.title = item.config_name || "未识别";
    const track = document.createElement("span");
    track.className = "config-track";
    track.style.width = `${Math.max(2, item.total / maximum * 100)}%`;
    track.title = `下载 ${formatBytes(item.download)} · 上传 ${formatBytes(item.upload)}`;
    const download = document.createElement("i");
    const upload = document.createElement("b");
    download.style.width = `${item.total ? item.download / item.total * 100 : 50}%`;
    upload.style.width = `${item.total ? item.upload / item.total * 100 : 50}%`;
    track.append(download, upload);
    const total = document.createElement("span");
    total.className = "config-total";
    total.textContent = formatBytes(item.total);
    row.append(name, track, total);
    fragment.append(row);
  });
  container.append(fragment);
}

function renderHeatmap(cells) {
  const container = $("heatmap");
  const values = new Map();
  let maximum = 0;
  if (Array.isArray(cells)) {
    for (let index = 0; index < cells.length; index += 1) {
      const cell = cells[index];
      if (!cell || typeof cell !== "object") continue;
      const total = Math.max(0, Number(cell.total) || 0);
      values.set(`${cell.weekday}:${cell.hour}`, total);
      if (total > maximum) maximum = total;
    }
  }
  if (!values.size || maximum <= 0) {
    container.replaceChildren();
    const empty = document.createElement("div");
    empty.className = "visual-empty";
    empty.textContent = "等待时间分布数据";
    container.append(empty);
    return;
  }
  const fragment = document.createDocumentFragment();
  const blank = document.createElement("span");
  blank.className = "heatmap-hour";
  fragment.append(blank);
  for (let hour = 0; hour < 24; hour += 1) {
    const label = document.createElement("span");
    label.className = "heatmap-hour";
    label.textContent = hour % 3 === 0 ? String(hour).padStart(2, "0") : "";
    fragment.append(label);
  }
  const weekdays = [[1, "周一"], [2, "周二"], [3, "周三"], [4, "周四"], [5, "周五"], [6, "周六"], [0, "周日"]];
  weekdays.forEach(([day, dayLabel]) => {
    const label = document.createElement("span");
    label.className = "heatmap-label";
    label.textContent = dayLabel;
    fragment.append(label);
    for (let hour = 0; hour < 24; hour += 1) {
      const value = values.get(`${day}:${hour}`) || 0;
      const cell = document.createElement("span");
      cell.className = "heatmap-cell";
      const intensity = value ? .12 + value / maximum * .88 : 0;
      cell.style.background = value ? `rgba(53,104,212,${intensity.toFixed(2)})` : "#eef2f8";
      cell.title = `${dayLabel} ${String(hour).padStart(2, "0")}:00 · ${formatBytes(value)}`;
      cell.setAttribute("aria-label", cell.title);
      fragment.append(cell);
    }
  });
  container.replaceChildren(fragment);
}

function svgElement(name, attributes = {}, text = "") {
  const element = document.createElementNS(svgNamespace, name);
  Object.entries(attributes).forEach(([key, value]) => element.setAttribute(key, String(value)));
  if (text) element.textContent = text;
  return element;
}

function renderFlow(items = state.flowItems) {
  state.flowItems = Array.isArray(items) ? items.filter((item) => item && typeof item === "object") : [];
  const svg = $("flowChart");
  const empty = $("flowEmpty");
  if (!state.flowItems.length || !state.flowItems.some((item) => (Number(item.total) || 0) > 0)) {
    svg.replaceChildren();
    empty.hidden = false;
    return;
  }
  // 先读取布局尺寸再写入 DOM，避免强制同步回流。
  const rect = svg.getBoundingClientRect();
  empty.hidden = true;
  const width = Math.max(600, rect.width);
  const height = Math.max(230, rect.height);
  svg.setAttribute("viewBox", `0 0 ${width} ${height}`);
  const stages = ["source", "config", "route", "target"];
  const stageLabels = ["来源 IP", "配置", "路由", "目标"];
  const stageColors = ["#3568d4", "#6d68d8", "#ef9b3d", "#3a9de0"];
  const columns = stages.map(() => new Map());
  const links = new Map();
  state.flowItems.forEach((item) => {
    const total = Math.max(0, Number(item.total) || 0);
    const nodes = stages.map((stage, index) => {
      const label = item[stage] || "未识别";
      const id = `${stage}:${label}`;
      if (!columns[index].has(id)) columns[index].set(id, { id, label, value: 0, stage: index });
      const node = columns[index].get(id);
      node.value += total;
      return node;
    });
    for (let index = 0; index < nodes.length - 1; index += 1) {
      const key = `${nodes[index].id}\u0000${nodes[index + 1].id}`;
      if (!links.has(key)) links.set(key, { from: nodes[index].id, to: nodes[index + 1].id, value: 0, stage: index });
      links.get(key).value += total;
    }
  });
  const xPositions = [10, width * .28, width * .55, width * .8];
  const nodeWidth = 9;
  const nodePositions = new Map();
  const fragment = document.createDocumentFragment();
  columns.forEach((column, columnIndex) => {
    const nodes = [...column.values()].sort((a, b) => b.value - a.value);
    const top = 29;
    const bottom = 10;
    const gap = 7;
    const usable = Math.max(1, height - top - bottom - Math.max(0, nodes.length - 1) * gap);
    const minimum = Math.min(15, usable / Math.max(1, nodes.length));
    const extra = Math.max(0, usable - minimum * nodes.length);
    const total = nodes.reduce((sum, node) => sum + node.value, 0) || 1;
    let y = top;
    nodes.forEach((node) => {
      const nodeHeight = minimum + extra * node.value / total;
      nodePositions.set(node.id, { ...node, x: xPositions[columnIndex], y, width: nodeWidth, height: nodeHeight });
      y += nodeHeight + gap;
    });
    fragment.append(svgElement("text", { x: xPositions[columnIndex], y: 12, fill: "#6f788b", "font-size": 8, "font-weight": 700 }, stageLabels[columnIndex]));
  });

  let maximumLink = 1;
  links.forEach((link) => { if (link.value > maximumLink) maximumLink = link.value; });
  links.forEach((link) => {
    const from = nodePositions.get(link.from);
    const to = nodePositions.get(link.to);
    if (!from || !to) return;
    const startX = from.x + from.width;
    const endX = to.x;
    const startY = from.y + from.height / 2;
    const endY = to.y + to.height / 2;
    const curve = Math.max(24, (endX - startX) * .48);
    const path = svgElement("path", {
      d: `M ${startX} ${startY} C ${startX + curve} ${startY}, ${endX - curve} ${endY}, ${endX} ${endY}`,
      fill: "none", stroke: stageColors[link.stage], "stroke-opacity": .17,
      "stroke-width": Math.max(1.5, link.value / maximumLink * 13), "stroke-linecap": "round",
    });
    path.append(svgElement("title", {}, formatBytes(link.value)));
    fragment.append(path);
  });
  columns.forEach((column, columnIndex) => {
    column.forEach((node) => {
      const position = nodePositions.get(node.id);
      fragment.append(svgElement("rect", {
        x: position.x, y: position.y, width: position.width, height: position.height,
        rx: 2, fill: stageColors[columnIndex], opacity: .9,
      }));
      const label = svgElement("text", {
        x: position.x + 14, y: position.y + position.height / 2,
        fill: "#3d475a", "font-size": 8.5, "dominant-baseline": "middle",
      }, shortLabel(position.label, 15));
      label.append(svgElement("title", {}, `${position.label} · ${formatBytes(position.value)}`));
      fragment.append(label);
    });
  });
  svg.replaceChildren(fragment);
}

function normalizePagePayload(data) {
  const safe = data && typeof data === "object" ? data : {};
  const items = Array.isArray(safe.items) ? safe.items.filter((item) => item && typeof item === "object") : [];
  const pages = Math.max(1, Number.parseInt(safe.pages, 10) || 1);
  const page = Math.min(pages, Math.max(1, Number.parseInt(safe.page, 10) || 1));
  const total = Math.max(0, Number(safe.total) || 0);
  return { items, page, pages, total };
}

function formatPortLabel(port) {
  if (port == null || port === "" || port === 0) return "";
  const numeric = Number(port);
  if (Number.isInteger(numeric) && numeric > 0 && numeric <= 65535) return `端口 ${numeric}`;
  return `端口 ${escapeHtml(port)}`;
}

function renderConnections(data) {
  const { items, page, pages, total } = normalizePagePayload(data);
  state.pages = pages;
  state.page = page;
  $("pageInfo").textContent = `第 ${page} / ${pages} 页 · ${total} 条`;
  $("prevPage").disabled = page <= 1;
  $("nextPage").disabled = page >= pages;
  const body = $("connectionRows");
  if (!items.length) { body.innerHTML = '<tr><td colspan="9" class="empty-row">当前筛选条件下没有审计记录</td></tr>'; return; }
  body.innerHTML = items.map((item) => {
    const target = item.host || item.destination || item.destination_ip || "—";
    const source = `${item.source_ip || "—"}${item.source_port ? `:${item.source_port}` : ""}`;
    const user = item.user || item.config_name || "匿名";
    const config = item.config_name || item.inbound || "—";
    const route = Array.isArray(item.chains) && item.chains.length ? item.chains.join(" → ") : (item.outbound || "—");
    const isActive = item.status === "active";
    const statusClass = isActive ? "active" : "closed";
    const statusLabel = isActive ? "活动" : "已结束";
    return `<tr><td>${formatTime(item.start)}</td><td title="${escapeHtml(source)}">${escapeHtml(source)}</td><td title="${escapeHtml(target)}">${escapeHtml(target)}<small>${formatPortLabel(item.destination_port)}</small></td><td title="${escapeHtml(user)}">${escapeHtml(user)}<small>${escapeHtml(config)}</small></td><td>${escapeHtml(item.protocol || item.network || "—")}</td><td title="${escapeHtml(route)}">${escapeHtml(route)}</td><td class="number upload">${formatBytes(item.upload)}</td><td class="number download">${formatBytes(item.download)}</td><td><span class="status-pill ${statusClass}">${statusLabel}</span></td></tr>`;
  }).join("");
}

function renderUsage(data) {
  const { items, page, pages, total } = normalizePagePayload(data);
  state.usagePages = pages;
  state.usagePage = page;
  $("usagePageInfo").textContent = `第 ${page} / ${pages} 页 · ${total} 组`;
  $("usagePrevPage").disabled = page <= 1;
  $("usageNextPage").disabled = page >= pages;
  const body = $("usageRows");
  if (!items.length) { body.innerHTML = '<tr><td colspan="9" class="empty-row">当前时间段没有可归属的 IP 流量</td></tr>'; return; }
  body.innerHTML = items.map((item) => `<tr><td>${escapeHtml(item.source_ip || "未知")}</td><td title="${escapeHtml(item.config_name)}">${escapeHtml(item.config_name || "未识别")}</td><td title="${escapeHtml(item.user)}">${escapeHtml(item.user || "—")}</td><td>${formatTime(item.first_seen_at)}</td><td>${formatTime(item.last_seen_at)}</td><td class="number">${formatNumber(item.connections)}</td><td class="number upload">${formatBytes(item.upload)}</td><td class="number download">${formatBytes(item.download)}</td><td class="number total-value">${formatBytes(item.total)}</td></tr>`).join("");
}

function renderConfigUsage(data) {
  const { items, page, pages, total } = normalizePagePayload(data);
  state.configUsagePages = pages;
  state.configUsagePage = page;
  $("configUsagePageInfo").textContent = `第 ${page} / ${pages} 页 · ${total} 个配置`;
  $("configUsagePrevPage").disabled = page <= 1;
  $("configUsageNextPage").disabled = page >= pages;
  const body = $("configUsageRows");
  if (!items.length) { body.innerHTML = '<tr><td colspan="9" class="empty-row">当前时间段没有可归属的配置流量</td></tr>'; return; }
  body.innerHTML = items.map((item) => `<tr><td title="${escapeHtml(item.config_name)}">${escapeHtml(item.config_name || "未识别")}</td><td>${formatTime(item.first_seen_at)}</td><td>${formatTime(item.last_seen_at)}</td><td class="number">${formatNumber(item.clients)}</td><td class="number">${formatNumber(item.users)}</td><td class="number">${formatNumber(item.connections)}</td><td class="number upload">${formatBytes(item.upload)}</td><td class="number download">${formatBytes(item.download)}</td><td class="number total-value">${formatBytes(item.total)}</td></tr>`).join("");
}

function renderOptions(data, rangeKey) {
  const protocols = data && Array.isArray(data.protocols) ? data.protocols : [];
  const select = $("protocol");
  const selected = select.value;
  select.innerHTML = '<option value="">全部协议</option>' + protocols.map((value) => `<option value="${escapeHtml(value)}">${escapeHtml(value)}</option>`).join("");
  select.value = selected;
  state.optionsRangeKey = rangeKey;
}

function connectionQuery(page = state.page) {
  const params = timeParams();
  params.set("page", String(Math.max(1, Number(page) || 1)));
  params.set("limit", "50");
  if ($("search").value.trim()) params.set("search", $("search").value.trim());
  if ($("protocol").value) params.set("protocol", $("protocol").value);
  if ($("status").value) params.set("status", $("status").value);
  return params;
}

function usageQuery(page = state.usagePage) {
  const params = timeParams();
  params.set("page", String(Math.max(1, Number(page) || 1)));
  params.set("limit", "50");
  if ($("usageSearch").value.trim()) params.set("search", $("usageSearch").value.trim());
  return params;
}

function configUsageQuery(page = state.configUsagePage) {
  const params = timeParams();
  params.set("page", String(Math.max(1, Number(page) || 1)));
  params.set("limit", "50");
  if ($("configUsageSearch").value.trim()) params.set("config_search", $("configUsageSearch").value.trim());
  return params;
}

function canReuseConfigUsageTop6(page = state.configUsagePage) {
  return $("recordsDrawer").open
    && state.activeRecordTab === "configs"
    && page === 1
    && !$("configUsageSearch").value.trim();
}

async function loadDetailData({
  force = false,
  refreshOptions = false,
  targetPage = null,
  expectedTab = null,
  reuseConfigUsage = false,
} = {}) {
  const tab = state.activeRecordTab || "connections";
  if (expectedTab && tab !== expectedTab) return;
  if (reuseConfigUsage && tab === "configs") return;
  if (state.detailsLoading && !force) return;
  if (state.detailController) state.detailController.abort();
  const controller = new AbortController();
  const requestId = ++state.detailRequestId;
  state.detailController = controller;
  state.detailsLoading = true;
  try {
    const rangeKey = timeParams().toString();
    const tasks = [];
    if (tab === "configs") {
      const page = targetPage != null ? targetPage : state.configUsagePage;
      const path = `/api/config-usage?${configUsageQuery(page)}`;
      const isUnfilteredFirstPage = page === 1 && !$("configUsageSearch").value.trim();
      tasks.push(
        api(path, { signal: controller.signal, withMeta: true }).then((result) => ({
          kind: "configs", path, isUnfilteredFirstPage, ...result,
        })),
      );
    } else if (tab === "clients") {
      const page = targetPage != null ? targetPage : state.usagePage;
      const path = `/api/client-usage?${usageQuery(page)}`;
      tasks.push(
        api(path, { signal: controller.signal, withMeta: true }).then((result) => ({
          kind: "clients", path, ...result,
        })),
      );
    } else {
      const page = targetPage != null ? targetPage : state.page;
      const path = `/api/connections?${connectionQuery(page)}`;
      tasks.push(
        api(path, { signal: controller.signal, withMeta: true }).then((result) => ({
          kind: "connections", path, ...result,
        })),
      );
      if (refreshOptions || state.optionsRangeKey !== rangeKey) {
        const optionsPath = `/api/options?${rangeKey}`;
        tasks.push(
          api(optionsPath, { signal: controller.signal, withMeta: true }).then((result) => ({
            kind: "options", path: optionsPath, rangeKey, ...result,
          })),
        );
      }
    }
    const results = await Promise.allSettled(tasks);
    if (requestId !== state.detailRequestId || controller.signal.aborted) return;
    results.forEach((item) => {
      if (item.status !== "fulfilled") return;
      const res = item.value;
      if (res.kind === "connections") {
        if (!res.notModified || state.renderedKeys.connections !== res.path) {
          renderConnections(res.data);
          state.renderedKeys.connections = res.path;
        }
      } else if (res.kind === "clients") {
        if (!res.notModified || state.renderedKeys.usage !== res.path) {
          renderUsage(res.data);
          state.renderedKeys.usage = res.path;
        }
      } else if (res.kind === "configs") {
        if (!res.notModified || state.renderedKeys.configUsage !== res.path) {
          renderConfigUsage(res.data);
          state.renderedKeys.configUsage = res.path;
        }
        if (res.isUnfilteredFirstPage) {
          const items = res.data && Array.isArray(res.data.items) ? res.data.items : [];
          if (!res.notModified || state.renderedKeys.configs !== res.path) {
            renderConfigChart(items);
            state.renderedKeys.configs = res.path;
          }
          if (state.lastDashboardSnapshots.rangeKey === rangeKey) {
            state.lastDashboardSnapshots.configs = { items: items.slice(0, 6) };
          }
        }
      } else if (res.kind === "options") {
        if (!res.notModified || state.renderedKeys.options !== res.path) {
          renderOptions(res.data, res.rangeKey);
          state.renderedKeys.options = res.path;
        } else {
          state.optionsRangeKey = res.rangeKey;
        }
      }
    });
    const failed = results
      .filter((item) => item.status === "rejected" && !isCancelledError(item.reason))
      .map((item) => item.reason);
    if (failed.length && !failed.some((error) => error && error.unauthorized)) {
      toast(failureMessage(failed[0]));
    }
  } finally {
    if (requestId === state.detailRequestId) {
      state.detailsLoading = false;
      state.detailController = null;
    }
  }
}

function slowPanelTtlForRange(range) {
  return range === "1h" || range === "6h" ? slowPanelTtlShort : slowPanelTtlLong;
}

function broadcastDashboardSnapshot(rangeKey, at) {
  if (!syncChannel || document.hidden || isUnauthenticatedLocked()) return;
  const snap = state.lastDashboardSnapshots;
  if (snap.rangeKey !== rangeKey) return;
  try {
    syncChannel.postMessage({
      type: "dashboard-snapshot",
      sender: tabId,
      at,
      range: state.range,
      customStart: state.customStart,
      customEnd: state.customEnd,
      rangeKey,
      panels: {
        summary: snap.summary,
        series: snap.series,
        destinations: snap.destinations,
        activity: snap.activity,
        flow: snap.flow,
        configs: snap.configs,
      },
      slowTimestamps: {
        activityAt: state.slowPanelCache.activityAt,
        flowAt: state.slowPanelCache.flowAt,
        destinationsAt: state.slowPanelCache.destinationsAt,
      },
    });
  } catch (_ignored) {}
}

function applySharedDashboardSnapshot(message) {
  if (!message || message.type !== "dashboard-snapshot" || message.sender === tabId) return;
  if (!state.bootReady || isUnauthenticatedLocked()) return;
  if (message.range !== state.range) return;
  if (state.range === "custom" && (message.customStart !== state.customStart || message.customEnd !== state.customEnd)) return;
  const at = Number(message.at);
  if (!Number.isFinite(at) || at <= state.lastDashboardAt) return;
  const panels = message.panels && typeof message.panels === "object" ? message.panels : null;
  if (!panels) return;
  const rangeKey = timeParams().toString();
  if (message.rangeKey && message.rangeKey !== rangeKey) return;
  state.lastDashboardAt = at;
  state.consecutiveFailures = 0;
  if (state.slowPanelCache.rangeKey !== rangeKey) {
    state.slowPanelCache = { rangeKey, activityAt: 0, flowAt: 0, destinationsAt: 0 };
  }
  const slow = message.slowTimestamps && typeof message.slowTimestamps === "object" ? message.slowTimestamps : {};
  state.slowPanelCache.activityAt = Math.max(state.slowPanelCache.activityAt, Number(slow.activityAt) || 0);
  state.slowPanelCache.flowAt = Math.max(state.slowPanelCache.flowAt, Number(slow.flowAt) || 0);
  state.slowPanelCache.destinationsAt = Math.max(state.slowPanelCache.destinationsAt, Number(slow.destinationsAt) || 0);
  if (state.lastDashboardSnapshots.rangeKey !== rangeKey) {
    state.lastDashboardSnapshots = { rangeKey, summary: null, series: null, destinations: null, activity: null, flow: null, configs: null };
  }
  const syncMarker = `sync:${rangeKey}:${at}`;
  if (panels.summary && typeof panels.summary === "object") {
    state.lastDashboardSnapshots.summary = panels.summary;
    renderSummary(panels.summary);
    state.renderedKeys.summary = syncMarker;
  }
  if (panels.series && typeof panels.series === "object") {
    state.lastDashboardSnapshots.series = panels.series;
    cancelHoverFrame();
    state.chartHover = null;
    $("chartTooltip").hidden = true;
    drawTrafficChart(panels.series.points);
    state.renderedKeys.series = syncMarker;
  }
  if (panels.destinations && typeof panels.destinations === "object") {
    state.lastDashboardSnapshots.destinations = panels.destinations;
    renderDestinations(panels.destinations.items);
    state.renderedKeys.destinations = syncMarker;
  }
  if (panels.configs && typeof panels.configs === "object") {
    state.lastDashboardSnapshots.configs = panels.configs;
    renderConfigChart(panels.configs.items);
    state.renderedKeys.configs = syncMarker;
  }
  if (panels.activity && typeof panels.activity === "object") {
    state.lastDashboardSnapshots.activity = panels.activity;
    renderHeatmap(panels.activity.cells);
    state.renderedKeys.activity = syncMarker;
  }
  if (panels.flow && typeof panels.flow === "object") {
    state.lastDashboardSnapshots.flow = panels.flow;
    renderFlow(panels.flow.items);
    state.renderedKeys.flow = syncMarker;
  }
  // 从标签略微延后下一次定时，使多标签自然收敛为单主轮询并在主标签关闭后自动接管。
  if (canAutoPoll() && !state.dashboardLoading) {
    const followerOffset = 1500 + Math.floor(Math.random() * 3000);
    startRefreshTimer(state.refreshInterval + followerOffset);
  }
}

if (syncChannel) {
  syncChannel.addEventListener("message", (event) => {
    try {
      applySharedDashboardSnapshot(event.data);
    } catch (_ignored) {}
  });
}

async function loadDashboard(showNotice = false, { force = false } = {}) {
  if (state.dashboardLoading && !force) {
    return { ok: true, unauthorized: false, retryAfterMs: 0, cancelled: true };
  }
  if (state.dashboardController) state.dashboardController.abort();
  const controller = new AbortController();
  const requestId = ++state.dashboardRequestId;
  state.dashboardController = controller;
  state.dashboardLoading = true;
  try {
    const query = timeParams();
    const rangeKey = query.toString();
    const rangeChanged = state.slowPanelCache.rangeKey !== rangeKey;
    if (rangeChanged) {
      state.slowPanelCache = { rangeKey, activityAt: 0, flowAt: 0, destinationsAt: 0 };
      state.lastDashboardSnapshots = { rangeKey, summary: null, series: null, destinations: null, activity: null, flow: null, configs: null };
    }
    const now = Date.now();
    const slowTtl = slowPanelTtlForRange(state.range);
    const shouldFetchDestinations = force || rangeChanged || (now - state.slowPanelCache.destinationsAt >= slowTtl);
    const shouldFetchActivity = force || rangeChanged || (now - state.slowPanelCache.activityAt >= slowTtl);
    const shouldFetchFlow = force || rangeChanged || (now - state.slowPanelCache.flowAt >= slowTtl);
    const reuseConfigsForTab = canReuseConfigUsageTop6();

    const summaryPath = `/api/summary?${query}`;
    const seriesPath = `/api/timeseries?${query}`;
    const destinationsPath = `/api/top-destinations?${query}`;
    const activityQuery = new URLSearchParams(query);
    activityQuery.set("timezone_offset", String(new Date().getTimezoneOffset()));
    const activityPath = `/api/activity?${activityQuery}`;
    const flowPath = `/api/traffic-flow?${query}`;
    const configQuery = new URLSearchParams(query);
    configQuery.set("page", "1");
    configQuery.set("limit", reuseConfigsForTab ? "50" : "6");
    const configsPath = `/api/config-usage?${configQuery}`;

    const signal = controller.signal;
    const requests = [
      { key: "summary", path: summaryPath },
      { key: "series", path: seriesPath },
      { key: "configs", path: configsPath },
    ];
    if (shouldFetchDestinations) requests.push({ key: "destinations", path: destinationsPath });
    if (shouldFetchActivity) requests.push({ key: "activity", path: activityPath });
    if (shouldFetchFlow) requests.push({ key: "flow", path: flowPath });

    const settled = await Promise.allSettled(
      requests.map((item) => api(item.path, { signal, withMeta: true })),
    );
    if (requestId !== state.dashboardRequestId || signal.aborted) {
      return { ok: true, unauthorized: false, retryAfterMs: 0, cancelled: true };
    }
    const byKey = new Map();
    requests.forEach((item, index) => {
      byKey.set(item.key, { path: item.path, result: settled[index] });
    });

    const completedAt = Date.now();
    const summaryEntry = byKey.get("summary");
    if (summaryEntry && summaryEntry.result.status === "fulfilled") {
      const { data, notModified } = summaryEntry.result.value;
      if (data && typeof data === "object") {
        state.lastDashboardSnapshots.summary = data;
        if (!notModified || state.renderedKeys.summary !== summaryEntry.path) {
          renderSummary(data);
          state.renderedKeys.summary = summaryEntry.path;
        }
      }
    }
    const seriesEntry = byKey.get("series");
    if (seriesEntry && seriesEntry.result.status === "fulfilled") {
      const { data, notModified } = seriesEntry.result.value;
      const points = data && Array.isArray(data.points) ? data.points : [];
      state.lastDashboardSnapshots.series = { points };
      if (!notModified || state.renderedKeys.series !== seriesEntry.path) {
        cancelHoverFrame();
        state.chartHover = null;
        $("chartTooltip").hidden = true;
        drawTrafficChart(points);
        state.renderedKeys.series = seriesEntry.path;
      }
    }
    const destinationsEntry = byKey.get("destinations");
    if (destinationsEntry && destinationsEntry.result.status === "fulfilled") {
      const { data, notModified } = destinationsEntry.result.value;
      const items = data && Array.isArray(data.items) ? data.items : [];
      state.slowPanelCache.destinationsAt = completedAt;
      state.lastDashboardSnapshots.destinations = { items };
      if (!notModified || state.renderedKeys.destinations !== destinationsEntry.path) {
        renderDestinations(items);
        state.renderedKeys.destinations = destinationsEntry.path;
      }
    }
    let reusedConfigUsage = false;
    const configsEntry = byKey.get("configs");
    if (configsEntry && configsEntry.result.status === "fulfilled") {
      const { data, notModified } = configsEntry.result.value;
      const items = data && Array.isArray(data.items) ? data.items : [];
      state.lastDashboardSnapshots.configs = { items: items.slice(0, 6) };
      if (!notModified || state.renderedKeys.configs !== configsEntry.path) {
        renderConfigChart(items);
        state.renderedKeys.configs = configsEntry.path;
      }
      if (reuseConfigsForTab && canReuseConfigUsageTop6()) {
        if (!notModified || state.renderedKeys.configUsage !== configsEntry.path) {
          renderConfigUsage(data);
          state.renderedKeys.configUsage = configsEntry.path;
        }
        reusedConfigUsage = true;
      }
    }
    const activityEntry = byKey.get("activity");
    if (activityEntry && activityEntry.result.status === "fulfilled") {
      const { data, notModified } = activityEntry.result.value;
      const cells = data && Array.isArray(data.cells) ? data.cells : [];
      state.slowPanelCache.activityAt = completedAt;
      state.lastDashboardSnapshots.activity = { cells };
      if (!notModified || state.renderedKeys.activity !== activityEntry.path) {
        renderHeatmap(cells);
        state.renderedKeys.activity = activityEntry.path;
      }
    }
    const flowEntry = byKey.get("flow");
    if (flowEntry && flowEntry.result.status === "fulfilled") {
      const { data, notModified } = flowEntry.result.value;
      const items = data && Array.isArray(data.items) ? data.items : [];
      state.slowPanelCache.flowAt = completedAt;
      state.lastDashboardSnapshots.flow = { items };
      if (!notModified || state.renderedKeys.flow !== flowEntry.path) {
        renderFlow(items);
        state.renderedKeys.flow = flowEntry.path;
      }
    }

    const errors = settled
      .filter((item) => item.status === "rejected" && !isCancelledError(item.reason))
      .map((item) => item.reason);
    const hasUnauthorized = errors.some((error) => error && error.unauthorized);
    const retryAfterMs = errors.reduce(
      (maxMs, error) => Math.max(maxMs, Number(error && error.retryAfterMs) || 0),
      0,
    );
    if (hasUnauthorized) {
      return { ok: false, unauthorized: true, retryAfterMs: 0, cancelled: false };
    }
    if (errors.length === settled.length) {
      const message = failureMessage(errors[0]);
      setServiceHealth(message);
      if (showNotice) toast(message);
      return { ok: false, unauthorized: false, retryAfterMs, cancelled: false };
    }
    state.lastDashboardAt = completedAt;
    if (errors.length > 0) {
      if (!summaryEntry || summaryEntry.result.status !== "fulfilled") {
        setServiceHealth(failureMessage(errors[0]));
      }
      if (showNotice) toast(`部分数据加载失败：${failureMessage(errors[0])}`);
    } else {
      broadcastDashboardSnapshot(rangeKey, completedAt);
      if (showNotice) toast("数据已刷新");
    }
    if ($("recordsDrawer").open && requestId === state.dashboardRequestId) {
      await loadDetailData({
        force,
        refreshOptions: rangeChanged || (showNotice && force),
        reuseConfigUsage: reusedConfigUsage,
      });
    }
    return { ok: errors.length === 0, unauthorized: false, retryAfterMs, cancelled: false };
  } finally {
    if (requestId === state.dashboardRequestId) {
      state.dashboardLoading = false;
      state.dashboardController = null;
    }
  }
}

async function downloadExport(endpoint, query, format, fallbackPrefix, label, triggerButton = null) {
  const exportKey = `${endpoint}:${format}`;
  if (inFlightExports.has(exportKey)) return;
  inFlightExports.add(exportKey);
  if (triggerButton) triggerButton.disabled = true;

  const params = new URLSearchParams(query);
  params.delete("page");
  params.delete("limit");
  params.set("format", format);
  const headers = new Headers();
  if (state.token) headers.set("Authorization", `Bearer ${state.token}`);
  const controller = new AbortController();
  let timedOut = false;
  const timer = window.setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, exportTimeout);
  try {
    let response;
    try {
      response = await fetch(`${endpoint}?${params}`, { headers, cache: "no-store", signal: controller.signal });
    } catch (error) {
      toast(timedOut ? "导出超时，请缩小时间范围后重试" : failureMessage(error));
      return;
    }
    if (response.status === 401) {
      handleUnauthorized();
      toast("访问令牌无效");
      return;
    }
    if (response.status === 429) {
      toast("请求过于频繁，请稍后重试");
      return;
    }
    if (response.status === 503) {
      toast("审计服务繁忙，请稍后重试");
      return;
    }
    if (!response.ok) {
      toast(`导出失败 (${response.status})`);
      return;
    }
    const disposition = response.headers.get("Content-Disposition") || "";
    const name = disposition.match(/filename="([^"]+)"/)?.[1] || `${fallbackPrefix}.${format}`;
    let blob;
    try {
      blob = await response.blob();
    } catch (error) {
      toast(timedOut ? "导出超时，请缩小时间范围后重试" : failureMessage(error));
      return;
    }
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = name;
    link.click();
    // 延迟释放 ObjectURL，避免大文件或部分浏览器尚未开始读取即失效。
    window.setTimeout(() => URL.revokeObjectURL(url), exportRevokeDelay);
    toast(`已导出 ${label}${format.toUpperCase()}`);
  } finally {
    window.clearTimeout(timer);
    inFlightExports.delete(exportKey);
    if (triggerButton) triggerButton.disabled = false;
  }
}

let searchTimer = null;
let usageSearchTimer = null;
let configUsageSearchTimer = null;

function clearSearchTimers() {
  if (searchTimer) { window.clearTimeout(searchTimer); searchTimer = null; }
  if (usageSearchTimer) { window.clearTimeout(usageSearchTimer); usageSearchTimer = null; }
  if (configUsageSearchTimer) { window.clearTimeout(configUsageSearchTimer); configUsageSearchTimer = null; }
}

$("range").addEventListener("change", () => {
  const nextRange = $("range").value;
  $("customRange").hidden = nextRange !== "custom";
  if (nextRange === "custom") return;
  state.range = nextRange;
  state.page = 1;
  state.usagePage = 1;
  state.configUsagePage = 1;
  state.optionsRangeKey = "";
  clearSearchTimers();
  abortDetailRequest();
  runAction(triggerManualDashboard(false));
});
$("applyRange").addEventListener("click", () => {
  const start = $("rangeStart").value;
  const end = $("rangeEnd").value;
  const startDate = parseLocalDate(start);
  const endDate = parseLocalDate(end);
  if (!startDate || !endDate || startDate > endDate) { toast("请选择有效的开始和结束时间"); return; }
  state.range = "custom";
  state.customStart = start;
  state.customEnd = end;
  state.page = 1;
  state.usagePage = 1;
  state.configUsagePage = 1;
  state.optionsRangeKey = "";
  clearSearchTimers();
  abortDetailRequest();
  runAction(triggerManualDashboard(true));
});
$("refresh").addEventListener("click", () => runAction(triggerManualDashboard(true)));
$("protocol").addEventListener("change", () => runAction(loadDetailData({ force: true, refreshOptions: false, targetPage: 1, expectedTab: "connections" })));
$("status").addEventListener("change", () => runAction(loadDetailData({ force: true, refreshOptions: false, targetPage: 1, expectedTab: "connections" })));
$("search").addEventListener("input", () => {
  window.clearTimeout(searchTimer);
  searchTimer = window.setTimeout(() => {
    searchTimer = null;
    runAction(loadDetailData({ force: true, refreshOptions: false, targetPage: 1, expectedTab: "connections" }));
  }, 280);
});
$("usageSearch").addEventListener("input", () => {
  window.clearTimeout(usageSearchTimer);
  usageSearchTimer = window.setTimeout(() => {
    usageSearchTimer = null;
    runAction(loadDetailData({ force: true, refreshOptions: false, targetPage: 1, expectedTab: "clients" }));
  }, 280);
});
$("configUsageSearch").addEventListener("input", () => {
  window.clearTimeout(configUsageSearchTimer);
  configUsageSearchTimer = window.setTimeout(() => {
    configUsageSearchTimer = null;
    runAction(loadDetailData({ force: true, refreshOptions: false, targetPage: 1, expectedTab: "configs" }));
  }, 280);
});
$("prevPage").addEventListener("click", () => {
  if (state.page > 1) runAction(loadDetailData({ force: true, refreshOptions: false, targetPage: state.page - 1, expectedTab: "connections" }));
});
$("nextPage").addEventListener("click", () => {
  if (state.page < state.pages) runAction(loadDetailData({ force: true, refreshOptions: false, targetPage: state.page + 1, expectedTab: "connections" }));
});
$("usagePrevPage").addEventListener("click", () => {
  if (state.usagePage > 1) runAction(loadDetailData({ force: true, refreshOptions: false, targetPage: state.usagePage - 1, expectedTab: "clients" }));
});
$("usageNextPage").addEventListener("click", () => {
  if (state.usagePage < state.usagePages) runAction(loadDetailData({ force: true, refreshOptions: false, targetPage: state.usagePage + 1, expectedTab: "clients" }));
});
$("configUsagePrevPage").addEventListener("click", () => {
  if (state.configUsagePage > 1) runAction(loadDetailData({ force: true, refreshOptions: false, targetPage: state.configUsagePage - 1, expectedTab: "configs" }));
});
$("configUsageNextPage").addEventListener("click", () => {
  if (state.configUsagePage < state.configUsagePages) runAction(loadDetailData({ force: true, refreshOptions: false, targetPage: state.configUsagePage + 1, expectedTab: "configs" }));
});
$("exportCsv").addEventListener("click", (event) => runAction(downloadExport("/api/export", connectionQuery(), "csv", "sing-box-audit", "", event.currentTarget)));
$("exportJson").addEventListener("click", (event) => runAction(downloadExport("/api/export", connectionQuery(), "json", "sing-box-audit", "", event.currentTarget)));
$("usageExportCsv").addEventListener("click", (event) => runAction(downloadExport("/api/usage-export", usageQuery(), "csv", "sing-box-audit-usage", "IP / 配置用量 ", event.currentTarget)));
$("usageExportJson").addEventListener("click", (event) => runAction(downloadExport("/api/usage-export", usageQuery(), "json", "sing-box-audit-usage", "IP / 配置用量 ", event.currentTarget)));
$("configUsageExportCsv").addEventListener("click", (event) => runAction(downloadExport("/api/config-usage-export", configUsageQuery(), "csv", "sing-box-audit-config-usage", "配置文件用量 ", event.currentTarget)));
$("configUsageExportJson").addEventListener("click", (event) => runAction(downloadExport("/api/config-usage-export", configUsageQuery(), "json", "sing-box-audit-config-usage", "配置文件用量 ", event.currentTarget)));
$("recordsDrawer").addEventListener("toggle", () => {
  if ($("recordsDrawer").open) {
    runAction(loadDetailData({ force: true, refreshOptions: false }));
  } else {
    clearSearchTimers();
    abortDetailRequest();
  }
});
document.querySelectorAll("[data-record-tab]").forEach((button) => button.addEventListener("click", () => {
  const nextTab = button.dataset.recordTab;
  state.activeRecordTab = nextTab;
  clearSearchTimers();
  abortDetailRequest();
  document.querySelectorAll("[data-record-tab]").forEach((item) => {
    const selected = item === button;
    item.classList.toggle("active", selected);
    item.setAttribute("aria-selected", String(selected));
  });
  document.querySelectorAll("[data-record-panel]").forEach((panel) => {
    const selected = panel.dataset.recordPanel === nextTab;
    panel.hidden = !selected;
    panel.classList.toggle("active", selected);
  });
  if ($("recordsDrawer").open) runAction(loadDetailData({ force: true, refreshOptions: false }));
}));
$("trafficChart").addEventListener("pointermove", (event) => {
  if (!state.series.length) return;
  const rect = $("trafficChart").getBoundingClientRect();
  const padLeft = 52;
  const padRight = 14;
  const ratio = Math.max(0, Math.min(1, (event.clientX - rect.left - padLeft) / Math.max(1, rect.width - padLeft - padRight)));
  const index = Math.round(ratio * (state.series.length - 1));
  const tooltip = $("chartTooltip");
  tooltip.style.left = `${Math.max(8, Math.min(rect.width - 150, event.clientX - rect.left + 14))}px`;
  tooltip.style.top = "32px";
  if (index === state.chartHover) return;
  state.chartHover = index;
  const point = state.series[index];
  const pointTime = point.time || (Number.isFinite(Number(point.ts)) ? Number(point.ts) * 1000 : null);
  tooltip.innerHTML = `<strong>${formatTime(pointTime)}</strong><span class="download">下载 ${formatBytes(point.download)}</span><br><span class="upload">上传 ${formatBytes(point.upload)}</span>`;
  tooltip.hidden = false;
  if (state.chartHoverFrame == null) {
    state.chartHoverFrame = window.requestAnimationFrame(() => {
      state.chartHoverFrame = null;
      drawTrafficChart();
    });
  }
});
$("trafficChart").addEventListener("pointerleave", () => {
  cancelHoverFrame();
  $("chartTooltip").hidden = true;
  if (state.chartHover !== null) {
    state.chartHover = null;
    drawTrafficChart();
  }
});
$("tokenDialog").addEventListener("cancel", (event) => {
  if (state.authRequired && !state.token) event.preventDefault();
});
let authSubmitting = false;
$("tokenForm").addEventListener("submit", async (event) => {
  event.preventDefault();
  if (authSubmitting) return;
  const token = $("tokenInput").value.trim();
  const submitButton = $("tokenForm").querySelector('button[type="submit"]');
  authSubmitting = true;
  if (submitButton) submitButton.disabled = true;
  try {
    const { response, body } = await fetchJsonWithTimeout("/api/auth", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token }),
    });
    if (response.status === 429) {
      const message = body && typeof body === "object" && body.message
        ? body.message
        : "尝试次数过多，请稍后再试";
      throw new Error(message);
    }
    if (!response.ok) throw new Error("访问令牌无效，请重新输入");
    if (state.token !== token) {
      clearEtagCache();
      resetPanelCaches();
    }
    state.token = token;
    state.consecutiveFailures = 0;
    state.lastDashboardAt = 0;
    sessionStorage.setItem("auditToken", token);
    $("tokenDialog").close();
    $("tokenError").textContent = "";
    await triggerManualDashboard(false);
  } catch (error) {
    $("tokenError").textContent = failureMessage(error);
  } finally {
    authSubmitting = false;
    if (submitButton) submitButton.disabled = false;
  }
});
window.addEventListener("resize", () => {
  clearTimeout(window.__chartResize);
  window.__chartResize = setTimeout(() => { drawTrafficChart(); renderFlow(); }, 120);
});

async function boot() {
  const now = new Date();
  const yesterday = new Date(now.getTime() - 86400000);
  $("rangeStart").value = localInputValue(yesterday);
  $("rangeEnd").value = localInputValue(now);
  state.customStart = $("rangeStart").value;
  state.customEnd = $("rangeEnd").value;
  let outcome = { ok: false, unauthorized: false, retryAfterMs: 0, cancelled: false };
  const started = Date.now();
  try {
    const healthOutcome = await ensureHealthLoaded();
    state.bootReady = true;
    if (healthOutcome.unauthorized) return;
    outcome = await loadDashboard(false, { force: true });
  } catch (error) {
    state.bootReady = true;
    outcome = {
      ok: false,
      unauthorized: Boolean(error && error.unauthorized),
      retryAfterMs: Number(error && error.retryAfterMs) || 0,
      cancelled: false,
    };
    if (!outcome.unauthorized) {
      const message = failureMessage(error);
      setServiceHealth(message);
      toast(message);
    }
  }
  scheduleNextRefresh(outcome, Date.now() - started);
}

runAction(boot());
