const targetSelect = document.getElementById("targetSelect");
const windowSelect = document.getElementById("windowSelect");
const customWindowControls = document.getElementById("customWindowControls");
const customStart = document.getElementById("customStart");
const customEnd = document.getElementById("customEnd");
const applyCustomWindow = document.getElementById("applyCustomWindow");
const resetChartZoomBtn = document.getElementById("resetChartZoomBtn");
const chartNavigation = document.getElementById("chartNavigation");
const chartCursorSlider = document.getElementById("chartCursorSlider");
const chartCursorLabel = document.getElementById("chartCursorLabel");
const chartPanControls = document.getElementById("chartPanControls");
const chartPanSlider = document.getElementById("chartPanSlider");
const chartPanBack = document.getElementById("chartPanBack");
const chartPanForward = document.getElementById("chartPanForward");
const chartPanStartLabel = document.getElementById("chartPanStartLabel");
const chartPanEndLabel = document.getElementById("chartPanEndLabel");
const historicalSnapshotNotice = document.getElementById("historicalSnapshotNotice");
const historicalSnapshotTime = document.getElementById("historicalSnapshotTime");
const returnLiveSnapshotBtn = document.getElementById("returnLiveSnapshotBtn");
const exportBtn = document.getElementById("exportBtn");
const helpBtn = document.getElementById("helpBtn");
const closeHelpBtn = document.getElementById("closeHelpBtn");
const helpDrawer = document.getElementById("helpDrawer");
const helpBackdrop = document.getElementById("helpBackdrop");
const showUnknownHops = document.getElementById("showUnknownHops");
const statusCards = document.getElementById("statusCards");
const alertsList = document.getElementById("alertsList");
const recentAlertsSection = document.getElementById("recentAlertsSection");
const alertsTickerViewport = document.getElementById("alertsTickerViewport");
const alertsTickerTrack = document.getElementById("alertsTickerTrack");
const toggleAlertsBtn = document.getElementById("toggleAlertsBtn");
const alertsToggleLabel = document.getElementById("alertsToggleLabel");
const recentTickerAlertCount = document.getElementById("recentTickerAlertCount");
const incidentContext = document.getElementById("incidentContext");
const pathViz = document.getElementById("pathViz");
const pathHoverDetails = document.getElementById("pathHoverDetails");
const pathSnapshotNote = document.getElementById("pathSnapshotNote");
const unknownHopsStatus = document.getElementById("unknownHopsStatus");
const hopsTableBody = document.querySelector("#hopsTable tbody");
const tracepathPanel = document.getElementById("tracepathPanel");
const tracepathSummary = document.getElementById("tracepathSummary");
const tracepathHopList = document.getElementById("tracepathHopList");

let latencyChart, hopCountChart;
let chartPoints = [];
let chartSelection = null;
let chartCursorTimestamp = null;
let chartCursorDrag = null;
let chartSliderInteracting = false;
let chartPanInteracting = false;
let chartZoomReturnRange = null;
let recentAlerts = [];
let latestHopRecords = [];
let latestHopRunTimestamp = null;
let latestTracepath = null;
let latestHopsRequestId = 0;
const expandedRecentAlertIds = new Set();
let alertsMinimized = true;
let draggedTarget = null;
let cardDragMoved = false;

const cardOrderKey = "pathscope.targetCardOrder";

const chartSeriesVariables = [
  "--series-latency",
  "--series-endpoint",
  "--series-jitter",
  "--series-loss",
  "--series-endpoint-loss",
  "--series-hops",
];
const networkMarkerClasses = new Set([
  "tier1",
  "private",
  "cgnat",
  "loopback",
  "link-local",
  "multicast",
  "public",
  "reserved",
  "no-response",
  "unknown",
]);

function themeColor(variable, fallback) {
  return getComputedStyle(document.documentElement).getPropertyValue(variable).trim() || fallback;
}

function chartSeriesColors() {
  return chartSeriesVariables.map((variable) => themeColor(variable, "#4287a5"));
}

function syncChartTheme() {
  const textColor = themeColor("--chart-text", "#e8eff7");
  const mutedColor = themeColor("--chart-muted", "#afbdd0");
  const gridColor = themeColor("--chart-grid", "rgba(175, 195, 220, 0.2)");
  const seriesColors = chartSeriesColors();

  [latencyChart, hopCountChart].filter(Boolean).forEach((chart) => {
    if (chart === latencyChart) {
      chart.data.datasets.forEach((dataset, index) => {
        dataset.borderColor = seriesColors[index];
        if (index === 4) dataset.backgroundColor = seriesColors[index];
      });
    } else {
      chart.data.datasets[0].borderColor = seriesColors[5];
    }
    chart.options.plugins.legend.labels.color = textColor;
    Object.entries(chart.options.scales).forEach(([axis, scale]) => {
      if (scale.ticks) scale.ticks.color = axis === "x" ? mutedColor : textColor;
      if (scale.title) scale.title.color = textColor;
      if (scale.grid && scale.grid.drawOnChartArea !== false) scale.grid.color = gridColor;
    });
    chart.update("none");
  });

}

function escapeHTML(value) {
  return String(value ?? "").replace(/[&<>"']/g, (character) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;",
  })[character]);
}

function fmt(n, digits = 1) {
  return n === null || n === undefined ? "-" : Number(n).toFixed(digits);
}

function metricStateClass(value, threshold) {
  if (value === null || value === undefined || threshold === null || threshold === undefined) return "";
  const measured = Number(value);
  const limit = Number(threshold);
  if (!Number.isFinite(measured) || !Number.isFinite(limit)) return "";
  if (measured >= limit) return "metric-bad";
  if (measured >= limit * 0.75) return "metric-warn";
  return "metric-good";
}

function getSavedCardOrder() {
  try {
    return JSON.parse(localStorage.getItem(cardOrderKey) || "[]");
  } catch {
    return [];
  }
}

function saveCardOrder() {
  const order = [...statusCards.querySelectorAll(".target-card")].map((card) => card.dataset.target);
  localStorage.setItem(cardOrderKey, JSON.stringify(order));
}

function applySavedCardOrder(data) {
  const order = getSavedCardOrder();
  if (!order.length) return data;
  const rank = new Map(order.map((target, index) => [target, index]));
  return [...data].sort((a, b) => {
    const aRank = rank.has(a.target) ? rank.get(a.target) : Number.MAX_SAFE_INTEGER;
    const bRank = rank.has(b.target) ? rank.get(b.target) : Number.MAX_SAFE_INTEGER;
    if (aRank !== bRank) return aRank - bRank;
    return a.target.localeCompare(b.target);
  });
}

function clearCardDragStyles() {
  statusCards.querySelectorAll(".target-card").forEach((card) => card.classList.remove("drag-over", "dragging"));
}

function setHelpOpen(open) {
  helpDrawer.classList.toggle("open", open);
  helpDrawer.setAttribute("aria-hidden", open ? "false" : "true");
  helpBackdrop.classList.toggle("hidden", !open);
}

function fmtEastern(timestamp, includeDate = true) {
  if (!timestamp) return "-";
  const date = new Date(timestamp);
  return new Intl.DateTimeFormat("en-US", {
    timeZone: "America/New_York",
    month: includeDate ? "2-digit" : undefined,
    day: includeDate ? "2-digit" : undefined,
    year: includeDate ? "numeric" : undefined,
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
    timeZoneName: includeDate ? "short" : undefined,
  }).format(date);
}

function customInputToIso(input) {
  if (!input.value) return null;
  return new Date(input.value).toISOString();
}

function rangeParams() {
  const params = new URLSearchParams({ window: windowSelect.value });
  if (windowSelect.value === "custom") {
    const startIso = customInputToIso(customStart);
    const endIso = customInputToIso(customEnd);
    if (startIso) params.set("start", startIso);
    if (endIso) params.set("end", endIso);
  }
  return params;
}

function updateCustomWindowVisibility() {
  if (windowSelect.value === "custom" && !customStart.value) {
    const end = new Date();
    const start = new Date(end.getTime() - 60 * 60 * 1000);
    customStart.value = start.toISOString().slice(0, 16);
    customEnd.value = end.toISOString().slice(0, 16);
  }
  customWindowControls.classList.toggle("hidden", windowSelect.value !== "custom");
}

function dateToLocalInputValue(date) {
  const pad = (value) => String(value).padStart(2, "0");
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`;
}

function selectedChartRangeBounds() {
  const now = Date.now();
  if (windowSelect.value === "custom") {
    return {
      start: customStart.value ? new Date(customStart.value).getTime() : now - 60 * 60 * 1000,
      end: customEnd.value ? new Date(customEnd.value).getTime() : now,
    };
  }
  const durations = { "1h": 60, "24h": 24 * 60, "7d": 7 * 24 * 60, "30d": 30 * 24 * 60 };
  return {
    start: now - (durations[windowSelect.value] || 60) * 60 * 1000,
    end: now,
  };
}

function nearestChartIndex(timestamp) {
  if (!chartPoints.length) return -1;
  let low = 0;
  let high = chartPoints.length - 1;
  while (low < high) {
    const middle = Math.floor((low + high) / 2);
    if (chartPoints[middle] < timestamp) low = middle + 1;
    else high = middle;
  }
  if (low > 0 && Math.abs(chartPoints[low - 1] - timestamp) <= Math.abs(chartPoints[low] - timestamp)) {
    return low - 1;
  }
  return low;
}

function updateChartNavigation() {
  const hasPoints = chartPoints.length > 0;
  chartNavigation.classList.toggle("hidden", !hasPoints);
  chartCursorSlider.disabled = !hasPoints;
  chartCursorSlider.max = String(Math.max(0, chartPoints.length - 1));
  if (hasPoints) {
    const selectedIndex = chartCursorTimestamp === null
      ? chartPoints.length - 1
      : nearestChartIndex(chartCursorTimestamp);
    chartCursorSlider.value = String(Math.max(0, selectedIndex));
    chartCursorLabel.value = chartCursorTimestamp === null
      ? "Drag the chart or slider to inspect a time"
      : fmtEastern(new Date(chartCursorTimestamp).toISOString());
  } else {
    chartCursorLabel.value = "No chart data";
  }

  const zoom = chartZoomReturnRange;
  const currentStart = new Date(customStart.value).getTime();
  const currentEnd = new Date(customEnd.value).getTime();
  const currentDuration = currentEnd - currentStart;
  const canPan = Boolean(
    zoom
    && chartPoints.length > 1
    && Number.isFinite(zoom.baseStart)
    && Number.isFinite(zoom.baseEnd)
    && zoom.baseEnd - zoom.baseStart > currentDuration + 1000
  );
  chartPanControls.classList.toggle("hidden", !canPan);
  if (!canPan) return;

  const windowDuration = Math.max(1000, currentEnd - currentStart);
  const maxStart = Math.max(zoom.baseStart, zoom.baseEnd - windowDuration);
  const progress = maxStart === zoom.baseStart
    ? 0
    : Math.round(((currentStart - zoom.baseStart) / (maxStart - zoom.baseStart)) * 1000);
  chartPanSlider.value = String(Math.max(0, Math.min(1000, progress)));
  chartPanStartLabel.textContent = fmtEastern(new Date(zoom.baseStart).toISOString());
  chartPanEndLabel.textContent = fmtEastern(new Date(zoom.baseEnd).toISOString());
  chartPanBack.disabled = currentStart <= zoom.baseStart + 1000;
  chartPanForward.disabled = currentStart >= maxStart - 1000;
}

async function setChartWindowStart(startTimestamp) {
  if (!chartZoomReturnRange) return;
  const duration = Math.max(
    1000,
    new Date(customEnd.value).getTime() - new Date(customStart.value).getTime()
  );
  const maxStart = Math.max(chartZoomReturnRange.baseStart, chartZoomReturnRange.baseEnd - duration);
  const start = Math.max(chartZoomReturnRange.baseStart, Math.min(maxStart, startTimestamp));
  customStart.value = dateToLocalInputValue(new Date(start));
  customEnd.value = dateToLocalInputValue(new Date(start + duration));
  if (chartCursorTimestamp !== null) {
    chartCursorTimestamp = Math.max(start, Math.min(start + duration, chartCursorTimestamp));
    updateHistoricalSnapshotNotice();
  }
  updateChartNavigation();
  await refreshAll();
}

async function panChartWindow(progress) {
  if (!chartZoomReturnRange) return;
  const duration = Math.max(
    1000,
    new Date(customEnd.value).getTime() - new Date(customStart.value).getTime()
  );
  const maxStart = Math.max(chartZoomReturnRange.baseStart, chartZoomReturnRange.baseEnd - duration);
  const start = chartZoomReturnRange.baseStart + (maxStart - chartZoomReturnRange.baseStart) * progress;
  await setChartWindowStart(start);
}

function updateChartCursorFromSlider() {
  const index = Number(chartCursorSlider.value);
  if (!Number.isInteger(index) || !chartPoints[index]) return;
  chartCursorTimestamp = chartPoints[index];
  updateHistoricalSnapshotNotice();
  chartCursorLabel.value = fmtEastern(new Date(chartCursorTimestamp).toISOString());
  latencyChart?.draw();
}

function chartPointerX(chart, event) {
  const rect = chart.canvas.getBoundingClientRect();
  return (event.clientX - rect.left) * (chart.width / rect.width);
}

function chartIndexAtX(chart, x) {
  const value = chart.scales.x.getValueForPixel(x);
  if (!Number.isFinite(value) || !chartPoints.length) return null;
  return Math.max(0, Math.min(chartPoints.length - 1, Math.round(value)));
}

function chartCursorX(chart) {
  if (chartCursorTimestamp === null || !chartPoints.length) return null;
  const exactIndex = chartPoints.indexOf(chartCursorTimestamp);
  if (exactIndex >= 0) return chart.scales.x.getPixelForValue(exactIndex);
  const rightIndex = chartPoints.findIndex((timestamp) => timestamp > chartCursorTimestamp);
  if (rightIndex <= 0) return chart.scales.x.getPixelForValue(0);
  if (rightIndex < 0) return chart.scales.x.getPixelForValue(chartPoints.length - 1);
  const leftIndex = rightIndex - 1;
  const fraction = (chartCursorTimestamp - chartPoints[leftIndex]) / (chartPoints[rightIndex] - chartPoints[leftIndex]);
  const leftX = chart.scales.x.getPixelForValue(leftIndex);
  const rightX = chart.scales.x.getPixelForValue(rightIndex);
  return leftX + (rightX - leftX) * fraction;
}

function updateHistoricalSnapshotNotice() {
  const hasSnapshot = chartCursorTimestamp !== null;
  historicalSnapshotNotice.classList.toggle("hidden", !hasSnapshot);
  if (hasSnapshot) {
    historicalSnapshotTime.textContent = fmtEastern(new Date(chartCursorTimestamp).toISOString());
  }
}

function clearChartCursor() {
  chartCursorTimestamp = null;
  chartCursorDrag = null;
  updateHistoricalSnapshotNotice();
  updateChartNavigation();
  latencyChart?.draw();
}

const chartRangeSelectionPlugin = {
  id: "chartRangeSelection",
  afterDraw(chart) {
    const { left, right, top, bottom } = chart.chartArea;
    const context = chart.ctx;
    context.save();
    if (chartSelection) {
      const x1 = Math.max(left, Math.min(right, chartSelection.startX));
      const x2 = Math.max(left, Math.min(right, chartSelection.endX));
      context.fillStyle = themeColor("--focus-ring", "rgba(65, 190, 222, 0.42)");
      context.strokeStyle = themeColor("--accent", "#62c6e2");
      context.lineWidth = 1;
      context.fillRect(Math.min(x1, x2), top, Math.abs(x2 - x1), bottom - top);
      context.strokeRect(Math.min(x1, x2), top, Math.abs(x2 - x1), bottom - top);
    }
    if (chartCursorTimestamp !== null) {
      const x = chartCursorX(chart);
      if (x !== null) {
        const accent = themeColor("--accent", "#62c6e2");
        context.strokeStyle = themeColor("--chart-text", "#ffffff");
        context.lineWidth = 7;
        context.shadowColor = accent;
        context.shadowBlur = 12;
        context.beginPath();
        context.moveTo(x, top);
        context.lineTo(x, bottom);
        context.stroke();
        context.shadowBlur = 0;
        context.strokeStyle = accent;
        context.lineWidth = 3;
        context.setLineDash([7, 4]);
        context.beginPath();
        context.moveTo(x, top);
        context.lineTo(x, bottom);
        context.stroke();
        context.setLineDash([]);
        context.fillStyle = themeColor("--chart-text", "#ffffff");
        context.beginPath();
        context.arc(x, top + 8, 7, 0, Math.PI * 2);
        context.fill();
        context.strokeStyle = accent;
        context.lineWidth = 2;
        context.stroke();
      }
    }
    context.restore();
  },
};

function bindChartRangeSelection(chart) {
  const canvas = chart.canvas;
  canvas.addEventListener("pointerdown", (event) => {
    const { left, right, top, bottom } = chart.chartArea;
    const x = chartPointerX(chart, event);
    const rect = canvas.getBoundingClientRect();
    const y = (event.clientY - rect.top) * (chart.height / rect.height);
    if (event.button !== 0 || chartPoints.length < 2 || x < left || x > right || y < top || y > bottom) return;

    if (chartCursorTimestamp !== null) {
      const cursorX = chartCursorX(chart);
      if (
        cursorX !== null
        && Math.abs(x - cursorX) <= 22
        && Math.abs(y - (top + 8)) <= 18
      ) {
        chartCursorDrag = { pointerId: event.pointerId, originalTimestamp: chartCursorTimestamp };
        canvas.setPointerCapture(event.pointerId);
        event.preventDefault();
        return;
      }
    }

    chartSelection = { pointerId: event.pointerId, startX: x, endX: x };
    canvas.setPointerCapture(event.pointerId);
    event.preventDefault();
    chart.draw();
  });
  canvas.addEventListener("pointermove", (event) => {
    if (chartCursorDrag?.pointerId === event.pointerId) {
      const { left, right } = chart.chartArea;
      const index = chartIndexAtX(chart, Math.max(left, Math.min(right, chartPointerX(chart, event))));
      if (index !== null) {
        chartCursorTimestamp = chartPoints[index];
        updateHistoricalSnapshotNotice();
        chartCursorSlider.value = String(index);
        chartCursorLabel.value = fmtEastern(new Date(chartCursorTimestamp).toISOString());
        chart.draw();
      }
      return;
    }
    if (!chartSelection && chartCursorTimestamp !== null) {
      const { left, right, top, bottom } = chart.chartArea;
      const x = chartPointerX(chart, event);
      const rect = canvas.getBoundingClientRect();
      const y = (event.clientY - rect.top) * (chart.height / rect.height);
      const cursorX = chartCursorX(chart);
      canvas.style.cursor = x >= left && x <= right && y >= top && y <= top + 26 && cursorX !== null && Math.abs(x - cursorX) <= 22
        ? "ew-resize"
        : "crosshair";
    }
    if (!chartSelection || chartSelection.pointerId !== event.pointerId) return;
    const { left, right } = chart.chartArea;
    chartSelection.endX = Math.max(left, Math.min(right, chartPointerX(chart, event)));
    chart.draw();
  });
  canvas.addEventListener("pointerup", (event) => {
    if (chartCursorDrag?.pointerId === event.pointerId) {
      chartCursorDrag = null;
      canvas.style.cursor = "crosshair";
      updateChartNavigation();
      Promise.allSettled([loadStatusCards(chartCursorTimestamp), loadLatestHops()]);
      return;
    }
    if (!chartSelection || chartSelection.pointerId !== event.pointerId) return;
    const selection = chartSelection;
    chartSelection = null;
    chart.draw();
    const xScale = chart.scales.x;
    const leftIndex = xScale.getValueForPixel(Math.min(selection.startX, selection.endX));
    const rightIndex = xScale.getValueForPixel(Math.max(selection.startX, selection.endX));
    if (!Number.isFinite(leftIndex) || !Number.isFinite(rightIndex)) return;
    const startIndex = Math.max(0, Math.floor(leftIndex));
    const endIndex = Math.min(chartPoints.length - 1, Math.ceil(rightIndex));
    if (endIndex <= startIndex || Math.abs(selection.endX - selection.startX) < 8) return;
    const cursorIndex = chartIndexAtX(chart, selection.endX);
    applyChartTimeRange(
      chartPoints[startIndex],
      chartPoints[endIndex],
      cursorIndex === null ? chartPoints[endIndex] : chartPoints[cursorIndex]
    );
  });
  canvas.addEventListener("pointercancel", (event) => {
    if (chartCursorDrag?.pointerId === event.pointerId) {
      chartCursorTimestamp = chartCursorDrag.originalTimestamp;
      chartCursorDrag = null;
      updateHistoricalSnapshotNotice();
      updateChartNavigation();
      chart.draw();
    }
    chartSelection = null;
    chart.draw();
  });
}

async function applyChartTimeRange(startTimestamp, endTimestamp, cursorTimestamp) {
  chartCursorTimestamp = cursorTimestamp;
  updateHistoricalSnapshotNotice();
  if (!chartZoomReturnRange) {
    const baseRange = selectedChartRangeBounds();
    chartZoomReturnRange = {
      window: windowSelect.value,
      start: customStart.value,
      end: customEnd.value,
      baseStart: baseRange.start,
      baseEnd: baseRange.end,
    };
  }
  const start = new Date(Math.floor(startTimestamp / 1000) * 1000);
  const end = new Date(Math.ceil(endTimestamp / 1000) * 1000);
  customStart.value = dateToLocalInputValue(start);
  customEnd.value = dateToLocalInputValue(end);
  windowSelect.value = "custom";
  updateCustomWindowVisibility();
  resetChartZoomBtn.classList.remove("hidden");
  updateChartNavigation();
  await refreshAll();
}

function clearChartZoomReturnRange() {
  chartZoomReturnRange = null;
  resetChartZoomBtn.classList.add("hidden");
  updateChartNavigation();
}

async function resetChartZoom() {
  if (!chartZoomReturnRange) return;
  clearChartCursor();
  windowSelect.value = chartZoomReturnRange.window;
  customStart.value = chartZoomReturnRange.start;
  customEnd.value = chartZoomReturnRange.end;
  clearChartZoomReturnRange();
  updateCustomWindowVisibility();
  await refreshAll();
}

function drawFallbackChart(canvas, labels, series) {
  const ratio = window.devicePixelRatio || 1;
  const rect = canvas.getBoundingClientRect();
  const width = Math.max(rect.width || 900, 320);
  const height = Math.max(rect.height || canvas.height || 220, 160);
  canvas.width = width * ratio;
  canvas.height = height * ratio;
  const ctx = canvas.getContext("2d");
  ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
  ctx.clearRect(0, 0, width, height);

  const values = series.flatMap((s) => s.data).filter((v) => v !== null && v !== undefined && Number.isFinite(Number(v))).map(Number);
  if (!values.length) {
    ctx.fillStyle = themeColor("--chart-muted", "#afbdd0");
    ctx.fillText("No chart data yet", 16, 28);
    return;
  }

  const padding = { left: 46, right: 16, top: 18, bottom: 30 };
  const min = Math.min(0, ...values);
  const max = Math.max(...values);
  const span = max === min ? 1 : max - min;
  const plotWidth = width - padding.left - padding.right;
  const plotHeight = height - padding.top - padding.bottom;

  ctx.strokeStyle = themeColor("--chart-grid", "rgba(175, 195, 220, 0.2)");
  ctx.lineWidth = 1;
  ctx.beginPath();
  ctx.moveTo(padding.left, padding.top);
  ctx.lineTo(padding.left, padding.top + plotHeight);
  ctx.lineTo(padding.left + plotWidth, padding.top + plotHeight);
  ctx.stroke();

  ctx.fillStyle = themeColor("--chart-muted", "#afbdd0");
  ctx.font = "12px sans-serif";
  ctx.fillText(max.toFixed(1), 4, padding.top + 4);
  ctx.fillText(min.toFixed(1), 4, padding.top + plotHeight);
  if (labels.length) {
    ctx.fillText(labels[0], padding.left, height - 8);
    ctx.fillText(labels[labels.length - 1], Math.max(padding.left, width - 76), height - 8);
  }

  series.forEach((s) => {
    ctx.strokeStyle = s.color;
    ctx.lineWidth = 2;
    ctx.beginPath();
    let started = false;
    s.data.forEach((value, index) => {
      if (value === null || value === undefined || !Number.isFinite(Number(value))) return;
      const x = padding.left + (labels.length <= 1 ? 0 : (index / (labels.length - 1)) * plotWidth);
      const y = padding.top + plotHeight - ((Number(value) - min) / span) * plotHeight;
      if (!started) {
        ctx.moveTo(x, y);
        started = true;
      } else {
        ctx.lineTo(x, y);
      }
    });
    ctx.stroke();
  });
}

async function loadStatusCards(asOfTimestamp = null) {
  const url = asOfTimestamp === null
    ? "/api/latest"
    : `/api/latest?at=${encodeURIComponent(new Date(asOfTimestamp).toISOString())}`;
  const res = await fetch(url);
  const data = applySavedCardOrder(await res.json());
  const fragment = document.createDocumentFragment();
  data.forEach((t) => {
    const lossClass = t.dest_loss_pct > 5 ? "bad" : (t.dest_loss_pct > 0 || t.dns_validation_warning) ? "warn" : "";
    const div = document.createElement("div");
    div.className = `card target-card ${lossClass} ${t.target === targetSelect.value ? "selected" : ""}`;
    div.dataset.target = t.target;
    div.draggable = true;
    div.tabIndex = 0;
    div.setAttribute("role", "button");
    div.setAttribute("aria-label", `Select ${t.label || t.target}`);
    div.addEventListener("click", async () => {
      if (cardDragMoved) return;
      targetSelect.value = t.target;
      await refreshAll();
    });
    div.addEventListener("dragstart", (event) => {
      draggedTarget = t.target;
      cardDragMoved = true;
      div.classList.add("dragging");
      event.dataTransfer.effectAllowed = "move";
      event.dataTransfer.setData("text/plain", t.target);
    });
    div.addEventListener("dragover", (event) => {
      event.preventDefault();
      if (draggedTarget && draggedTarget !== t.target) div.classList.add("drag-over");
    });
    div.addEventListener("dragleave", () => div.classList.remove("drag-over"));
    div.addEventListener("drop", (event) => {
      event.preventDefault();
      const source = statusCards.querySelector(`[data-target="${CSS.escape(draggedTarget || "")}"]`);
      if (!source || source === div) return;
      const cards = [...statusCards.querySelectorAll(".target-card")];
      const sourceIndex = cards.indexOf(source);
      const targetIndex = cards.indexOf(div);
      if (sourceIndex < targetIndex) div.after(source);
      else div.before(source);
      saveCardOrder();
      clearCardDragStyles();
    });
    div.addEventListener("dragend", () => {
      draggedTarget = null;
      clearCardDragStyles();
      setTimeout(() => { cardDragMoved = false; }, 0);
    });
    div.addEventListener("keydown", async (event) => {
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        targetSelect.value = t.target;
        await refreshAll();
      }
    });
    const hasQualityScore = typeof t.quality?.score === "number" && Number.isFinite(t.quality.score);
    const qualityScore = hasQualityScore ? Math.max(0, Math.min(100, t.quality.score)) : null;
    const qualityGrade = String(t.quality?.grade || "Unknown");
    const qualityScoreLabel = qualityScore === null ? "—" : qualityScore;
    const thresholds = t.effective_alerts || {};
    div.innerHTML = `
      <div class="card-heading">
        <div>
          <h3>${escapeHTML(t.label || t.target)}</h3>
          <div class="target-hostname">${escapeHTML(t.target)}</div>
        </div>
        <span
          class="quality-badge ${escapeHTML(qualityGrade.toLowerCase())}"
          style="--quality-level:${qualityScore ?? 0}%"
          role="${qualityScore === null ? "status" : "meter"}"
          aria-label="${qualityScore === null ? "Health score unavailable" : `Health score ${qualityScore} out of 100`}"
          ${qualityScore === null ? "" : `aria-valuemin="0" aria-valuemax="100" aria-valuenow="${qualityScore}"`}
          title="${escapeHTML(qualityScore === null ? qualityGrade : `${qualityScore}/100 ${qualityGrade}`)}"
        >
          <span class="quality-meter-label">
            <strong>${qualityScoreLabel}</strong>
            <span>${escapeHTML(qualityGrade)}</span>
          </span>
          <span class="quality-track" aria-hidden="true">
            <span class="quality-fill"></span>
          </span>
        </span>
      </div>
      <div class="row"><span>Resolved IP</span><b>${escapeHTML(t.resolved_ip || "-")}</b></div>
      <div class="row"><span>Path probe</span><b class="${t.mtr_status === "up" ? "metric-good" : "metric-warn"}">${escapeHTML(t.mtr_status || (t.success ? "up" : "down"))}</b></div>
      <div class="row"><span>Endpoint/service</span><b class="${t.service_reachable === true ? "metric-good" : t.service_reachable === false ? "metric-warn" : ""}">${t.service_reachable === true ? "reachable" : t.service_reachable === false ? "unreachable" : t.endpoint_status === "unknown" ? "unknown" : "not configured"}</b></div>
      ${t.dns_sinkhole_match ? `<div class="row warn-text"><span>DNS security range</span><b>${escapeHTML(t.dns_sinkhole_range)}</b></div>` : ""}
      ${t.dns_validation_warning ? `<div class="row warn-text"><span>DNS warning</span><b>${escapeHTML(t.dns_validation_warning)}</b></div>` : ""}
      <div class="row"><span>Quality reason</span><b>${escapeHTML((t.quality?.reasons || ["-"])[0])}</b></div>
      <div class="row"><span>DNS time</span><b>${fmt(t.dns_ms)} ms</b></div>
      <div class="row"><span>Hop count</span><b>${t.hop_count ?? "-"}</b></div>
      <div class="row"><span>Dest avg latency</span><b class="${metricStateClass(t.dest_avg_ms, thresholds.latency_ms)}">${fmt(t.dest_avg_ms)} ms</b></div>
      <div class="row"><span>Probe jitter</span><b class="${metricStateClass(t.dest_jitter_ms, thresholds.jitter_ms)}">${fmt(t.dest_jitter_ms)} ms</b></div>
      <div class="row"><span>Dest loss</span><b class="${metricStateClass(t.dest_loss_pct, thresholds.loss_pct)}">${fmt(t.dest_loss_pct)}%</b></div>
      <div class="row"><span>Endpoint ${escapeHTML(t.endpoint_probe_protocol || "probe")}</span><b class="${metricStateClass(t.endpoint_avg_ms, thresholds.latency_ms)}">${fmt(t.endpoint_avg_ms)} ms</b></div>
      <div class="row"><span>Endpoint jitter/loss</span><b class="metric-combined">
        <span class="metric-value ${metricStateClass(t.endpoint_jitter_ms, thresholds.jitter_ms)}">${fmt(t.endpoint_jitter_ms)} ms</span>
        <span class="metric-separator">/</span>
        <span class="metric-value ${metricStateClass(t.endpoint_loss_pct, thresholds.loss_pct)}">${fmt(t.endpoint_loss_pct)}%</span>
      </b></div>
      <div class="row"><span>Latency vs baseline</span><b>${fmt(t.latency_deviation_pct)}%</b></div>
      <div class="row"><span>Path changed</span><b class="${t.path_changed ? "metric-warn" : "metric-good"}">${t.path_changed ? "YES" : "no"}</b></div>
      <div class="row"><span>Last path change (ET)</span><b>${t.last_path_change ? fmtEastern(t.last_path_change) : "Never"}</b></div>
      <div class="row"><span>Last check (ET)</span><b>${fmtEastern(t.timestamp)}</b></div>
      ${(t.ports || [])
        .map(
          (p) =>
            `<div class="row"><span>${escapeHTML(p.protocol.toUpperCase())}/${escapeHTML(p.port)}</span><b>${p.success ? fmt(p.latency_ms) + " ms" : "FAIL"}</b></div>`
        )
        .join("")}
    `;
    fragment.appendChild(div);
  });
  statusCards.replaceChildren(fragment);
}

async function loadAlerts() {
  const [alertsResponse, countResponse] = await Promise.all([
    fetch("/api/alerts?limit=5&recent_minutes=30"),
    fetch("/api/alerts/count?recent_minutes=30"),
  ]);
  recentAlerts = await alertsResponse.json();
  const visibleAlertIds = new Set(recentAlerts.map((alert) => String(alert.id)));
  expandedRecentAlertIds.forEach((alertId) => {
    if (!visibleAlertIds.has(alertId)) expandedRecentAlertIds.delete(alertId);
  });
  const { count } = await countResponse.json();
  recentTickerAlertCount.textContent = String(count);
  recentTickerAlertCount.setAttribute("aria-label", `${count} alerts in the last 30 minutes`);
  renderRecentAlerts();
}

function renderAlertsTicker() {
  if (!recentAlerts.length) {
    alertsTickerTrack.innerHTML = '<span class="alerts-ticker-sequence"><span>No recent alerts</span></span>';
    alertsTickerTrack.classList.remove("scrolling");
    return;
  }

  const tickerItems = recentAlerts.map((alert) => {
    const presentation = window.PathScopeAlertDetails.presentAlert(alert);
    return `
      <span class="alerts-ticker-item">
        <strong class="alerts-ticker-severity ${escapeHTML(presentation.severityClass)}">${escapeHTML(presentation.severityLabel)}</strong>
        <strong>${escapeHTML(presentation.title)}</strong>
        <span>${escapeHTML(alert.target)} - ${escapeHTML(presentation.summary)}</span>
        <small>${escapeHTML(fmtEastern(alert.timestamp))}</small>
      </span>
    `;
  }).join('<span class="alerts-ticker-separator" aria-hidden="true">&bull;</span>');
  alertsTickerTrack.innerHTML = `
    <span class="alerts-ticker-sequence">${tickerItems}</span>
    <span class="alerts-ticker-sequence" aria-hidden="true">${tickerItems}</span>
  `;
  requestAnimationFrame(updateAlertsTickerOverflow);
}

function updateAlertsTickerOverflow() {
  const sequence = alertsTickerTrack.firstElementChild;
  const isOverflowing = Boolean(sequence && sequence.scrollWidth > alertsTickerViewport.clientWidth);
  alertsTickerTrack.classList.toggle("scrolling", isOverflowing);
  if (isOverflowing) {
    alertsTickerTrack.style.setProperty("--ticker-duration", `${Math.max(14, sequence.scrollWidth / 42)}s`);
  }
}

function renderRecentAlerts() {
  recentAlertsSection.classList.toggle("expanded", !alertsMinimized);
  alertsList.classList.toggle("minimized", alertsMinimized);
  toggleAlertsBtn.setAttribute("aria-expanded", String(!alertsMinimized));
  toggleAlertsBtn.setAttribute(
    "aria-label",
    `${recentTickerAlertCount.textContent} recent alerts. ${alertsMinimized ? "Expand" : "Collapse"} alert ticker`
  );
  alertsToggleLabel.textContent = alertsMinimized ? "Expand" : "Collapse";
  renderAlertsTicker();
  if (alertsMinimized) {
    alertsList.replaceChildren();
    return;
  }

  if (!recentAlerts.length) {
    alertsList.innerHTML = '<div class="alert-empty">No recent alerts. Full history is on the Alerts page.</div>';
    return;
  }

  const fragment = document.createDocumentFragment();
  recentAlerts.forEach((alert, index) => {
    const alertId = String(alert.id);
    const detailsExpanded = expandedRecentAlertIds.has(alertId);
    const item = document.createElement("div");
    const presentation = window.PathScopeAlertDetails.presentAlert(alert);
    item.className = `alert-item recent-alert-item ${presentation.severityClass}${detailsExpanded ? " details-open" : ""}`;
    item.innerHTML = `
      <div class="recent-alert-content">
        <div class="recent-alert-heading">
          <strong>${index + 1}. ${escapeHTML(presentation.title)}</strong>
          <span>${escapeHTML(alert.target)}</span>
          <span class="alert-severity alert-severity-${presentation.severityClass}">${escapeHTML(presentation.severityLabel)}</span>
        </div>
        <p class="alert-summary">${escapeHTML(presentation.summary)}</p>
        <small>${escapeHTML(fmtEastern(alert.timestamp))}</small>
        <div id="recent-alert-details-${escapeHTML(alertId)}" class="recent-alert-details${detailsExpanded ? "" : " hidden"}">
          ${window.PathScopeAlertDetails.renderContent(alert.details, alert.kind)}
        </div>
      </div>
      <div class="recent-alert-overlay">
        <a class="recent-alert-action" href="/alerts?alert_id=${encodeURIComponent(alert.id)}">View alert</a>
        ${alert.kind === "path_change" && alert.run_id && alert.has_event ? `<a class="recent-alert-action" href="/events?event_id=${encodeURIComponent(alert.run_id)}">View event</a>` : ""}
        <button class="recent-alert-action recent-alert-details-toggle" type="button" aria-expanded="${detailsExpanded}" aria-controls="recent-alert-details-${escapeHTML(alertId)}">${detailsExpanded ? "Hide details" : "Details"}</button>
      </div>
    `;
    item.querySelector(".recent-alert-details-toggle").addEventListener("click", (event) => {
      const isExpanded = event.currentTarget.getAttribute("aria-expanded") === "true";
      const nextExpanded = !isExpanded;
      item.classList.toggle("details-open", nextExpanded);
      item.querySelector(".recent-alert-details").classList.toggle("hidden", !nextExpanded);
      event.currentTarget.setAttribute("aria-expanded", String(nextExpanded));
      event.currentTarget.textContent = nextExpanded ? "Hide details" : "Details";
      if (nextExpanded) expandedRecentAlertIds.add(alertId);
      else expandedRecentAlertIds.delete(alertId);
    });
    fragment.appendChild(item);
  });
  alertsList.replaceChildren(fragment);
}

async function loadTargets(selectedTarget = targetSelect.value) {
  const res = await fetch("/api/targets");
  const targets = await res.json();
  targetSelect.innerHTML = "";
  targets.forEach((target) => {
    const option = document.createElement("option");
    option.value = target.host;
    option.textContent = `${target.label} (${target.host})`;
    targetSelect.appendChild(option);
  });
  if (targets.some((target) => target.host === selectedTarget)) {
    targetSelect.value = selectedTarget;
  } else if (targets.length) {
    targetSelect.value = targets[0].host;
  }
}

async function loadCharts() {
  const target = targetSelect.value;
  if (!target) return;
  const params = rangeParams();
  params.set("target", target);
  const res = await fetch(`/api/summary?${params.toString()}`);
  const points = await res.json();

  chartPoints = points.map((point) => new Date(point.timestamp).getTime());
  if (chartCursorTimestamp !== null && chartPoints.length) {
    chartCursorTimestamp = Math.max(
      chartPoints[0],
      Math.min(chartPoints[chartPoints.length - 1], chartCursorTimestamp)
    );
    updateHistoricalSnapshotNotice();
  }
  updateChartNavigation();
  const labels = points.map((p) => fmtEastern(p.timestamp, false));
  const avgMs = points.map((p) => p.avg_ms);
  const jitterMs = points.map((p) => p.jitter_ms);
  const lossPct = points.map((p) => p.loss_pct);
  const endpointAvgMs = points.map((p) => p.endpoint_avg_ms);
  const endpointLossPct = points.map((p) => p.endpoint_loss_pct);
  const hopCounts = points.map((p) => {
    const count = Number(p.hop_count);
    return Number.isInteger(count) && count >= 0 ? count : null;
  });
  const seriesColors = chartSeriesColors();

  if (typeof Chart === "undefined") {
    drawFallbackChart(document.getElementById("latencyChart"), labels, [
      { data: avgMs, color: seriesColors[0] },
      { data: endpointAvgMs, color: seriesColors[1] },
      { data: jitterMs, color: seriesColors[2] },
      { data: lossPct, color: seriesColors[3] },
      { data: endpointLossPct, color: seriesColors[4] },
    ]);
    drawFallbackChart(document.getElementById("hopCountChart"), labels, [{ data: hopCounts, color: seriesColors[5] }]);
    updateChartNavigation();
    return;
  }

  if (latencyChart) {
    latencyChart.data.labels = labels;
    [avgMs, endpointAvgMs, jitterMs, lossPct, endpointLossPct].forEach((series, i) => {
      latencyChart.data.datasets[i].data = series;
    });
    latencyChart.update("none");
  } else {
  latencyChart = new Chart(document.getElementById("latencyChart"), {
    type: "line",
    plugins: [chartRangeSelectionPlugin],
    data: {
      labels,
      datasets: [
        { label: "Avg latency (ms)", data: avgMs, borderColor: seriesColors[0], borderWidth: 1.5, yAxisID: "y", tension: 0.2, pointRadius: 0 },
        { label: "Endpoint RTT (ms)", data: endpointAvgMs, borderColor: seriesColors[1], borderWidth: 1.5, yAxisID: "y", tension: 0.2, pointRadius: 0 },
        { label: "Probe jitter (ms)", data: jitterMs, borderColor: seriesColors[2], borderWidth: 1.25, yAxisID: "y", tension: 0.2, pointRadius: 0 },
        { label: "Loss %", data: lossPct, borderColor: seriesColors[3], borderWidth: 1.25, yAxisID: "y1", tension: 0.2, pointRadius: 0 },
        {
          label: "Endpoint loss %",
          data: endpointLossPct,
          borderColor: seriesColors[4],
          backgroundColor: seriesColors[4],
          borderDash: [5, 4],
          borderWidth: 1.75,
          yAxisID: "y1",
          tension: 0.2,
          pointRadius: 1.5,
          pointHoverRadius: 4,
          spanGaps: true,
        },
      ],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      interaction: { mode: "index", intersect: false },
      plugins: { legend: { labels: { boxWidth: 10, color: themeColor("--chart-text", "#e8eff7"), font: { size: 11, weight: "600" } } } },
      scales: {
        x: {
          grid: { color: themeColor("--chart-grid", "rgba(175, 195, 220, 0.2)") },
          ticks: { color: themeColor("--chart-muted", "#afbdd0"), maxTicksLimit: 8, font: { size: 10, weight: "600" } },
        },
        y: {
          position: "left",
          grid: { color: themeColor("--chart-grid", "rgba(175, 195, 220, 0.2)") },
          title: { display: true, text: "ms", color: themeColor("--chart-text", "#e8eff7"), font: { size: 12, weight: "700" } },
          ticks: { color: themeColor("--chart-text", "#e8eff7"), font: { size: 10, weight: "600" } },
        },
        y1: {
          position: "right",
          beginAtZero: true,
          suggestedMax: 5,
          title: { display: true, text: "%", color: themeColor("--chart-text", "#e8eff7"), font: { size: 12, weight: "700" } },
          grid: { drawOnChartArea: false },
          ticks: { color: themeColor("--chart-text", "#e8eff7"), font: { size: 10, weight: "600" } },
        },
      },
    },
  });
  bindChartRangeSelection(latencyChart);
  }

  if (hopCountChart) {
    hopCountChart.data.labels = labels;
    hopCountChart.data.datasets[0].data = hopCounts;
    hopCountChart.update("none");
  } else {
  hopCountChart = new Chart(document.getElementById("hopCountChart"), {
    type: "line",
    data: {
      labels,
      datasets: [{ label: "Hop count", data: hopCounts, borderColor: seriesColors[5], borderWidth: 1.5, stepped: true, pointRadius: 0 }],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: { legend: { labels: { boxWidth: 10, color: themeColor("--chart-text", "#e8eff7"), font: { size: 11, weight: "600" } } } },
      scales: {
        x: { grid: { color: themeColor("--chart-grid", "rgba(175, 195, 220, 0.2)") }, ticks: { color: themeColor("--chart-muted", "#afbdd0"), maxTicksLimit: 8, font: { size: 10, weight: "600" } } },
        y: {
          grid: { color: themeColor("--chart-grid", "rgba(175, 195, 220, 0.2)") },
          title: { display: true, text: "hops", color: themeColor("--chart-text", "#e8eff7"), font: { size: 12, weight: "700" } },
          beginAtZero: true,
          suggestedMax: 10,
          ticks: {
            color: themeColor("--chart-text", "#e8eff7"),
            font: { size: 10, weight: "600" },
            stepSize: 1,
            precision: 0,
            callback: (value) => Number.isInteger(value) ? value : null,
          },
        },
      },
    },
  });
  }
}

async function loadLatestHops() {
  const requestId = ++latestHopsRequestId;
  const target = targetSelect.value;
  if (!target) {
    if (requestId !== latestHopsRequestId) return;
    latestHopRecords = [];
    latestHopRunTimestamp = null;
    latestTracepath = null;
    renderRecentEvents([]);
    renderLatestHops();
    renderTracepath();
    return;
  }
  const params = rangeParams();
  params.set("target", target);
  params.set("limit", "1");
  if (chartCursorTimestamp !== null) {
    params.set("at", new Date(chartCursorTimestamp).toISOString());
  }
  const runsRes = await fetch(`/api/runs?${params.toString()}`);
  if (requestId !== latestHopsRequestId) return;
  const runs = await runsRes.json();
  if (!runs.length) {
    latestHopRecords = [];
    latestHopRunTimestamp = null;
    latestTracepath = null;
    renderRecentEvents([]);
    renderLatestHops();
    renderTracepath();
    return;
  }

  if (chartCursorTimestamp === null) {
    const eventParams = rangeParams();
    eventParams.set("target", target);
    eventParams.set("limit", "4");
    try {
      const eventsRes = await fetch(`/api/events?${eventParams.toString()}`);
      if (requestId !== latestHopsRequestId) return;
      if (!eventsRes.ok) throw new Error(`HTTP ${eventsRes.status}`);
      renderRecentEvents(await eventsRes.json());
    } catch {
      if (requestId !== latestHopsRequestId) return;
      if (!incidentContext.querySelector(".event-load-error")) {
        const error = document.createElement("p");
        error.className = "event-load-error";
        incidentContext.appendChild(error);
      }
      incidentContext.querySelector(".event-load-error").textContent =
        "Could not load event summaries. Check API access and refresh.";
    }
  }
  const hopsRes = await fetch(`/api/runs/${runs[0].id}/hops`);
  if (requestId !== latestHopsRequestId) return;
  const hops = await hopsRes.json();
  if (requestId !== latestHopsRequestId) return;
  latestHopRecords = hops;
  latestHopRunTimestamp = fmtEastern(runs[0].timestamp);
  latestTracepath = runs[0].tracepath;
  renderLatestHops();
  renderTracepath();
}

function renderRecentEvents(events) {
  const fragment = document.createDocumentFragment();
  if (!events.length) {
    const empty = document.createElement("p");
    empty.className = "event-empty";
    empty.textContent = "No path changes or probe incidents in the selected window.";
    fragment.appendChild(empty);
  } else {
    events.slice(0, 4).forEach((event) => {
      fragment.appendChild(window.PathScopeIncidentContext.createEventCard(event));
    });
  }
  incidentContext.replaceChildren(fragment);
}

function isUnknownHop(hop) {
  return !hop.host || String(hop.host).trim() === "???";
}

function renderNetworkMarker(hop) {
  const networkClass = networkMarkerClasses.has(hop.network_class) ? hop.network_class : "unknown";
  return `<span class="network-marker ${networkClass}">${escapeHTML(hop.network_type || "Network unknown")}</span>`;
}

function renderLatestHops() {
  if (chartCursorTimestamp !== null) {
    const inspectedTime = fmtEastern(new Date(chartCursorTimestamp).toISOString());
    pathSnapshotNote.textContent = latestHopRunTimestamp
      ? `Latest route at or before ${inspectedTime}; measured at ${latestHopRunTimestamp}.`
      : `No path run is available at or before ${inspectedTime}.`;
  } else {
    pathSnapshotNote.textContent = latestHopRunTimestamp
      ? `Latest route in the selected window; measured at ${latestHopRunTimestamp}.`
      : "No path run is available in the selected window.";
  }
  const visibleHops = showUnknownHops.checked ? latestHopRecords : latestHopRecords.filter((hop) => !isUnknownHop(hop));
  const hasUnknownHops = latestHopRecords.some(isUnknownHop);
  const noUnknownMessage = showUnknownHops.checked && !hasUnknownHops
    ? latestHopRunTimestamp
      ? "No unresponsive hops were reported in this run."
      : "No path run is available in this time window."
    : "";
  unknownHopsStatus.textContent = noUnknownMessage;
  unknownHopsStatus.classList.toggle("hidden", !noUnknownMessage);
  renderPathViz(visibleHops);
  const rows = document.createDocumentFragment();
  visibleHops.forEach((h) => {
    const tr = document.createElement("tr");
    if (h.loss_pct > 0) tr.className = "loss";
    tr.innerHTML = `
      <td>${escapeHTML(h.hop_num)}</td><td>${escapeHTML(latestHopRunTimestamp || "-")}</td><td>${renderNetworkMarker(h)}</td><td>${escapeHTML(h.host || "???")}</td><td>${h.probe_source === "traceroute" ? "Traceroute" : "MTR"}</td><td>${fmt(h.loss_pct)}</td><td>${escapeHTML(h.sent ?? "-")}</td>
      <td>${fmt(h.last_ms)}</td><td>${fmt(h.avg_ms)}</td><td>${fmt(h.best_ms)}</td><td>${fmt(h.worst_ms)}</td><td>${fmt(h.stdev_ms)}</td>
      <td title="${escapeHTML(h.asn_source ? `Source: ${h.asn_source}` : "ASN source unavailable")}">${escapeHTML(h.asn || "-")}</td><td>${escapeHTML(h.org || "-")}</td><td>${escapeHTML(h.bgp_prefix || "-")}</td><td>${escapeHTML(h.country || "-")}</td><td>${escapeHTML(h.city || "-")}</td>
    `;
    rows.appendChild(tr);
  });
  hopsTableBody.replaceChildren(rows);
}

function renderTracepath() {
  tracepathPanel.classList.toggle("hidden", !latestTracepath);
  tracepathHopList.replaceChildren();
  if (!latestTracepath) {
    tracepathSummary.textContent = "";
    return;
  }

  if (latestTracepath.error) {
    tracepathSummary.textContent = `Tracepath could not collect data: ${latestTracepath.error}`;
    return;
  }

  const metrics = [
    `UDP port ${latestTracepath.port ?? "-"}`,
    `path MTU ${latestTracepath.path_mtu_bytes ? `${latestTracepath.path_mtu_bytes} bytes` : "unknown"}`,
    `outbound hops ${latestTracepath.hop_count ?? "unknown"}`,
    `return-hop estimate ${latestTracepath.return_hop_count ?? "unknown"}`,
    latestTracepath.destination_reached ? "destination reached" : "destination not confirmed",
  ];
  if (
    latestTracepath.hop_count !== null
    && latestTracepath.hop_count !== undefined
    && latestTracepath.return_hop_count !== null
    && latestTracepath.return_hop_count !== undefined
    && latestTracepath.hop_count !== latestTracepath.return_hop_count
  ) {
    metrics.push("ASYM? hop-count mismatch");
  }
  tracepathSummary.textContent = metrics.join(" · ");

  const hops = latestTracepath.hops || [];
  if (!hops.length) {
    tracepathHopList.textContent = "No tracepath hops responded.";
    return;
  }

  const fragment = document.createDocumentFragment();
  hops.forEach((hop) => {
    const item = document.createElement("div");
    item.className = "tracepath-hop";
    const detail = document.createElement("span");
    detail.textContent = `Hop ${hop.hop_num}: ${hop.host} · ${fmt(hop.rtt_ms)} ms`;
    item.appendChild(detail);
    if (hop.asymm_return_hops !== null && hop.asymm_return_hops !== undefined) {
      const marker = document.createElement("strong");
      marker.className = "tracepath-asymmetry";
      marker.textContent = `ASYM? back ${hop.asymm_return_hops}`;
      marker.title = "Tracepath's estimated return-hop count; this is a best-effort hint.";
      item.appendChild(marker);
    }
    if (hop.pmtu_bytes) {
      const mtu = document.createElement("span");
      mtu.className = "tracepath-hop-mtu";
      mtu.textContent = `PMTU ${hop.pmtu_bytes}`;
      item.appendChild(mtu);
    }
    fragment.appendChild(item);
  });
  tracepathHopList.replaceChildren(fragment);
}

function renderPathViz(hops) {
  const railWidth = Math.max(pathViz.clientWidth - 28, 420);
  const previousScrollLeft = pathViz.scrollLeft;
  pathHoverDetails.textContent = hops.length ? "Hover a hop for quick route details." : "No path data yet.";
  Object.assign(pathViz.style, {
    display: "block",
    overflowX: "auto",
    overflowY: "hidden",
    whiteSpace: "nowrap",
  });

  const track = document.createElement("div");
  track.className = "path-track";
  const minStep = 112;
  const nodeWidth = 38;
  const edgePad = 42;
  const step = hops.length > 1 ? Math.max(minStep, (railWidth - (edgePad * 2)) / (hops.length - 1)) : 0;
  const trackWidth = hops.length > 1 ? Math.max(railWidth, (edgePad * 2) + (step * (hops.length - 1)) + nodeWidth) : railWidth;
  const nodeLeft = (index) => hops.length > 1 ? edgePad + (index * step) : Math.max(edgePad, (trackWidth - nodeWidth) / 2);
  track.style.width = `${trackWidth}px`;
  Object.assign(track.style, {
    height: "92px",
    minWidth: "100%",
    position: "relative",
    display: "block",
  });

  hops.forEach((hop, index) => {
    const item = document.createElement("div");
    item.className = "path-hop";
    Object.assign(item.style, {
      display: "block",
      left: `${nodeLeft(index)}px`,
      position: "absolute",
      top: "10px",
      zIndex: "2",
    });
    if (index === 0) item.classList.add("source");
    if (index === hops.length - 1) item.classList.add("destination");

    if (index > 0) {
      const connector = document.createElement("div");
      connector.className = "path-connector";
      if ((hop.loss_pct || 0) > 0) connector.classList.add("bad");
      else if ((hop.avg_ms || 0) >= 150) connector.classList.add("warn");
      const connectorLeft = nodeLeft(index - 1) + nodeWidth;
      const connectorWidth = Math.max(18, nodeLeft(index) - connectorLeft);
      Object.assign(connector.style, {
        height: "3px",
        left: `${connectorLeft}px`,
        position: "absolute",
        top: "28px",
        width: `${connectorWidth}px`,
        zIndex: "1",
      });
      track.appendChild(connector);
    }

    const card = document.createElement("button");
    card.type = "button";
    card.className = "path-card";
    Object.assign(card.style, {
      alignItems: "center",
      borderRadius: "999px",
      display: "flex",
      height: "38px",
      justifyContent: "center",
      padding: "0",
      textAlign: "center",
      width: "38px",
    });
    if ((hop.loss_pct || 0) > 0) card.classList.add("bad");
    else if ((hop.avg_ms || 0) >= 150) card.classList.add("warn");

    const role = index === 0 ? "Client" : index === hops.length - 1 ? "Target" : `H${hop.hop_num}`;
    const avg = `${fmt(hop.avg_ms, 0)} ms`;

    const networkDetail = hop.network_type ? ` | ${hop.network_type}` : "";
    const prefixDetail = hop.bgp_prefix ? ` | BGP prefix ${hop.bgp_prefix}` : "";
    const probeSource = hop.probe_source === "traceroute" ? "Traceroute fallback" : "MTR";
    const details = `Hop ${hop.hop_num}: ${hop.host} | ${probeSource} | avg ${fmt(hop.avg_ms)} ms | loss ${fmt(hop.loss_pct)}% | ${hop.asn || "ASN unknown"} | ${hop.org || "Org unknown"}${prefixDetail}${networkDetail}`;
    card.title = details;
    card.addEventListener("mouseenter", () => { pathHoverDetails.textContent = details; });
    card.addEventListener("focus", () => { pathHoverDetails.textContent = details; });

    card.innerHTML = `<span class="path-badge">${escapeHTML(role)}</span>`;

    item.appendChild(card);

    const label = document.createElement("div");
    label.className = "path-node-label";
    label.innerHTML = `
      <div class="path-host">${escapeHTML(hop.host)}</div>
      <div><span class="path-metric">${avg}</span> <span class="path-loss ${hop.loss_pct > 0 ? "bad" : ""}">${fmt(hop.loss_pct, 0)}%</span></div>
    `;
    item.appendChild(label);

    track.appendChild(item);
  });

  pathViz.replaceChildren(track);
  pathViz.scrollLeft = previousScrollLeft;
}

let refreshInFlight = false;

async function refreshAll() {
  if (refreshInFlight) return;
  refreshInFlight = true;
  try {
    await Promise.allSettled([loadStatusCards(chartCursorTimestamp), loadAlerts(), loadCharts(), loadLatestHops()]);
  } finally {
    refreshInFlight = false;
  }
}

async function init() {
  await loadTargets();
  await refreshAll();
  setInterval(() => {
    // Skip background refreshes while hidden or mid-drag so they don't disrupt the user.
    if (document.hidden || draggedTarget || chartSelection || chartCursorDrag || chartSliderInteracting || chartPanInteracting) return;
    refreshAll();
  }, 15000);
  document.addEventListener("visibilitychange", () => {
    if (!document.hidden) refreshAll();
  });
}

targetSelect.addEventListener("change", refreshAll);
document.addEventListener("pathscope-theme-change", () => {
  syncChartTheme();
  if (typeof Chart === "undefined") loadCharts();
});
windowSelect.addEventListener("change", async () => {
  clearChartZoomReturnRange();
  clearChartCursor();
  updateCustomWindowVisibility();
  await refreshAll();
});
applyCustomWindow.addEventListener("click", async () => {
  clearChartZoomReturnRange();
  clearChartCursor();
  await refreshAll();
});
resetChartZoomBtn.addEventListener("click", resetChartZoom);
chartCursorSlider.addEventListener("input", updateChartCursorFromSlider);
chartCursorSlider.addEventListener("change", () => {
  updateChartCursorFromSlider();
  Promise.allSettled([loadStatusCards(chartCursorTimestamp), loadLatestHops()]);
});
chartCursorSlider.addEventListener("pointerdown", () => { chartSliderInteracting = true; });
document.addEventListener("pointerup", () => { chartSliderInteracting = false; });
document.addEventListener("pointercancel", () => { chartSliderInteracting = false; });
chartCursorSlider.addEventListener("keydown", (event) => {
  if (["ArrowLeft", "ArrowRight", "Home", "End", "PageUp", "PageDown"].includes(event.key)) {
    chartSliderInteracting = true;
  }
});
chartCursorSlider.addEventListener("keyup", () => {
  chartSliderInteracting = false;
});
chartPanSlider.addEventListener("change", () => panChartWindow(Number(chartPanSlider.value) / 1000));
chartPanSlider.addEventListener("pointerdown", () => { chartPanInteracting = true; });
document.addEventListener("pointerup", () => { chartPanInteracting = false; });
document.addEventListener("pointercancel", () => { chartPanInteracting = false; });
chartPanSlider.addEventListener("keydown", (event) => {
  if (["ArrowLeft", "ArrowRight", "Home", "End", "PageUp", "PageDown"].includes(event.key)) {
    chartPanInteracting = true;
  }
});
chartPanSlider.addEventListener("keyup", () => {
  chartPanInteracting = false;
});
chartPanBack.addEventListener("click", () => {
  const start = new Date(customStart.value).getTime();
  const duration = new Date(customEnd.value).getTime() - start;
  setChartWindowStart(start - Math.max(1000, duration * 0.1));
});
chartPanForward.addEventListener("click", () => {
  const start = new Date(customStart.value).getTime();
  const duration = new Date(customEnd.value).getTime() - start;
  setChartWindowStart(start + Math.max(1000, duration * 0.1));
});
returnLiveSnapshotBtn.addEventListener("click", () => {
  clearChartCursor();
  Promise.allSettled([loadStatusCards(), loadLatestHops()]);
});
toggleAlertsBtn.addEventListener("click", () => {
  alertsMinimized = !alertsMinimized;
  renderRecentAlerts();
});
showUnknownHops.addEventListener("change", renderLatestHops);
window.addEventListener("resize", () => {
  updateAlertsTickerOverflow();
  window.clearTimeout(window.__pathScopePathResizeTimer);
  window.__pathScopePathResizeTimer = window.setTimeout(loadLatestHops, 150);
});
helpBtn.addEventListener("click", () => setHelpOpen(true));
closeHelpBtn.addEventListener("click", () => setHelpOpen(false));
helpBackdrop.addEventListener("click", () => setHelpOpen(false));
document.addEventListener("keydown", (event) => {
  if (event.key === "Escape") setHelpOpen(false);
});
exportBtn.addEventListener("click", () => {
  const target = targetSelect.value;
  if (!target) return;
  const params = rangeParams();
  params.set("target", target);
  window.location = `/api/export.csv?${params.toString()}`;
});

updateCustomWindowVisibility();
init();
