"use strict";

const $ = selector => document.querySelector(selector);
const paths = {
  chip: "M5 5h14v14H5zM9 9h6v6H9zM9 2v3m6-3v3M9 19v3m6-3v3M2 9h3m-3 6h3M19 9h3m-3 6h3",
  refresh: "M21 5v6h-6M3 19v-6h6M21 11a9 9 0 0 0-17-3M3 13a9 9 0 0 0 17 3",
  sync: "M20 6v5h-5M4 18v-5h5M20 11a8 8 0 0 0-15-3M4 13a8 8 0 0 0 15 3",
  down: "m6 9 6 6 6-6",
  code: "m7 7-5 5 5 5m10-10 5 5-5 5M14 4l-4 16",
  target: "M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0M12 1v5m0 12v5M1 12h5m12 0h5M12 12h.1",
  server: "M3 3h18v7H3zM3 14h18v7H3zM7 6.5h.2M7 17.5h.2",
  network: "M9 2h6v6H9zM2 16h6v6H2zM16 16h6v6h-6zM12 8v4m-7 4v-4h14v4",
  clock: "M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0M12 6v6l4 2",
  eye: "M2 12Q12 -4 22 12Q12 28 2 12ZM15 12a3 3 0 1 1-6 0 3 3 0 1 1 6 0",
};
document.querySelectorAll("[data-icon]").forEach(el => {
  el.outerHTML = `<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor"
    stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="${paths[el.dataset.icon]}"/></svg>`;
});

const actions = { NO_ACTION: "No action", DROP_IP: "Block IP", RATE_LIMIT_IP: "Rate limit IP" };
const dateFormat = new Intl.DateTimeFormat(undefined, {dateStyle: "medium", timeStyle: "medium"});
let lastTimestamp;

function showDecision(report) {
  if (report && report.timestamp === lastTimestamp) return;
  lastTimestamp = report?.timestamp ?? null;
  $("#result").hidden = !report;
  $(".time").hidden = !report;
  if (!report) {
    $("#classification").textContent = "Pending";
    $("#classification").className = "";
    $("#action").textContent = "Waiting for a decision";
    $("#description").textContent = "The first recommendation will appear here when the controller sends it.";
    return;
  }
  const {timestamp, ...decision} = report;
  const received = new Date(timestamp * 1000);
  $("#received").dateTime = received.toISOString();
  $("#received").textContent = dateFormat.format(received);
  $("#classification").textContent = decision.attack_class;
  $("#classification").className = decision.attack_class === "BENIGN" ? "benign" : "threat";
  $("#action").textContent = decision.restart_dnsmasq ? "Restart dnsmasq" : actions[decision.action];
  $("#description").textContent = decision.restart_dnsmasq
    ? "Recommended DNS service restart"
    : "Recommended action · " + decision.action;
  $("#reason").textContent = decision.reason;
  $("#limit").hidden = Array.from(decision.reason).length < 200 || /[.!?]$/.test(decision.reason.trim());
  $("#target").textContent = decision.target_ip ?? "None";
  $("#protocol").textContent = decision.target_ip ? decision.protocol.toUpperCase() : "—";
  $("#port").textContent = decision.target_ip ? (decision.port ?? "All") : "—";
  $("#json").textContent = JSON.stringify(decision, null, 2);
}

async function refresh() {
  const button = $("#refresh");
  if (button.disabled) return;
  button.disabled = true;
  try {
    const response = await fetch("/api/decision", {cache: "no-store", signal: AbortSignal.timeout(6000)});
    const data = await response.json();
    if (!response.ok) throw new Error(data.detail);
    showDecision(data);
    $("#status").className = "online";
    $("#status").textContent = "Gateway online";
    $("#alert").hidden = true;
  } catch (error) {
    $("#status").className = "";
    $("#status").textContent = "Feed unavailable";
    $("#alert").textContent = (error.name === "Error" ? error.message : "Could not reach the dashboard server.")
      + (lastTimestamp != null ? " Showing the last known decision." : " Retrying automatically.");
    $("#alert").hidden = false;
    if (lastTimestamp == null) $("#description").textContent = "Waiting for the decision feed to reconnect.";
  } finally {
    $("#checked").textContent = "Last checked " + new Date().toLocaleTimeString();
    button.disabled = false;
  }
}

$("#refresh").addEventListener("click", refresh);
refresh();
setInterval(refresh, 3000);
