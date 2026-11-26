const form = document.getElementById("check-form");
const domainInput = document.getElementById("domain-input");
const selectorInput = document.getElementById("selector-input");
const statusEl = document.getElementById("status");
const reportEl = document.getElementById("report");
const submitButton = form.querySelector("button");

const CHECK_ORDER = [
  ["spf", "SPF"],
  ["dmarc", "DMARC"],
  ["dkim", "DKIM"],
  ["mx", "MX"],
  ["blacklist", "Blacklist"],
];

function renderReport(data) {
  document.getElementById("report-domain").textContent = data.domain;
  document.getElementById("report-grade").textContent = `Grade ${data.grade}`;
  document.getElementById("score-value").textContent = data.score;

  const checksEl = document.getElementById("checks");
  checksEl.innerHTML = "";

  for (const [key, label] of CHECK_ORDER) {
    const check = data.checks[key];
    const row = document.createElement("div");
    row.className = "check-row";

    const badgeClass = check.passed ? "pass" : "fail";
    const badgeText = check.passed ? "PASS" : "FAIL";

    row.innerHTML = `
      <div class="check-header">
        <span class="badge ${badgeClass}">${badgeText}</span>
        <span>${label}</span>
      </div>
      <div class="check-detail">${check.detail}</div>
      ${check.raw ? `<div class="check-raw">${check.raw}</div>` : ""}
    `;
    checksEl.appendChild(row);
  }

  reportEl.classList.remove("hidden");
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  const domain = domainInput.value.trim();
  const selector = selectorInput.value.trim();
  if (!domain) return;

  submitButton.disabled = true;
  statusEl.textContent = `Checking ${domain}...`;
  reportEl.classList.add("hidden");

  try {
    const response = await fetch("/api/check", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ domain, selector }),
    });

    if (!response.ok) {
      const body = await response.json().catch(() => ({}));
      throw new Error(body.error || `Request failed (${response.status})`);
    }

    const data = await response.json();
    statusEl.textContent = "";
    renderReport(data);
  } catch (err) {
    statusEl.textContent = `Error: ${err.message}`;
  } finally {
    submitButton.disabled = false;
  }
});
