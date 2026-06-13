/* ── Sample emails ──────────────────────────────────────────────────────── */
const SAMPLES = {
  phishing: `Subject: URGENT: Your PayPal Account Has Been Suspended!

Dear Customer,

We have detected unusual login activity on your PayPal account. Your account will be permanently closed within 24 hours unless you verify your identity IMMEDIATELY.

Click here to restore your account: http://paypal-secure-login.xyz/verify?id=38291

Failure to verify will result in permanent suspension of your account and all pending transactions will be cancelled.

Act NOW before it's too late!!!

Regards,
PayPal Security Team`,

  legit: `Subject: Your order has been shipped — Order #ORD-2024-98231

Hi Rahul,

Great news! Your order has been shipped and is on its way to you.

Order details:
- Item: Wireless Keyboard (Model: KB-750)
- Quantity: 1
- Estimated delivery: 3–5 business days

You can track your shipment using the tracking number TRK892301 on our website under "My Orders".

If you have any questions, feel free to reach out to our support team at support@store.com.

Thanks for shopping with us,
The Store Team`,
};

/* ── DOM refs ───────────────────────────────────────────────────────────── */
const emailInput  = document.getElementById("emailInput");
const analyzeBtn  = document.getElementById("analyzeBtn");
const btnLabel    = document.getElementById("btnLabel");
const charCount   = document.getElementById("charCount");
const resultPanel = document.getElementById("resultPanel");

/* ── Character counter ──────────────────────────────────────────────────── */
emailInput.addEventListener("input", () => {
  const n = emailInput.value.length;
  charCount.textContent = `${n.toLocaleString()} character${n !== 1 ? "s" : ""}`;
});

/* ── Ctrl+Enter shortcut ────────────────────────────────────────────────── */
emailInput.addEventListener("keydown", e => {
  if (e.key === "Enter" && e.ctrlKey) runAnalysis();
});

/* ── Load sample ────────────────────────────────────────────────────────── */
function loadSample(type) {
  emailInput.value = SAMPLES[type];
  emailInput.dispatchEvent(new Event("input"));
  resultPanel.classList.add("hidden");
  emailInput.focus();
}

/* ── Clear ──────────────────────────────────────────────────────────────── */
function clearInput() {
  emailInput.value = "";
  charCount.textContent = "0 characters";
  resultPanel.classList.add("hidden");
  emailInput.focus();
}

function clearResult() {
  resultPanel.classList.add("hidden");
  emailInput.focus();
}

/* ── Main analysis call ─────────────────────────────────────────────────── */
async function runAnalysis() {
  const text = emailInput.value.trim();
  if (!text) {
    shakeInput();
    return;
  }

  // Loading state
  analyzeBtn.disabled = true;
  btnLabel.textContent = "Analyzing…";
  resultPanel.classList.add("hidden");

  try {
    const res  = await fetch("/analyze", {
      method:  "POST",
      headers: { "Content-Type": "application/json" },
      body:    JSON.stringify({ email_text: text }),
    });

    if (!res.ok) {
      const err = await res.json();
      throw new Error(err.error || "Server returned an error.");
    }

    const data = await res.json();
    renderResult(data);

  } catch (err) {
    alert("Analysis failed: " + err.message);
  } finally {
    analyzeBtn.disabled = false;
    btnLabel.textContent = "Analyze Email";
  }
}

/* ── Render result ──────────────────────────────────────────────────────── */
function renderResult(data) {
  const { verdict, risk, risk_score, signals } = data;

  const verdictHeader = document.getElementById("verdictHeader");
  const verdictIcon   = document.getElementById("verdictIcon");
  const verdictRisk   = document.getElementById("verdictRisk");
  const verdictLabel  = document.getElementById("verdictLabel");
  const riskFill      = document.getElementById("riskFill");
  const riskThumb     = document.getElementById("riskThumb");
  const scoreVal      = document.getElementById("scoreVal");
  const signalsWrap   = document.getElementById("signalsWrap");
  const signalsList   = document.getElementById("signalsList");
  const cleanState    = document.getElementById("cleanState");

  // Verdict class & icon
  verdictHeader.className = "verdict-header";
  if (verdict === "Phishing Email") {
    verdictHeader.classList.add("is-phishing");
    verdictIcon.textContent = "🚨";
  } else if (verdict === "Suspicious Email") {
    verdictHeader.classList.add("is-suspicious");
    verdictIcon.textContent = "⚠️";
  } else {
    verdictHeader.classList.add("is-legit");
    verdictIcon.textContent = "✅";
  }

  verdictRisk.textContent  = risk;
  verdictLabel.textContent = verdict;

  // Risk meter
  const pct = Math.max(3, Math.min(97, risk_score));
  riskFill.style.width = pct + "%";
  riskThumb.style.left = pct + "%";
  scoreVal.textContent  = risk_score;

  // Signals
  signalsList.innerHTML = "";
  if (signals && signals.length > 0) {
    signalsWrap.classList.remove("hidden");
    cleanState.classList.add("hidden");

    signals.forEach((sig, i) => {
      const li = document.createElement("li");
      li.className = `signal-item ${sig.severity}`;
      li.style.animationDelay = `${i * 0.07}s`;
      li.innerHTML = `
        <div class="signal-dot"></div>
        <div class="signal-body">
          <div class="signal-category">${sig.category}</div>
          <div class="signal-detail">${sig.detail}</div>
        </div>
        <span class="signal-badge">${sig.severity}</span>
      `;
      signalsList.appendChild(li);
    });
  } else {
    signalsWrap.classList.add("hidden");
    cleanState.classList.remove("hidden");
  }

  resultPanel.classList.remove("hidden");
  resultPanel.scrollIntoView({ behavior: "smooth", block: "start" });
}

/* ── Shake animation for empty input ────────────────────────────────────── */
function shakeInput() {
  const panel = document.querySelector(".input-panel");
  panel.style.animation = "none";
  panel.offsetHeight; // reflow
  panel.style.animation = "shake 0.4s ease";
}

// Inject shake keyframes once
const style = document.createElement("style");
style.textContent = `
  @keyframes shake {
    0%,100%{transform:translateX(0)}
    20%    {transform:translateX(-8px)}
    40%    {transform:translateX(8px)}
    60%    {transform:translateX(-5px)}
    80%    {transform:translateX(5px)}
  }
`;
document.head.appendChild(style);
