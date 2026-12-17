const state = {
  csrf: "",
  username: "",
  role: "",
  accounts: [],
  selectedAccount: "",
  dashboard: null,
  authMode: "login",
  recoveryToken: "",
};

const byId = (id) => document.getElementById(id);
const money = new Intl.NumberFormat("en-US", {
  style: "currency",
  currency: "USD",
});

async function api(url, options = {}) {
  const headers = new Headers(options.headers || {});
  if (options.body) headers.set("Content-Type", "application/json");
  if (state.csrf) headers.set("X-CSRF-Token", state.csrf);
  const response = await fetch(url, { ...options, headers, credentials: "same-origin" });
  const contentType = response.headers.get("content-type") || "";
  const payload = contentType.includes("application/json") ? await response.json() : null;
  if (!response.ok) {
    if (response.status === 401 && state.username) showAuth();
    throw new Error(payload?.error || "The request could not be completed.");
  }
  return payload;
}

function notify(message, error = false) {
  const toast = byId("toast");
  toast.textContent = message;
  toast.classList.toggle("toast-error", error);
  toast.classList.remove("hidden");
  window.clearTimeout(notify.timeout);
  notify.timeout = window.setTimeout(() => toast.classList.add("hidden"), 3600);
}

function showAuth() {
  state.csrf = "";
  state.username = "";
  state.role = "";
  state.accounts = [];
  byId("app-view").classList.add("hidden");
  byId("auth-view").classList.remove("hidden");
}

function renderAvatar(user) {
  const avatar = byId("user-avatar");
  const initials = byId("avatar-initials");
  if (user.avatar_url) {
    avatar.src = user.avatar_url;
    avatar.classList.remove("hidden");
    initials.classList.add("hidden");
  } else {
    avatar.classList.add("hidden");
    initials.textContent = user.username.slice(0, 2).toUpperCase();
    initials.classList.remove("hidden");
  }
}

function showApp(user) {
  state.username = user.username;
  state.role = user.role;
  state.csrf = user.csrf_token;
  byId("auth-view").classList.add("hidden");
  byId("app-view").classList.remove("hidden");
  byId("user-name").textContent = user.username;
  renderAvatar(user);
  byId("role-badge").textContent = user.role === "ADMIN" ? "Administrator" : "Customer";
  byId("admin-panel").classList.toggle("hidden", user.role !== "ADMIN");
  byId("recovery-email-address").value = user.email || "";
  byId("email-status").textContent = user.email_verified
    ? `Verified recovery email: ${user.email}`
    : user.email
      ? `Recovery email not verified: ${user.email}`
      : "No recovery email is linked to this account.";
  loadDashboard().catch((error) => notify(error.message, true));
}

function setAuthMode(mode) {
  state.authMode = mode;
  const registering = mode === "register";
  byId("auth-form").classList.remove("hidden");
  byId("recovery-request-form").classList.add("hidden");
  byId("reset-password-form").classList.add("hidden");
  byId("verify-email-view").classList.add("hidden");
  byId("auth-switch").parentElement.classList.remove("hidden");
  byId("forgot-password").classList.toggle("hidden", registering);
  byId("auth-title").textContent = registering ? "Create your account" : "Welcome back";
  byId("auth-description").textContent = registering
    ? "Your local demo account is ready in moments."
    : "Sign in to your local demo account.";
  byId("auth-submit").textContent = registering ? "Create account" : "Sign in";
  byId("auth-switch-label").textContent = registering ? "Already a member?" : "New here?";
  byId("auth-switch").textContent = registering ? "Sign in" : "Create an account";
  byId("name-field").classList.toggle("hidden", !registering);
  byId("owner-name").required = registering;
  byId("register-email").required = false;
  byId("password").autocomplete = registering ? "new-password" : "current-password";
  byId("password").value = "";
}

function showRecoveryScreen(screen, token = "") {
  state.recoveryToken = token;
  byId("auth-form").classList.add("hidden");
  byId("auth-switch").parentElement.classList.add("hidden");
  byId("forgot-password").classList.add("hidden");
  byId("recovery-request-form").classList.toggle("hidden", screen !== "request");
  byId("reset-password-form").classList.toggle("hidden", screen !== "reset");
  byId("verify-email-view").classList.toggle("hidden", screen !== "verify");
  const views = {
    request: ["Recover your account", "Enter the verified email linked to your demo account."],
    reset: ["Choose a new password", "Use a new password you have not shared with anyone."],
    verify: ["Verify your email", "Confirm this address as your account recovery email."],
  };
  const [title, description] = views[screen];
  byId("auth-title").textContent = title;
  byId("auth-description").textContent = description;
}

function returnToLogin() {
  window.history.replaceState({}, "", "/");
  byId("recovery-request-form").reset();
  byId("reset-password-form").reset();
  setAuthMode("login");
}

function accountLabel(account) {
  return `${account.account_type[0]}${account.account_type.slice(1).toLowerCase()} · ${account.account_number}`;
}

function fillAccountPicker(accounts, selectedNumber) {
  const picker = byId("account-picker");
  picker.replaceChildren();
  for (const account of accounts) {
    const option = document.createElement("option");
    option.value = account.account_number;
    option.textContent = accountLabel(account);
    picker.append(option);
  }
  picker.value = selectedNumber;

  const target = byId("transfer-target");
  const currentTarget = target.value;
  target.replaceChildren();
  const scheduledTarget = byId("schedule-target");
  scheduledTarget.replaceChildren();
  const available = accounts.filter(
    (account) => account.account_number !== selectedNumber && account.status !== "CLOSED",
  );
  for (const account of available) {
    const option = document.createElement("option");
    option.value = account.account_number;
    option.textContent = accountLabel(account);
    target.append(option);
    scheduledTarget.append(option.cloneNode(true));
  }
  if (available.some((account) => account.account_number === currentTarget)) {
    target.value = currentTarget;
  }
  target.disabled = available.length === 0;
  scheduledTarget.disabled = available.length === 0;
  byId("transfer-form").querySelector('button[type="submit"]').disabled = available.length === 0;
  byId("schedule-form").querySelector('button[type="submit"]').disabled = available.length === 0;
}

async function loadDashboard(accountNumber = state.selectedAccount) {
  const query = accountNumber ? `?account=${encodeURIComponent(accountNumber)}` : "";
  const data = await api(`/api/dashboard${query}`);
  state.dashboard = data;
  state.accounts = data.accounts;
  if (!data.selected_account) {
    byId("account-picker").replaceChildren();
    return;
  }
  state.selectedAccount = data.selected_account.account_number;
  fillAccountPicker(data.accounts, state.selectedAccount);
  renderDashboard(data);
}

function renderDashboard(data) {
  const account = data.selected_account;
  const balance = Number(account.balance);
  byId("account-balance").textContent = money.format(balance);
  byId("account-meta").textContent =
    `${account.account_type[0]}${account.account_type.slice(1).toLowerCase()} account · ${account.account_number}` +
    (account.account_type === "SAVINGS" ? ` · ${(data.savings_apy * 100).toFixed(2)}% APY` : "");
  byId("loan-rate-label").textContent =
    `Demo financing at ${(data.loan_apr * 100).toFixed(2)}% APR with a monthly repayment plan.`;
  const status = byId("account-status");
  status.textContent = account.status.toLowerCase();
  status.className = `status-pill status-${account.status.toLowerCase()}`;
  byId("transaction-count").textContent = String(data.transactions.length);
  const thisMonth = new Date().toISOString().slice(0, 7);
  const monthIndex = data.months.indexOf(thisMonth);
  byId("outgoing-total").textContent = money.format(monthIndex >= 0 ? data.spending[monthIndex] : 0);

  const isClosed = account.status === "CLOSED";
  const isActive = account.status === "ACTIVE";
  byId("status-action").textContent = isActive ? "Freeze account" : "Unfreeze account";
  byId("status-action").disabled = isClosed;
  byId("close-account").disabled = isClosed || balance !== 0;
  byId("transaction-form").querySelectorAll("input, select, button").forEach((element) => {
    element.disabled = !isActive;
  });
  byId("transfer-form").querySelectorAll("input, select, button").forEach((element) => {
    element.disabled = !isActive || state.accounts.filter(
      (item) => item.account_number !== account.account_number && item.status !== "CLOSED",
    ).length === 0;
  });
  byId("loan-form").querySelectorAll("input, select, button").forEach((element) => {
    element.disabled = !isActive;
  });
  byId("schedule-form").querySelectorAll("input, select, button").forEach((element) => {
    element.disabled = !isActive || state.accounts.filter(
      (item) => item.account_number !== account.account_number && item.status !== "CLOSED",
    ).length === 0;
  });

  renderTransactions(data.transactions);
  renderLoans(data.loans || []);
  renderScheduledTransfers(data.scheduled_transfers || []);
  if (state.role === "ADMIN") {
    loadCustomers().catch((error) => notify(error.message, true));
  }
  drawBalanceChart(data.balances);
  drawSpendingChart(data.months, data.spending);
}

async function loadCustomers() {
  const result = await api("/api/admin/customers");
  const body = byId("customer-list");
  body.replaceChildren();
  byId("empty-customers").classList.toggle("hidden", result.customers.length > 0);
  for (const customer of result.customers) {
    const row = document.createElement("tr");
    const username = document.createElement("td");
    username.textContent = customer.username;
    const accounts = document.createElement("td");
    accounts.textContent = String(customer.account_count);
    const status = document.createElement("td");
    status.textContent = customer.active ? "Active" : "Suspended";
    const action = document.createElement("td");
    const toggle = document.createElement("button");
    toggle.className = "text-button";
    toggle.type = "button";
    toggle.textContent = customer.active ? "Suspend" : "Reactivate";
    toggle.addEventListener("click", async () => {
      try {
        await api(`/api/admin/customers/${customer.id}`, {
          method: "PATCH",
          body: JSON.stringify({ active: !customer.active }),
        });
        await loadCustomers();
        notify(customer.active ? "Customer suspended." : "Customer reactivated.");
      } catch (error) {
        notify(error.message, true);
      }
    });
    action.append(toggle);
    row.append(username, accounts, status, action);
    body.append(row);
  }
}

function renderLoans(loans) {
  const body = byId("loan-list");
  body.replaceChildren();
  const payments = loans.flatMap((loan) => loan.payments.map((payment) => ({
    ...payment,
    loan_id: loan.loan_id,
  })));
  byId("empty-loans").classList.toggle("hidden", payments.length > 0);
  for (const payment of payments) {
    const row = document.createElement("tr");
    const loan = document.createElement("td");
    loan.textContent = payment.loan_id.slice(0, 8);
    const due = document.createElement("td");
    due.textContent = payment.due_date;
    const amount = document.createElement("td");
    amount.textContent = money.format(Number(payment.amount));
    const principal = document.createElement("td");
    principal.textContent = money.format(Number(payment.principal));
    const interest = document.createElement("td");
    interest.textContent = money.format(Number(payment.interest));
    const status = document.createElement("td");
    status.textContent = payment.paid ? "Paid" : "Due";
    status.className = payment.paid ? "payment-paid" : "payment-due";
    row.append(loan, due, amount, principal, interest, status);
    body.append(row);
  }
}

function renderScheduledTransfers(transfers) {
  const body = byId("scheduled-list");
  body.replaceChildren();
  byId("empty-scheduled").classList.toggle("hidden", transfers.length > 0);
  for (const transfer of transfers) {
    const row = document.createElement("tr");
    const source = document.createElement("td");
    source.textContent = transfer.from_account;
    const target = document.createElement("td");
    target.textContent = transfer.to_account;
    const amount = document.createElement("td");
    amount.textContent = money.format(Number(transfer.amount));
    const due = document.createElement("td");
    due.textContent = transfer.next_due_date;
    const frequency = document.createElement("td");
    frequency.textContent = transfer.frequency_months === 0 ? "One time" : "Monthly";
    const action = document.createElement("td");
    if (transfer.active) {
      const cancel = document.createElement("button");
      cancel.className = "text-button";
      cancel.type = "button";
      cancel.textContent = "Cancel";
      cancel.addEventListener("click", async () => {
        try {
          await api(`/api/scheduled-transfers/${encodeURIComponent(transfer.transfer_id)}`, {
            method: "PATCH",
            body: JSON.stringify({ action: "cancel" }),
          });
          await loadDashboard(state.selectedAccount);
          notify("Scheduled transfer cancelled.");
        } catch (error) {
          notify(error.message, true);
        }
      });
      action.append(cancel);
    } else {
      action.textContent = "Complete";
    }
    row.append(source, target, amount, due, frequency, action);
    body.append(row);
  }
}

function renderTransactions(transactions) {
  const body = byId("transaction-list");
  body.replaceChildren();
  byId("empty-transactions").classList.toggle("hidden", transactions.length > 0);
  byId("activity-label").textContent = `${transactions.length} ${transactions.length === 1 ? "entry" : "entries"}`;
  for (const item of transactions) {
    const row = document.createElement("tr");
    const type = document.createElement("td");
    const marker = document.createElement("span");
    marker.className = "transaction-marker";
    marker.textContent = item.type;
    type.append(marker);
    const dateCell = document.createElement("td");
    const parsedDate = new Date(item.occurred_at);
    dateCell.textContent = Number.isNaN(parsedDate.getTime())
      ? item.occurred_at
      : parsedDate.toLocaleString([], { dateStyle: "medium", timeStyle: "short" });
    const description = document.createElement("td");
    description.textContent = item.description;
    const amount = document.createElement("td");
    const debit = [
      "Withdrawal",
      "Transfer sent",
      "Scheduled transfer sent",
      "Loan repayment",
    ].includes(item.type);
    amount.className = debit ? "amount-negative" : "amount-positive";
    amount.textContent = `${debit ? "−" : "+"}${money.format(Number(item.amount))}`;
    const balance = document.createElement("td");
    balance.textContent = money.format(Number(item.balance_after));
    row.append(type, dateCell, description, amount, balance);
    body.append(row);
  }
}

function setupCanvas(canvas) {
  const rect = canvas.getBoundingClientRect();
  const ratio = window.devicePixelRatio || 1;
  canvas.width = Math.max(1, Math.floor(rect.width * ratio));
  canvas.height = Math.max(1, Math.floor(rect.height * ratio));
  const context = canvas.getContext("2d");
  context.scale(ratio, ratio);
  return { context, width: rect.width, height: rect.height };
}

function drawBalanceChart(points) {
  const canvas = byId("balance-chart");
  const { context: ctx, width, height } = setupCanvas(canvas);
  ctx.clearRect(0, 0, width, height);
  const pad = { top: 16, right: 12, bottom: 30, left: 54 };
  const chartWidth = Math.max(1, width - pad.left - pad.right);
  const chartHeight = Math.max(1, height - pad.top - pad.bottom);
  ctx.font = "11px system-ui, sans-serif";
  ctx.lineWidth = 1;
  ctx.strokeStyle = "#e9edf3";
  ctx.fillStyle = "#8b96a7";
  if (!points.length) {
    ctx.fillText("Your balance history will appear here.", pad.left, height / 2);
    return;
  }
  const values = points.map((point) => Number(point.value));
  let min = Math.min(...values);
  let max = Math.max(...values);
  if (min === max) {
    min = Math.max(0, min - 1);
    max += 1;
  } else {
    const padding = (max - min) * 0.12;
    min = Math.max(0, min - padding);
    max += padding;
  }
  const range = Math.max(1, max - min);
  for (let i = 0; i <= 4; i += 1) {
    const y = pad.top + (chartHeight * i) / 4;
    const value = max - (range * i) / 4;
    ctx.beginPath();
    ctx.moveTo(pad.left, y);
    ctx.lineTo(width - pad.right, y);
    ctx.stroke();
    ctx.fillText(money.format(value), 0, y + 4);
  }
  const xy = values.map((value, index) => ({
    x: pad.left + (chartWidth * index) / Math.max(1, values.length - 1),
    y: pad.top + chartHeight - ((value - min) / range) * chartHeight,
  }));
  ctx.beginPath();
  xy.forEach((point, index) => {
    if (index === 0) ctx.moveTo(point.x, point.y);
    else ctx.lineTo(point.x, point.y);
  });
  ctx.strokeStyle = "#3478e5";
  ctx.lineWidth = 2.5;
  ctx.lineJoin = "round";
  ctx.stroke();
  const gradient = ctx.createLinearGradient(0, pad.top, 0, height - pad.bottom);
  gradient.addColorStop(0, "rgba(52, 120, 229, .18)");
  gradient.addColorStop(1, "rgba(52, 120, 229, 0)");
  ctx.lineTo(xy[xy.length - 1].x, height - pad.bottom);
  ctx.lineTo(xy[0].x, height - pad.bottom);
  ctx.closePath();
  ctx.fillStyle = gradient;
  ctx.fill();
}

function drawSpendingChart(months, totals) {
  const canvas = byId("spending-chart");
  const { context: ctx, width, height } = setupCanvas(canvas);
  ctx.clearRect(0, 0, width, height);
  const pad = { top: 16, right: 12, bottom: 34, left: 54 };
  const chartWidth = Math.max(1, width - pad.left - pad.right);
  const chartHeight = Math.max(1, height - pad.top - pad.bottom);
  const max = Math.max(1, ...totals);
  ctx.font = "11px system-ui, sans-serif";
  ctx.textAlign = "center";
  ctx.fillStyle = "#8b96a7";
  const slot = chartWidth / Math.max(1, months.length);
  months.forEach((month, index) => {
    const value = Number(totals[index] || 0);
    const barHeight = (value / max) * chartHeight;
    const barWidth = Math.min(34, slot * 0.56);
    const x = pad.left + index * slot + (slot - barWidth) / 2;
    const y = pad.top + chartHeight - barHeight;
    ctx.fillStyle = "#dce9ff";
    ctx.beginPath();
    ctx.roundRect(x, y, barWidth, Math.max(2, barHeight), 6);
    ctx.fill();
    ctx.fillStyle = "#728097";
    const [year, monthNumber] = month.split("-").map(Number);
    ctx.fillText(
      new Date(year, monthNumber - 1, 1).toLocaleString("en-US", { month: "short" }),
      x + barWidth / 2,
      height - 12,
    );
    if (value > 0) {
      ctx.fillStyle = "#4d5d72";
      ctx.fillText(money.format(value), x + barWidth / 2, Math.max(12, y - 6));
    }
  });
}

function payloadFromForm(form) {
  return Object.fromEntries(new FormData(form).entries());
}

byId("auth-switch").addEventListener("click", () => {
  setAuthMode(state.authMode === "login" ? "register" : "login");
});

byId("auth-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const data = payloadFromForm(event.currentTarget);
  const endpoint = state.authMode === "register" ? "/api/register" : "/api/login";
  try {
    const user = await api(endpoint, { method: "POST", body: JSON.stringify(data) });
    showApp(user);
    byId("auth-form").reset();
    setAuthMode("login");
    if (user.email) {
      notify("Account created. Verify your recovery email in Account security.");
    }
  } catch (error) {
    notify(error.message, true);
  }
});

byId("forgot-password").addEventListener("click", () => {
  showRecoveryScreen("request");
});

byId("recovery-back").addEventListener("click", returnToLogin);
byId("reset-back").addEventListener("click", returnToLogin);

byId("recovery-request-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  try {
    const result = await api("/api/password/reset/request", {
      method: "POST",
      body: JSON.stringify(payloadFromForm(event.currentTarget)),
    });
    event.currentTarget.reset();
    notify(result.message);
  } catch (error) {
    notify(error.message, true);
  }
});

byId("reset-password-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const newPassword = byId("reset-new-password").value;
  if (newPassword !== byId("reset-password-confirm").value) {
    notify("New passwords do not match.", true);
    return;
  }
  try {
    await api("/api/password/reset", {
      method: "POST",
      body: JSON.stringify({
        token: state.recoveryToken,
        new_password: newPassword,
      }),
    });
    returnToLogin();
    notify("Password reset. Sign in with your new password.");
  } catch (error) {
    notify(error.message, true);
  }
});

byId("verify-email-submit").addEventListener("click", async () => {
  try {
    await api("/api/email/verify", {
      method: "POST",
      body: JSON.stringify({ token: state.recoveryToken }),
    });
    returnToLogin();
    notify("Recovery email verified.");
  } catch (error) {
    notify(error.message, true);
  }
});

byId("email-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  try {
    const result = await api("/api/email/verification-request", {
      method: "POST",
      body: JSON.stringify({ email: byId("recovery-email-address").value }),
    });
    byId("email-status").textContent = result.email_verified
      ? "This recovery email is already verified."
      : "Verification link sent. Check your email and confirm the address.";
  } catch (error) {
    notify(error.message, true);
  }
});

const avatarInput = byId("avatar-input");
if (avatarInput) avatarInput.addEventListener("change", async (event) => {
  const file = event.currentTarget.files[0];
  if (!file) return;
  const form = new FormData();
  form.append("avatar", file);
  try {
    const headers = new Headers();
    if (state.csrf) headers.set("X-CSRF-Token", state.csrf);
    const response = await fetch("/api/avatar", {
      method: "POST", headers, body: form, credentials: "same-origin",
    });
    const payload = await response.json();
    if (!response.ok) throw new Error(payload.error || "Could not upload profile photo.");
    renderAvatar({ username: state.username, avatar_url: payload.avatar_url });
    notify("Profile photo updated.");
  } catch (error) {
    notify(error.message, true);
  } finally {
    event.currentTarget.value = "";
  }
});

byId("signout").addEventListener("click", async () => {
  try {
    await api("/api/logout", { method: "POST", body: "{}" });
    showAuth();
  } catch (error) {
    notify(error.message, true);
  }
});

byId("password-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const data = payloadFromForm(form);
  if (data.new_password !== data.confirm_password) {
    notify("New passwords do not match.", true);
    return;
  }
  delete data.confirm_password;
  try {
    await api("/api/password", { method: "POST", body: JSON.stringify(data) });
    form.reset();
    notify("Password updated.");
  } catch (error) {
    notify(error.message, true);
  }
});

byId("account-picker").addEventListener("change", (event) => {
  state.selectedAccount = event.target.value;
  loadDashboard(event.target.value).catch((error) => notify(error.message, true));
});

byId("transaction-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const data = payloadFromForm(event.currentTarget);
  data.account_number = state.selectedAccount;
  try {
    await api("/api/transactions", { method: "POST", body: JSON.stringify(data) });
    byId("transaction-form").reset();
    await loadDashboard(state.selectedAccount);
    notify(data.type === "deposit" ? "Deposit recorded." : "Withdrawal recorded.");
  } catch (error) {
    notify(error.message, true);
  }
});

byId("transfer-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const data = payloadFromForm(event.currentTarget);
  data.from_account = state.selectedAccount;
  data.to_account = byId("transfer-target").value;
  data.description = byId("transfer-description").value;
  try {
    await api("/api/transfers", { method: "POST", body: JSON.stringify(data) });
    byId("transfer-form").reset();
    await loadDashboard(state.selectedAccount);
    notify("Transfer completed.");
  } catch (error) {
    notify(error.message, true);
  }
});

byId("loan-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  try {
    await api("/api/loans", {
      method: "POST",
      body: JSON.stringify({
        account_number: state.selectedAccount,
        principal: byId("loan-principal").value,
        term_months: byId("loan-term").value,
      }),
    });
    byId("loan-form").reset();
    byId("loan-term").value = "12";
    await loadDashboard(state.selectedAccount);
    notify("Loan approved and repayment schedule created.");
  } catch (error) {
    notify(error.message, true);
  }
});

byId("schedule-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  try {
    await api("/api/scheduled-transfers", {
      method: "POST",
      body: JSON.stringify({
        from_account: state.selectedAccount,
        to_account: byId("schedule-target").value,
        amount: byId("schedule-amount").value,
        description: byId("schedule-description").value,
        next_due_date: byId("schedule-date").value,
        frequency_months: byId("schedule-frequency").value,
      }),
    });
    byId("schedule-amount").value = "";
    await loadDashboard(state.selectedAccount);
    notify("Scheduled transfer saved.");
  } catch (error) {
    notify(error.message, true);
  }
});

byId("new-account-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  try {
    const result = await api("/api/accounts", {
      method: "POST",
      body: JSON.stringify({ account_type: byId("new-account-type").value }),
    });
    await loadDashboard(result.account_number);
    notify("Account opened.");
  } catch (error) {
    notify(error.message, true);
  }
});

byId("status-action").addEventListener("click", async () => {
  const account = state.dashboard?.selected_account;
  if (!account) return;
  const action = account.status === "ACTIVE" ? "freeze" : "unfreeze";
  try {
    await api(`/api/accounts/${encodeURIComponent(account.account_number)}/status`, {
      method: "PATCH",
      body: JSON.stringify({ action }),
    });
    await loadDashboard(account.account_number);
    notify(action === "freeze" ? "Account frozen." : "Account reactivated.");
  } catch (error) {
    notify(error.message, true);
  }
});

byId("close-account").addEventListener("click", async () => {
  const account = state.dashboard?.selected_account;
  if (!account || !window.confirm("Close this zero-balance account? This cannot be undone.")) return;
  try {
    await api(`/api/accounts/${encodeURIComponent(account.account_number)}/status`, {
      method: "PATCH",
      body: JSON.stringify({ action: "close" }),
    });
    await loadDashboard(account.account_number);
    notify("Account closed.");
  } catch (error) {
    notify(error.message, true);
  }
});

byId("statement-month").value = (() => {
  const now = new Date();
  return `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, "0")}`;
})();
byId("schedule-date").value = (() => {
  const now = new Date();
  return `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, "0")}-${String(now.getDate()).padStart(2, "0")}`;
})();
byId("statement-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const month = byId("statement-month").value;
  const account = state.dashboard?.selected_account;
  if (!account || !month) return;
  window.location.assign(
    `/api/statements.csv?account=${encodeURIComponent(account.account_number)}&month=${encodeURIComponent(month)}`,
  );
});

let resizeTimer;
window.addEventListener("resize", () => {
  window.clearTimeout(resizeTimer);
  resizeTimer = window.setTimeout(() => {
    if (state.dashboard) {
      drawBalanceChart(state.dashboard.balances);
      drawSpendingChart(state.dashboard.months, state.dashboard.spending);
    }
  }, 100);
});

if ("serviceWorker" in navigator && window.isSecureContext) {
  window.addEventListener("load", () => {
    navigator.serviceWorker.register("/service-worker.js").catch((error) => {
      console.error("Service worker registration failed.", error);
    });
  });
}

const recoveryQuery = new URLSearchParams(window.location.search);
const emailVerificationToken = recoveryQuery.get("verify_email");
const passwordResetToken = recoveryQuery.get("reset_password");
if (emailVerificationToken) {
  showAuth();
  showRecoveryScreen("verify", emailVerificationToken);
} else if (passwordResetToken) {
  showAuth();
  showRecoveryScreen("reset", passwordResetToken);
} else {
  api("/api/session")
    .then((user) => {
      if (user.authenticated) showApp(user);
      else showAuth();
    })
    .catch(() => showAuth());
}
