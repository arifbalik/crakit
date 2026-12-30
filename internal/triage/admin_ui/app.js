(() => {
  "use strict";

  const CSRF_HEADER = { "X-Requested-With": "crakit-admin" };
  let currentKeys = [];
  let logPollTimer = null;

  const $ = (id) => document.getElementById(id);

  async function api(method, path, body) {
    const opts = {
      method,
      credentials: "same-origin",
      headers: { Accept: "application/json", ...CSRF_HEADER },
    };
    if (body !== undefined) {
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(body);
    }
    const resp = await fetch(path, opts);
    let data = {};
    try {
      data = await resp.json();
    } catch (_) {
      data = {};
    }
    if (!resp.ok) {
      const msg = data.detail || data.error || `HTTP ${resp.status}`;
      const err = new Error(msg);
      err.status = resp.status;
      err.data = data;
      throw err;
    }
    return data;
  }

  function showToast(msg, kind = "ok") {
    const el = $("toast-banner");
    el.textContent = msg;
    el.className = `toast alert-${kind}`;
    el.classList.remove("hidden");
    window.clearTimeout(el._timer);
    el._timer = window.setTimeout(() => el.classList.add("hidden"), 5000);
  }

  function clearChildren(el) {
    while (el.firstChild) {
      el.removeChild(el.firstChild);
    }
  }

  function renderKV(container, items) {
    clearChildren(container);
    for (const [k, v] of items) {
      const div = document.createElement("div");
      div.className = "kv-item";
      const kEl = document.createElement("div");
      kEl.className = "kv-key";
      kEl.textContent = k;
      const vEl = document.createElement("div");
      vEl.className = "kv-val";
      vEl.textContent = v || "-";
      div.appendChild(kEl);
      div.appendChild(vEl);
      container.appendChild(div);
    }
  }

  function makePill(text, kind) {
    const span = document.createElement("span");
    span.className = `pill pill-${kind}`;
    span.textContent = text;
    return span;
  }

  function formatAutoRotate(sec) {
    if (!sec || sec <= 0) return "off";
    if (sec % 86400 === 0) return `${sec / 86400}d`;
    if (sec % 3600 === 0) return `${sec / 3600}h`;
    if (sec % 60 === 0) return `${sec / 60}m`;
    return `${sec}s`;
  }

  function switchTab(name) {
    document.querySelectorAll(".tab").forEach((btn) => {
      const active = btn.dataset.tab === name;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-selected", active ? "true" : "false");
    });
    document.querySelectorAll(".tab-panel").forEach((panel) => {
      panel.classList.toggle("hidden", panel.id !== `tab-${name}`);
    });
  }

  async function loadOverview() {
    const data = await api("GET", "/admin/api/overview");
    $("topbar-domain").textContent = data.domain;

    const triage = data.triage || {};
    $("ov-kev-state").textContent = String(triage.kev_events || 0);
    $("ov-kev-sub").textContent = `${triage.total_events || 0} total events, ${triage.pending_retries || 0} queued retries`;

    const oscrat = data.oscrat || {};
    const sso = data.sso || {};
    renderKV($("oscrat-meta"), [
      ["OSCRAT URL", oscrat.url || "-"],
      ["Team Slug", oscrat.team_slug || "-"],
      ["Admin Email", oscrat.auth_email || "-"],
      ["Sync Interval", oscrat.sync_interval || "-"],
      ["Authelia SSO", sso.enabled ? "Enabled" : "Disabled"],
      ["Status", oscrat.configured ? "Configured" : "Not configured"],
    ]);

    const svcContainer = $("service-links");
    clearChildren(svcContainer);
    for (const s of data.services || []) {
      const a = document.createElement("a");
      a.className = "service-card";
      a.href = s.url;
      a.target = "_blank";
      a.rel = "noopener noreferrer";
      const n = document.createElement("div");
      n.className = "service-name";
      n.textContent = s.name;
      const sub = document.createElement("div");
      sub.className = "muted small";
      sub.textContent = s.subtitle;
      a.appendChild(n);
      a.appendChild(sub);
      svcContainer.appendChild(a);
    }

    const tbody = $("deadlines-tbody");
    clearChildren(tbody);
    const deadlines = triage.deadlines || [];
    if (deadlines.length === 0) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 6;
      td.className = "muted";
      td.textContent = "No active KEV deadlines recorded.";
      tr.appendChild(td);
      tbody.appendChild(tr);
    } else {
      for (const d of deadlines) {
        const tr = document.createElement("tr");
        for (const val of [d.cve, d.product, d.version, d.early_warning_24h, d.notification_72h, d.final_report_14d]) {
          const td = document.createElement("td");
          td.textContent = val || "-";
          tr.appendChild(td);
        }
        tbody.appendChild(tr);
      }
    }
  }

  async function loadSigningStatus() {
    const data = await api("GET", "/admin/api/signing/status");
    const pill = $("seal-pill");
    const errBox = $("seal-error");
    const progWrap = $("seal-progress-wrap");
    errBox.classList.add("hidden");

    if (!data.configured) {
      pill.className = "pill pill-neutral";
      pill.textContent = "Not Configured";
      $("ov-openbao-state").textContent = "Not Configured";
      $("ov-openbao-sub").textContent = "Enable --profile signing";
      renderKV($("seal-details"), [["OpenBao", "Not configured"]]);
      progWrap.classList.add("hidden");
      return;
    }
    if (!data.reachable) {
      pill.className = "pill pill-err";
      pill.textContent = "Unreachable";
      $("ov-openbao-state").textContent = "Unreachable";
      $("ov-openbao-sub").textContent = "Check openbao container";
      errBox.textContent = data.error || "OpenBao is not reachable on signing_internal.";
      errBox.classList.remove("hidden");
      renderKV($("seal-details"), [
        ["Reachable", "No"],
        ["Signer Token", data.signer_token_present ? "Present" : "Missing"],
      ]);
      progWrap.classList.add("hidden");
      return;
    }
    const seal = data.seal || {};
    let stateLabel = "Unsealed";
    let kind = "ok";
    if (!seal.initialized) {
      stateLabel = "Uninitialized";
      kind = "warn";
    } else if (seal.sealed) {
      stateLabel = "Sealed";
      kind = "warn";
    }
    pill.className = `pill pill-${kind}`;
    pill.textContent = stateLabel;
    $("ov-openbao-state").textContent = stateLabel;
    $("ov-openbao-sub").textContent = seal.sealed
      ? `Shares ${seal.progress}/${seal.t} (of ${seal.n})`
      : `${seal.type || "shamir"} v${seal.version || "?"}`;

    renderKV($("seal-details"), [
      ["State", stateLabel],
      ["Initialized", String(Boolean(seal.initialized))],
      ["Seal Type", seal.type || "-"],
      ["Storage", seal.storage_type || "-"],
      ["Version", seal.version || "-"],
      ["Signer Token", data.signer_token_present ? "Present" : "Missing"],
    ]);

    if (seal.initialized && seal.t > 0) {
      progWrap.classList.remove("hidden");
      const progress = seal.sealed ? seal.progress : seal.t;
      const pct = Math.min(100, Math.round((progress / seal.t) * 100));
      $("seal-progress-text").textContent = `${progress} / ${seal.t} (total shares: ${seal.n})`;
      $("seal-progress-bar").style.width = `${pct}%`;
    } else {
      progWrap.classList.add("hidden");
    }
  }

  function renderKeysTable(keys, listPermitted) {
    currentKeys = keys || [];
    const tbody = $("keys-tbody");
    clearChildren(tbody);
    $("keys-note").textContent = listPermitted
      ? "Non-exportable keys managed by OpenBao Transit KMS."
      : "Signer token cannot list transit/keys; showing known keys or use 'Inspect Key' by name.";

    if (currentKeys.length === 0) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 8;
      td.className = "muted";
      td.textContent = "No Transit keys found yet.";
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }

    for (const k of currentKeys) {
      const tr = document.createElement("tr");
      const shortHash = k.key_hash_sha256 ? `${k.key_hash_sha256.slice(0, 16)}...` : "-";
      const cols = [
        k.key,
        k.key_type,
        `v${k.latest_version}`,
        `v${k.min_decryption_version}`,
        String(Boolean(k.exportable)),
        formatAutoRotate(k.auto_rotate_period_seconds),
        shortHash,
      ];
      for (const val of cols) {
        const td = document.createElement("td");
        td.textContent = val;
        tr.appendChild(td);
      }
      const actionTd = document.createElement("td");
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn btn-ghost btn-sm";
      btn.textContent = "View PEM";
      btn.addEventListener("click", () => showPublicKey(k));
      actionTd.appendChild(btn);
      tr.appendChild(actionTd);
      tbody.appendChild(tr);
    }
  }

  function showPublicKey(keyDetail) {
    $("pubkey-title").textContent = `${keyDetail.key} (${keyDetail.key_type}, latest v${keyDetail.latest_version})`;
    $("pubkey-content").textContent = keyDetail.public_key_pem || "(no public key)";
    const vers = (keyDetail.versions || [])
      .map((v) => `v${v.version} (${v.status}${v.creation_time ? ", " + v.creation_time : ""})`)
      .join(" | ");
    $("pubkey-versions").textContent = vers ? `Versions: ${vers}` : "";
    $("pubkey-viewer").classList.remove("hidden");
  }

  async function loadSigningKeys(specificKey = "") {
    try {
      const q = specificKey ? `?key=${encodeURIComponent(specificKey)}` : "";
      const data = await api("GET", `/admin/api/signing/keys${q}`);
      if (specificKey && data.keys && data.keys.length > 0) {
        const merged = [...currentKeys.filter((k) => k.key !== data.keys[0].key), data.keys[0]];
        renderKeysTable(merged, data.list_permitted);
        showPublicKey(data.keys[0]);
      } else {
        renderKeysTable(data.keys || [], Boolean(data.list_permitted));
      }
    } catch (err) {
      if (specificKey) {
        showToast(`Key lookup failed: ${err.message}`, "error");
      } else {
        renderKeysTable([], false);
      }
    }
  }

  async function loadSigningAudit() {
    const data = await api("GET", "/admin/api/signing/audit?limit=50");
    const tbody = $("audit-tbody");
    clearChildren(tbody);
    const entries = data.entries || [];
    if (entries.length === 0) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 6;
      td.className = "muted";
      td.textContent = "No signing or unseal events recorded yet.";
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }
    for (const e of entries) {
      const tr = document.createElement("tr");
      const cells = [
        e.timestamp || "-",
        e.action || "-",
        e.key || "-",
        e.key_version ? `v${e.key_version}` : "-",
      ];
      for (const val of cells) {
        const td = document.createElement("td");
        td.textContent = val;
        tr.appendChild(td);
      }
      const stTd = document.createElement("td");
      const kind = e.status === "signed" || e.status === "unsealed" ? "ok" : e.status === "failed" ? "err" : "warn";
      stTd.appendChild(makePill(e.status || "unknown", kind));
      tr.appendChild(stTd);

      const detTd = document.createElement("td");
      const parts = [];
      if (e.actor) parts.push(`actor=${e.actor}`);
      if (e.items && e.items.length > 0) parts.push(e.items.join(", "));
      if (e.detail) parts.push(e.detail);
      detTd.textContent = parts.join(" | ") || "-";
      tr.appendChild(detTd);
      tbody.appendChild(tr);
    }
  }

  async function loadBackupStatus() {
    const data = await api("GET", "/admin/api/backup/status");
    const pill = $("backup-agent-pill");
    const disBox = $("backup-disconnected");
    const warnBox = $("backup-warnings");

    if (!data.connected) {
      pill.className = "pill pill-warn";
      pill.textContent = "Agent Offline";
      $("ov-backup-state").textContent = "Agent Offline";
      $("ov-backup-sub").textContent = "Start crakit-backup-agent";
      disBox.classList.remove("hidden");
      warnBox.classList.add("hidden");
      renderKV($("backup-status-grid"), [["Agent", "Disconnected"]]);
      return;
    }

    disBox.classList.add("hidden");
    pill.className = data.running ? "pill pill-warn" : "pill pill-ok";
    pill.textContent = data.running ? `Running (${data.current_job?.action || "job"})` : "Connected";

    $("ov-backup-state").textContent = data.running
      ? "Running"
      : data.last_job
        ? data.last_job.status.toUpperCase()
        : data.repository
          ? "Ready"
          : "Unconfigured";
    $("ov-backup-sub").textContent = data.repository ? `${data.repository_scheme} target` : "Set RESTIC_REPOSITORY";

    if (data.warnings && data.warnings.length > 0) {
      warnBox.textContent = data.warnings.join(" ");
      warnBox.classList.remove("hidden");
    } else {
      warnBox.classList.add("hidden");
    }

    const timer = data.timer || {};
    const last = data.last_job;
    renderKV($("backup-status-grid"), [
      ["Repository", data.repository || "(not set)"],
      ["Scheme", data.repository_scheme || "unconfigured"],
      ["Password", data.password_configured ? "Configured (hidden)" : "Not set"],
      ["Timer", timer.enabled ? `Enabled (${timer.calendar})` : `Disabled (${timer.calendar || "-"})`],
      ["Next Run", timer.next_elapse || "-"],
      ["Last Job", last ? `${last.action}: ${last.status} (${last.finished_at || last.started_at})` : "None"],
    ]);

    if (data.repository && !$("cfg-repo").matches(":focus")) {
      $("cfg-repo").value = data.repository;
    }
    if (timer.calendar && !$("cfg-calendar").matches(":focus")) {
      $("cfg-calendar").value = timer.calendar;
    }
    $("cfg-timer-enabled").checked = Boolean(timer.enabled);

    const ret = data.retention || {};
    $("cfg-keep-daily").value = String(ret.keep_daily ?? 0);
    $("cfg-keep-weekly").value = String(ret.keep_weekly ?? 0);
    $("cfg-keep-monthly").value = String(ret.keep_monthly ?? 0);
    $("cfg-keep-yearly").value = String(ret.keep_yearly ?? 0);
    $("cfg-prune-enabled").checked = Boolean(ret.prune_enabled);

    $("backup-run-btn").disabled = Boolean(data.running);
    $("backup-check-btn").disabled = Boolean(data.running);

    if (data.running) {
      scheduleLogPoll();
    } else {
      stopLogPoll();
    }
  }

  async function loadBackupLogs() {
    try {
      const data = await api("GET", "/admin/api/backup/logs");
      const tbody = $("jobs-tbody");
      clearChildren(tbody);
      const jobs = [];
      if (data.current_job) jobs.push(data.current_job);
      for (const h of data.history || []) jobs.push(h);

      if (jobs.length === 0) {
        const tr = document.createElement("tr");
        const td = document.createElement("td");
        td.colSpan = 6;
        td.className = "muted";
        td.textContent = "No backup jobs recorded yet.";
        tr.appendChild(td);
        tbody.appendChild(tr);
      } else {
        for (const j of jobs) {
          const tr = document.createElement("tr");
          for (const val of [j.id, j.subset ? `${j.action} (${j.subset})` : j.action]) {
            const td = document.createElement("td");
            td.textContent = val || "-";
            tr.appendChild(td);
          }
          const stTd = document.createElement("td");
          const kind = j.status === "ok" ? "ok" : j.status === "failed" ? "err" : "warn";
          stTd.appendChild(makePill(j.status || "unknown", kind));
          tr.appendChild(stTd);
          for (const val of [j.started_at || "-", j.finished_at || "-", j.status === "running" ? "-" : String(j.exit_code)]) {
            const td = document.createElement("td");
            td.textContent = val;
            tr.appendChild(td);
          }
          tbody.appendChild(tr);
        }
      }

      const lines = [...(data.lines || [])];
      if (data.journal && data.journal.length > 0) {
        if (lines.length > 0) lines.push("--- systemd journal (crakit-backup.service) ---");
        lines.push(...data.journal);
      }
      $("backup-log-box").textContent = lines.length > 0 ? lines.join("\n") : "No log output yet.";
    } catch (_) {
      // Agent offline; status card already explains why.
    }
  }

  async function loadBackupSnapshots() {
    const tbody = $("snapshots-tbody");
    $("snapshots-count").textContent = "Loading...";
    try {
      const data = await api("GET", "/admin/api/backup/snapshots");
      const snaps = data.snapshots || [];
      $("snapshots-count").textContent = `${snaps.length} snapshot(s)`;
      clearChildren(tbody);
      if (snaps.length === 0) {
        const tr = document.createElement("tr");
        const td = document.createElement("td");
        td.colSpan = 5;
        td.className = "muted";
        td.textContent = "Repository contains no snapshots yet.";
        tr.appendChild(td);
        tbody.appendChild(tr);
        return;
      }
      for (const s of snaps) {
        const tr = document.createElement("tr");
        const cols = [
          s.short_id || (s.id || "").slice(0, 8),
          s.time || "-",
          s.hostname || "-",
          (s.paths || []).join(", ") || "-",
          (s.tags || []).join(", ") || "-",
        ];
        for (const val of cols) {
          const td = document.createElement("td");
          td.textContent = val;
          tr.appendChild(td);
        }
        tbody.appendChild(tr);
      }
    } catch (err) {
      $("snapshots-count").textContent = "Failed";
      showToast(`Snapshots error: ${err.message}`, "error");
    }
  }

  function scheduleLogPoll() {
    if (logPollTimer) return;
    logPollTimer = window.setInterval(async () => {
      await loadBackupStatus().catch(() => {});
      await loadBackupLogs().catch(() => {});
    }, 3000);
  }

  function stopLogPoll() {
    if (logPollTimer) {
      window.clearInterval(logPollTimer);
      logPollTimer = null;
    }
  }

  async function refreshAll() {
    await Promise.allSettled([
      loadOverview(),
      loadSigningStatus(),
      loadSigningKeys(),
      loadSigningAudit(),
      loadBackupStatus(),
      loadBackupLogs(),
    ]);
  }

  async function boot() {
    const sess = await api("GET", "/admin/api/session");
    $("login-domain").textContent = sess.domain || "cra.local";
    if (!sess.authenticated) {
      $("app-view").classList.add("hidden");
      $("login-view").classList.remove("hidden");
      if (!sess.local_login_enabled) {
        $("login-hint").textContent = "Local password login is disabled; sign in via Authelia SSO.";
        $("login-submit").disabled = true;
      }
      return;
    }

    $("login-view").classList.add("hidden");
    $("app-view").classList.remove("hidden");
    $("user-badge").textContent = `${sess.user || "admin"} (${sess.auth_mode || "auth"})`;
    $("logout-btn").classList.toggle("hidden", sess.auth_mode !== "session");
    await refreshAll();
  }

  function wireEvents() {
    document.querySelectorAll(".tab").forEach((btn) => {
      btn.addEventListener("click", () => switchTab(btn.dataset.tab));
    });

    $("refresh-all-btn").addEventListener("click", () => {
      refreshAll().then(() => showToast("Refreshed appliance state."));
    });

    $("login-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const errEl = $("login-error");
      errEl.classList.add("hidden");
      const username = $("login-username").value.trim();
      const password = $("login-password").value;
      $("login-password").value = "";
      try {
        await api("POST", "/admin/api/login", { username, password });
        await boot();
      } catch (err) {
        errEl.textContent = err.message;
        errEl.classList.remove("hidden");
      }
    });

    $("logout-btn").addEventListener("click", async () => {
      stopLogPoll();
      await api("POST", "/admin/api/logout", {}).catch(() => {});
      await boot();
    });

    $("oscrat-bootstrap-btn").addEventListener("click", async () => {
      const btn = $("oscrat-bootstrap-btn");
      btn.disabled = true;
      try {
        const res = await api("POST", "/admin/api/oscrat/bootstrap", {});
        showToast(`OSCRAT bootstrapped (${res.auth_email} / ${res.team_slug}).`);
        await loadOverview();
      } catch (err) {
        showToast(`OSCRAT bootstrap failed: ${err.message}`, "error");
      } finally {
        btn.disabled = false;
      }
    });

    $("oscrat-sync-btn").addEventListener("click", async () => {
      const btn = $("oscrat-sync-btn");
      btn.disabled = true;
      try {
        const res = await api("POST", "/admin/api/oscrat/sync", {});
        const box = $("oscrat-sync-output");
        box.textContent = JSON.stringify(res, null, 2);
        box.classList.remove("hidden");
        showToast("OSCRAT sync completed.");
        await loadOverview();
      } catch (err) {
        showToast(`OSCRAT sync failed: ${err.message}`, "error");
      } finally {
        btn.disabled = false;
      }
    });

    $("unseal-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const input = $("unseal-key-input");
      const key = input.value.trim();
      input.value = "";
      const fb = $("unseal-feedback");
      if (!key) {
        fb.className = "alert alert-error";
        fb.textContent = "Enter a Shamir unseal key share.";
        fb.classList.remove("hidden");
        return;
      }
      try {
        const res = await api("POST", "/admin/api/signing/unseal", { key });
        fb.className = res.seal && !res.seal.sealed ? "alert alert-ok" : "alert alert-warn";
        fb.textContent = res.seal && !res.seal.sealed
          ? "OpenBao is now unsealed."
          : `Unseal share accepted (${res.seal?.progress}/${res.seal?.t}). Submit the next share.`;
        fb.classList.remove("hidden");
        await Promise.allSettled([loadSigningStatus(), loadSigningKeys(), loadSigningAudit()]);
      } catch (err) {
        fb.className = "alert alert-error";
        fb.textContent = `Unseal failed: ${err.message}`;
        fb.classList.remove("hidden");
        await loadSigningAudit().catch(() => {});
      }
    });

    $("unseal-reset-btn").addEventListener("click", async () => {
      const fb = $("unseal-feedback");
      try {
        await api("POST", "/admin/api/signing/unseal", { reset: true });
        fb.className = "alert alert-warn";
        fb.textContent = "Unseal progress reset.";
        fb.classList.remove("hidden");
        await Promise.allSettled([loadSigningStatus(), loadSigningAudit()]);
      } catch (err) {
        fb.className = "alert alert-error";
        fb.textContent = `Reset failed: ${err.message}`;
        fb.classList.remove("hidden");
      }
    });

    $("key-lookup-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const name = $("key-lookup-input").value.trim();
      if (!name) return;
      await loadSigningKeys(name);
    });

    $("pubkey-copy-btn").addEventListener("click", async () => {
      const text = $("pubkey-content").textContent;
      try {
        await navigator.clipboard.writeText(text);
        showToast("Public key copied to clipboard.");
      } catch (_) {
        showToast("Select and copy the public key text manually.", "warn");
      }
    });

    $("pubkey-close-btn").addEventListener("click", () => {
      $("pubkey-viewer").classList.add("hidden");
    });

    $("audit-refresh-btn").addEventListener("click", () => loadSigningAudit());

    $("cfg-repo-preset").addEventListener("change", (e) => {
      if (e.target.value) {
        $("cfg-repo").value = e.target.value;
      }
    });

    $("cfg-cal-preset").addEventListener("change", (e) => {
      if (e.target.value) {
        $("cfg-calendar").value = e.target.value;
      }
    });

    $("backup-config-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const fb = $("backup-config-feedback");
      const pwInput = $("cfg-password");
      const payload = {
        repository: $("cfg-repo").value.trim(),
        keep_daily: Number($("cfg-keep-daily").value || 0),
        keep_weekly: Number($("cfg-keep-weekly").value || 0),
        keep_monthly: Number($("cfg-keep-monthly").value || 0),
        keep_yearly: Number($("cfg-keep-yearly").value || 0),
        prune_enabled: $("cfg-prune-enabled").checked,
        timer_calendar: $("cfg-calendar").value.trim(),
        timer_enabled: $("cfg-timer-enabled").checked,
      };
      if (pwInput.value !== "") {
        payload.password = pwInput.value;
      }
      pwInput.value = "";
      try {
        await api("PUT", "/admin/api/backup/config", payload);
        fb.className = "alert alert-ok";
        fb.textContent = "Backup configuration saved.";
        fb.classList.remove("hidden");
        await loadBackupStatus();
      } catch (err) {
        fb.className = "alert alert-error";
        fb.textContent = `Save failed: ${err.message}`;
        fb.classList.remove("hidden");
      }
    });

    $("backup-run-btn").addEventListener("click", async () => {
      try {
        const job = await api("POST", "/admin/api/backup/run", {});
        showToast(`Backup job ${job.id} started.`);
        await Promise.allSettled([loadBackupStatus(), loadBackupLogs()]);
      } catch (err) {
        showToast(`Backup start failed: ${err.message}`, "error");
      }
    });

    $("backup-check-btn").addEventListener("click", async () => {
      const subset = $("backup-check-subset").value;
      try {
        const job = await api("POST", "/admin/api/backup/check", { subset });
        showToast(`Integrity check (${subset}) job ${job.id} started.`);
        await Promise.allSettled([loadBackupStatus(), loadBackupLogs()]);
      } catch (err) {
        showToast(`Check start failed: ${err.message}`, "error");
      }
    });

    $("backup-snapshots-btn").addEventListener("click", () => loadBackupSnapshots());
    $("backup-logs-btn").addEventListener("click", () => loadBackupLogs());
  }

  wireEvents();
  boot().catch((err) => showToast(`Init error: ${err.message}`, "error"));
})();
