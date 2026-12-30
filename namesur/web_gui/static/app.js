"use strict";

/* namesur Web UI — czysty JavaScript (zero zależności, zero innerHTML z danymi API). */

(function () {
  const csrfMeta = document.querySelector('meta[name="csrf-token"]');
  const CSRF_TOKEN = csrfMeta ? csrfMeta.getAttribute("content") || "" : "";

  const state = {
    meta: null,
    doctor: null,
    keys: null,
    scannerMode: "v1",
    selectedPresets: new Set(["pl"]),
    activeScanId: null,
    activeEventSource: null,
    currentScan: null,
    currentSubtab: "pivots",
    sessions: [],
    drawerEmail: "",
  };

  /* ── Pomocniki DOM (100% odporne na XSS) ──────────────────────────────── */
  function el(tag, attrs, ...children) {
    const node = document.createElement(tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (v === null || v === undefined || v === false) continue;
        if (k === "class") {
          node.className = String(v);
        } else if (k === "text") {
          node.textContent = String(v);
        } else if (k.startsWith("on") && typeof v === "function") {
          node.addEventListener(k.slice(2), v);
        } else if (k === "checked" || k === "disabled" || k === "hidden" || k === "selected") {
          node[k] = Boolean(v);
        } else {
          node.setAttribute(k, String(v));
        }
      }
    }
    for (const child of children) {
      if (child === null || child === undefined || child === false) continue;
      if (typeof child === "string" || typeof child === "number") {
        node.appendChild(document.createTextNode(String(child)));
      } else {
        node.appendChild(child);
      }
    }
    return node;
  }

  function safeHttpUrl(raw) {
    if (!raw || typeof raw !== "string") return null;
    try {
      const parsed = new URL(raw.trim());
      if (parsed.protocol === "http:" || parsed.protocol === "https:") {
        return parsed.href;
      }
    } catch (_e) {
      return null;
    }
    return null;
  }

  function safeLink(url, label) {
    const safe = safeHttpUrl(url);
    if (!safe) return el("span", { text: label || String(url || "") });
    return el("a", {
      href: safe,
      target: "_blank",
      rel: "noopener noreferrer",
      text: label || safe,
    });
  }

  function $(id) {
    return document.getElementById(id);
  }

  function showToast(message, kind = "info") {
    const region = $("toast-region");
    const cls = kind === "ok" ? "toast toast-ok" : kind === "err" ? "toast toast-err" : "toast";
    const closeBtn = el("button", {
      type: "button",
      class: "btn-link",
      text: "OK",
      onclick: () => node.remove(),
    });
    const node = el("div", { class: cls, role: "status" }, el("span", { text: message }), closeBtn);
    region.replaceChildren(node);
    if (kind !== "err") {
      window.setTimeout(() => {
        if (node.parentNode) node.remove();
      }, 4500);
    }
  }

  async function apiFetch(url, options = {}) {
    const method = (options.method || "GET").toUpperCase();
    const headers = Object.assign({}, options.headers || {});
    if (method !== "GET" && method !== "HEAD") {
      headers["X-CSRF-Token"] = CSRF_TOKEN;
      if (options.body && !headers["Content-Type"]) {
        headers["Content-Type"] = "application/json";
      }
    }
    const resp = await fetch(url, {
      method,
      headers,
      body: options.body ? JSON.stringify(options.body) : undefined,
      credentials: "same-origin",
    });
    const text = await resp.text();
    let data = null;
    try {
      data = text ? JSON.parse(text) : {};
    } catch (_e) {
      data = { error: text || "Nieprawidłowa odpowiedź serwera." };
    }
    if (!resp.ok) {
      const msg = (data && data.error) || `Błąd HTTP ${resp.status}`;
      const err = new Error(msg);
      err.status = resp.status;
      throw err;
    }
    return data;
  }

  async function copyText(text, okMessage = "Skopiowano do schowka.") {
    try {
      await navigator.clipboard.writeText(text);
      showToast(okMessage, "ok");
    } catch (_e) {
      showToast("Nie udało się skopiować automatycznie — zaznacz tekst ręcznie.", "err");
    }
  }

  /* ── Nawigacja między 4 widokami ──────────────────────────────────────── */
  const VIEW_TITLES = {
    scanner: "Skaner",
    results: "Wyniki",
    keys: "Klucze API",
    doctor: "Diagnostyka",
  };

  function switchView(viewName) {
    document.querySelectorAll(".nav-btn").forEach((btn) => {
      const active = btn.dataset.view === viewName;
      btn.classList.toggle("is-active", active);
      btn.setAttribute("aria-selected", active ? "true" : "false");
    });
    document.querySelectorAll(".view").forEach((sec) => {
      sec.hidden = sec.id !== `view-${viewName}`;
    });
    $("page-title").textContent = VIEW_TITLES[viewName] || "namesur";
    if (viewName === "results") {
      refreshSessionsList();
    } else if (viewName === "keys") {
      loadKeys();
    } else if (viewName === "doctor") {
      loadDoctor();
    }
  }

  function setLiveStatus(stateName, text) {
    const pill = $("live-status-pill");
    pill.setAttribute("data-state", stateName);
    $("live-status-text").textContent = text;
  }

  /* ── Inicjalizacja meta + presety + dostępność modułów ────────────────── */
  async function loadMeta() {
    const meta = await apiFetch("/api/meta");
    state.meta = meta;
    $("app-version").textContent = `v${meta.version}`;
    if (meta.rate_limit_notice) {
      $("rate-limit-banner").textContent = meta.rate_limit_notice;
    }
    $("nav-keys-badge").textContent = `${meta.keys_configured_count}/${meta.keys_total_count}`;
    $("mod-state-free-apis").textContent = `${meta.keys_configured_count}/${meta.keys_total_count}`;
    $("mod-state-free-apis").className =
      meta.keys_configured_count > 0 ? "mod-state state-ok" : "mod-state state-miss";

    renderPresetChips(meta.presets || {});
    updateProfileDescription();
  }

  function renderPresetChips(presets) {
    const wrap = $("preset-chips");
    const nodes = Object.entries(presets).map(([name, count]) => {
      const on = state.selectedPresets.has(name);
      return el(
        "button",
        {
          type: "button",
          class: on ? "chip-toggle is-on" : "chip-toggle",
          "aria-pressed": on ? "true" : "false",
          onclick: () => {
            if (state.selectedPresets.has(name)) {
              state.selectedPresets.delete(name);
            } else {
              state.selectedPresets.add(name);
            }
            renderPresetChips(presets);
            updateRegionalWarn();
          },
        },
        el("span", { text: name }),
        el("span", { class: "chip-count", text: String(count) })
      );
    });
    wrap.replaceChildren(...nodes);
    updateRegionalWarn();
  }

  function updateRegionalWarn() {
    const show =
      state.selectedPresets.has("microsoft_regional") ||
      state.selectedPresets.has("all_extended");
    $("preset-regional-warn").hidden = !show;
  }

  function updateProfileDescription() {
    const sel = $("in-profile").value;
    $("topbar-profile-chip").textContent = `Profil: ${sel}`;
    const info = state.meta && state.meta.scan_profiles && state.meta.scan_profiles[sel];
    if (info) {
      $("profile-description").textContent = info.description;
      $("opt-leaks-deep").value = String(info.xon_deep_limit);
      $("opt-us-limit").value = String(info.user_scanner_limit);
      $("opt-id-limit").value = String(info.identity_email_limit);
      $("opt-maigret-top").value = String(info.maigret_top_sites);
      $("opt-us-cross").checked = Boolean(info.user_scanner_cross_scan);
    }
  }

  function syncModuleTileVisibility() {
    document.querySelectorAll(".mod-tile").forEach((tile) => {
      const checkbox = tile.querySelector('.mod-head input[type="checkbox"]');
      const opts = tile.querySelector(".mod-opts");
      if (!checkbox) return;
      tile.classList.toggle("is-checked", checkbox.checked);
      if (opts) opts.hidden = !checkbox.checked;
    });
  }

  function applyDoctorToModuleStates(checks) {
    const byName = {};
    for (const c of checks || []) byName[c.name] = c;

    const mapBadge = (elId, item) => {
      const node = $(elId);
      if (!node || !item) return;
      const ok = item.status === "OK";
      node.textContent = ok ? "Dostępne" : "Brak";
      node.className = ok ? "mod-state state-ok" : "mod-state state-miss";
    };

    mapBadge("mod-state-ghunt", byName["GHUNT-Masscan"]);
    mapBadge("mod-state-us", byName["user-scanner"]);
    mapBadge("mod-state-maigret", byName["maigret"]);
  }

  /* ── Formularz Skanera -> Payload API ─────────────────────────────────── */
  function collectScanPayload() {
    return {
      first_names: $("in-first").value.trim(),
      last_names: $("in-last").value.trim(),
      usernames: $("in-usernames").value.trim(),
      numbers: $("in-numbers").value.trim(),
      keywords: $("in-keywords").value.trim(),
      custom_domains: $("in-domains").value.trim(),
      presets: Array.from(state.selectedPresets),
      popular_only: $("in-popular-only").checked,
      scan_profile: $("in-profile").value,
      depth: $("in-depth").value,
      max_results: Number($("in-limit").value || 0),
      proxy: $("in-proxy").value.trim(),
      strict_providers: $("in-strict").checked,
      expand_years: $("in-expand-years").checked,
      no_cache: $("in-no-cache").checked,
      skip_one_time_credits: $("in-skip-onetime").checked,
      enable_ghunt: $("mod-ghunt").checked,
      ghunt_scope: $("opt-ghunt-scope").value,
      ghunt_delay: Number($("opt-ghunt-delay").value || 2.0),
      enable_leaks: $("mod-leaks").checked,
      leaks_use_hash: $("opt-leaks-hash").checked,
      leaks_deep_limit: Number($("opt-leaks-deep").value || 8),
      enable_user_scanner: $("mod-user-scanner").checked,
      user_scanner_limit: Number($("opt-us-limit").value || 15),
      user_scanner_categories: $("opt-us-cats").value.trim(),
      user_scanner_cross_scan: $("opt-us-cross").checked,
      enable_maigret: $("mod-maigret").checked,
      maigret_top_sites: Number($("opt-maigret-top").value || 150),
      maigret_save_raw: $("opt-maigret-raw").checked,
      enable_identity: $("mod-identity").checked,
      identity_email_limit: Number($("opt-id-limit").value || 25),
      identity_github_events: $("opt-id-gh-events").checked,
      enable_free_apis: $("mod-free-apis").checked,
    };
  }

  function makeStat(label, value) {
    return el(
      "div",
      { class: "stat-item" },
      el("span", { class: "stat-label", text: label }),
      el("span", { class: "stat-val", text: String(value) })
    );
  }

  async function runDryRun() {
    try {
      const plan = await apiFetch("/api/plan", { method: "POST", body: collectScanPayload() });
      $("plan-panel").hidden = false;
      const secs = Number(plan.estimated_seconds || 0);
      const timeLabel = secs >= 60 ? `~${Math.floor(secs / 60)} min ${secs % 60} s` : `~${secs} s`;
      $("plan-stats").replaceChildren(
        makeStat("Po deduplikacji", plan.unique_emails),
        makeStat("Surowe kombinacje", plan.total_raw),
        makeStat("Domeny", plan.domain_count),
        makeStat("Szacowany czas", timeLabel),
        makeStat("Profil", plan.profile)
      );
      const callsEntries = Object.entries(plan.estimated_calls || {});
      $("plan-calls").replaceChildren(
        ...(callsEntries.length
          ? callsEntries.map(([k, v]) => el("span", { class: "kv-pill", text: `${k}: ${v}` }))
          : [el("span", { class: "kv-pill", text: "0 zapytań sieciowych (tryb offline)" })])
      );
      const warnings = plan.warnings || [];
      $("plan-warnings").replaceChildren(...warnings.map((w) => el("li", { text: w })));
      showToast("Plan dry-run obliczony (bez wysyłania zapytań).", "ok");
    } catch (err) {
      showToast(err.message, "err");
    }
  }

  function switchScannerMode(mode) {
    state.scannerMode = mode === "v2" ? "v2" : "v1";
    document.querySelectorAll(".mode-btn").forEach((b) => {
      const on = b.dataset.mode === state.scannerMode;
      b.classList.toggle("is-active", on);
      b.setAttribute("aria-selected", on ? "true" : "false");
    });
    $("scan-form").hidden = state.scannerMode !== "v1";
    $("v2-form").hidden = state.scannerMode !== "v2";
  }

  function updateV2ProviderHint() {
    const raw = ($("v2-email").value || "").trim().toLowerCase();
    const hint = $("v2-provider-hint");
    if (!raw || !raw.includes("@")) {
      hint.textContent = "Wpisz adres e-mail — automatycznie rozpoznamy rodzinę dostawcy (Gmail, Proton, Tuta, Microsoft, domena firmowa).";
      return;
    }
    const dom = raw.split("@")[1] || "";
    if (dom === "gmail.com" || dom === "googlemail.com") {
      hint.textContent = "Gmail — włączony GHunt, kanonizacja kropek (wyjątek: Gravatar zachowuje kropki w SHA-256).";
    } else if (["proton.me", "protonmail.com", "protonmail.ch", "pm.me"].includes(dom)) {
      hint.textContent = "Proton Mail — znaki '.', '-', '_' są przezroczyste (nie dotyczy Gravatara). Zapytania domenowe pomijane.";
    } else if (["tuta.com", "tuta.io", "tutamail.com", "tutanota.com", "tutanota.de", "keemail.me"].includes(dom)) {
      hint.textContent = "Tuta — kropki i myślniki są znaczące. Zapytania domenowe pomijane.";
    } else if (["outlook.com", "hotmail.com", "live.com", "msn.com", "windowslive.com"].includes(dom)) {
      hint.textContent = "Microsoft — kropki są znaczące (usuwany tylko +tag). Zapytania domenowe pomijane.";
    } else if (["wp.pl", "onet.pl", "interia.pl", "o2.pl", "op.pl", "icloud.com", "tlen.pl"].includes(dom)) {
      hint.textContent = "Publiczny dostawca — zapytania domenowe (WHOIS/B2B/Ransomware.live) zostaną pominięte.";
    } else if (dom.includes(".")) {
      hint.textContent = "Domena własna/firmowa — dostępne sprawdzenia MX (Google Workspace), WHOIS, DNS, Shodan, VT i B2B.";
    }
  }

  function collectV2Payload() {
    return {
      mode: "single_email",
      email: $("v2-email").value.trim(),
      max_pivots: Number($("v2-max-pivots").value || 3),
      proxy: $("v2-proxy").value.trim(),
      keywords: $("v2-keywords").value.trim(),
      enable_leaks: $("v2-leaks").checked,
      enable_user_scanner: $("v2-us").checked,
      enable_ghunt: $("v2-ghunt").checked,
      enable_identity: $("v2-identity").checked,
      enable_maigret: $("v2-maigret").checked,
      enable_free_apis: $("v2-free-apis").checked,
      derive_username: $("v2-derive").checked,
      skip_one_time_credits: $("v2-skip-onetime").checked,
      no_cache: $("v2-no-cache").checked,
    };
  }

  async function runV2DryRun() {
    try {
      const plan = await apiFetch("/api/plan", { method: "POST", body: collectV2Payload() });
      $("plan-panel").hidden = false;
      $("plan-stats").replaceChildren(
        makeStat("Tryb", "v2 (1 adres)"),
        makeStat("Dostawca", plan.provider_family || "-"),
        makeStat("Kanon", plan.canonical_email || plan.email),
        makeStat("Deriv. nick", plan.derived_username || "pominięty"),
        makeStat("Szacowany czas", `~${plan.estimated_seconds || 0} s`)
      );
      $("plan-calls").replaceChildren(
        ...(plan.planned_sources || []).map((s) => el("span", { class: "kv-pill", text: s }))
      );
      const warns = [...(plan.warnings || [])];
      if ((plan.skipped_sources || []).length) {
        warns.push(`Pominięte źródła: ${plan.skipped_sources.join(", ")}`);
      }
      $("plan-warnings").replaceChildren(...warns.map((w) => el("li", { text: w })));
      showToast("Plan v2 (dry-run) obliczony.", "ok");
    } catch (err) {
      showToast(err.message, "err");
    }
  }

  async function startV2Scan(ev) {
    ev.preventDefault();
    try {
      const res = await apiFetch("/api/scans", { method: "POST", body: collectV2Payload() });
      state.activeScanId = res.scan_id;
      $("v2-btn-start").disabled = true;
      $("v2-btn-cancel").hidden = false;
      $("progress-panel").hidden = false;
      $("log-stream").replaceChildren();
      setLiveStatus("running", "W toku (v2)…");
      attachSSE(res.scan_id);
      showToast("Uruchomiono sprawdzenie adresu (v2).", "ok");
    } catch (err) {
      showToast(err.message, "err");
    }
  }

  function renderV2Dossier(report) {
    const panel = $("v2-dossier-panel");
    const a = report.assessment || {};
    const mx = report.domain_mx || {};
    const regs = (report.registrations && report.registrations.registered_sites) || [];
    const grouped = (report.registrations && report.registrations.categories) || {};
    const breaches = report.breach_timeline || [];
    const pivots = report.discovered_pivots || [];
    const idProf = report.identity_profiles || {};
    const mg = report.maigret_hints || {};
    const dork = report.dorking_hits || {};
    const domCtx = report.domain_context || {};
    const statuses = report.provider_statuses || {};

    const head = el(
      "div",
      { class: "dossier-head" },
      el(
        "div",
        {},
        el("h2", { class: "mono-email", text: report.email }),
        el("div", {
          class: "muted-note",
          text: `Kanon: ${report.canonical_email} · Dostawca: ${report.provider_family} · MX: ${mx.provider_hint || (mx.dead_domain ? "brak MX (martwa_domena)" : "nie sprawdzono")}`,
        })
      ),
      el(
        "button",
        {
          type: "button",
          class: "btn btn-secondary btn-sm",
          text: "Kopiuj e-mail",
          onclick: () => copyText(report.email, `Skopiowano: ${report.email}`),
        }
      )
    );

    const cards = el(
      "div",
      { class: "dossier-cards" },
      el("div", { class: "dossier-card" }, el("span", { class: "dossier-card-label", text: "Istnienie skrzynki" }), el("span", { class: "dossier-card-val", text: a.existence_status || "nie_sprawdzono" })),
      el("div", { class: "dossier-card" }, el("span", { class: "dossier-card-label", text: "Wycieki / infostealery" }), el("span", { class: "dossier-card-val", text: `${a.exposure_risk || "nie_sprawdzono"} (${breaches.length})` })),
      el("div", { class: "dossier-card" }, el("span", { class: "dossier-card-label", text: "Rejestracje / GHunt" }), el("span", { class: "dossier-card-val", text: `${regs.length} · ${(report.registrations && report.registrations.ghunt && report.registrations.ghunt.status) || "—"}` })),
      el("div", { class: "dossier-card" }, el("span", { class: "dossier-card-label", text: "Tożsamość (twarde / nick)" }), el("span", { class: "dossier-card-val", text: `${(idProf.hard_matches || []).length} / ${(idProf.soft_clues || []).length}` }))
    );

    const sections = [head, cards];

    if ((a.existence_reasons || []).length) {
      sections.push(
        el("div", { class: "dossier-section" }, el("h3", { text: "Uzasadnienie istnienia" }), el("ul", { class: "drawer-list" }, ...(a.existence_reasons || []).map((r) => el("li", { text: r }))))
      );
    }

    sections.push(
      el(
        "div",
        { class: "dossier-section" },
        el("h3", { text: `Oś czasu wycieków (${breaches.length}) — wyłącznie metadane, bez haseł` }),
        breaches.length
          ? el(
              "div",
              { class: "timeline-list" },
              ...breaches.map((b) =>
                el(
                  "div",
                  { class: "timeline-item" },
                  el("div", { class: "timeline-head" }, el("span", { class: "mono-num", text: b.date || "?" }), el("span", { text: b.title || b.name }), el("span", { class: "quota-tag", text: (b.sources || []).join(", ") })),
                  (b.data_classes || []).length ? el("div", { class: "muted-note", text: `Kategorie pól: ${b.data_classes.join(", ")}` }) : null
                )
              )
            )
          : el("p", { class: "muted-note", text: "Brak wykrytych incydentów w sprawdzonych bazach." })
      )
    );

    sections.push(
      el(
        "div",
        { class: "dossier-section" },
        el("h3", { text: `Rejestracje (user-scanner: ${regs.length})` }),
        regs.length
          ? el(
              "div",
              { class: "kv-grid" },
              ...Object.entries(grouped).flatMap(([cat, items]) =>
                items.map((s) => el("span", { class: "kv-pill" }, el("strong", { text: `${cat}: ` }), safeLink(s.url, s.site_name)))
              )
            )
          : el("p", { class: "muted-note", text: "Brak potwierdzonych rejestracji." })
      )
    );

    if ((dork.results || []).length) {
      sections.push(
        el(
          "div",
          { class: "dossier-section" },
          el("h3", { text: `Dorking dokładnego adresu (${dork.results.length})` }),
          el("ul", { class: "drawer-list" }, ...(dork.results || []).map((r) => el("li", {}, safeLink(r.url, r.title || r.url), el("div", { class: "muted-note", text: r.snippet || "" }))))
        )
      );
    }

    if (Object.keys(domCtx).length) {
      sections.push(
        el("div", { class: "dossier-section" }, el("h3", { text: "Kontekst domeny firmowej" }), el("pre", { class: "code-box", text: JSON.stringify(domCtx, null, 2) }))
      );
    }

    if (mg.by_username && Object.keys(mg.by_username).length) {
      sections.push(
        el(
          "div",
          { class: "dossier-section" },
          el("h3", { text: "Poszlaki po nicku (Maigret — sygnał pomocniczy)" }),
          ...Object.entries(mg.by_username).map(([u, info]) =>
            el("div", { class: "muted-note", text: `${u}: ${info.found_count || 0} profili` })
          )
        )
      );
    }

    if (pivots.length) {
      sections.push(
        el(
          "div",
          { class: "dossier-section" },
          el("h3", { text: `Nowe tropy (${pivots.length})` }),
          el(
            "div",
            { class: "pivot-list" },
            ...pivots.map((pv) =>
              el(
                "div",
                { class: "pivot-row" },
                el("span", { class: "pivot-val", text: `(${pv.type}) ${pv.value} [${pv.source}]` }),
                pv.type === "email"
                  ? el("button", {
                      type: "button",
                      class: "btn btn-secondary btn-sm",
                      text: "Sprawdź ten e-mail (v2)",
                      onclick: () => {
                        $("v2-email").value = pv.value;
                        updateV2ProviderHint();
                        switchScannerMode("v2");
                        switchView("scanner");
                      },
                    })
                  : el("button", {
                      type: "button",
                      class: "btn btn-secondary btn-sm",
                      text: "Użyj w trybie v1",
                      onclick: () => {
                        addPivotToForm(pv.value);
                        switchScannerMode("v1");
                      },
                    })
              )
            )
          )
        )
      );
    }

    sections.push(
      el(
        "details",
        { class: "dossier-section" },
        el("summary", { text: `Status wszystkich źródeł (${Object.keys(statuses).length})` }),
        el(
          "div",
          { class: "status-grid" },
          ...Object.entries(statuses).map(([k, v]) =>
            el("div", { class: "status-row" }, el("span", { text: k }), el("span", { class: v === "hit" ? "mod-state state-ok" : "mod-state", text: String(v) }))
          )
        )
      )
    );

    panel.replaceChildren(...sections);
  }

  function appendLog(entry) {
    const stream = $("log-stream");
    const lvl = entry.level || "info";
    const row = el(
      "div",
      { class: `log-line log-lvl-${lvl}` },
      el("span", { class: "log-ts", text: entry.ts || "" }),
      el("span", { class: "log-msg", text: `[${entry.stage || "-"}] ${entry.message || ""}` })
    );
    stream.appendChild(row);
    stream.scrollTop = stream.scrollHeight;
  }

  function updateProgressUI(data) {
    const pct = Math.max(0, Math.min(100, Number(data.progress || 0)));
    $("progress-panel").hidden = false;
    $("progress-stage").textContent = data.stage || "Przetwarzanie…";
    $("progress-pct").textContent = `${pct}%`;
    $("progress-fill").style.width = `${pct}%`;
    $("progress-track").setAttribute("aria-valuenow", String(pct));
    const c = data.counters || {};
    $("progress-counters").textContent =
      `kandydaci: ${c.unique || 0} · sygnały: ${c.signals || 0} · ostrzeżenia: ${c.warnings || 0} · błędy: ${c.errors || 0}`;
  }

  function closeEventSource() {
    if (state.activeEventSource) {
      state.activeEventSource.close();
      state.activeEventSource = null;
    }
  }

  function attachSSE(scanId) {
    closeEventSource();
    const es = new EventSource(`/api/events?scan_id=${encodeURIComponent(scanId)}`);
    state.activeEventSource = es;

    es.onmessage = async (evt) => {
      let msg;
      try {
        msg = JSON.parse(evt.data);
      } catch (_e) {
        return;
      }
      if (msg.type === "snapshot") {
        $("log-stream").replaceChildren();
        updateProgressUI(msg);
        (msg.logs || []).forEach(appendLog);
      } else if (msg.type === "progress") {
        updateProgressUI(msg);
        if (msg.log) appendLog(msg.log);
      } else if (msg.type === "done") {
        updateProgressUI(msg);
        closeEventSource();
        $("btn-start-scan").disabled = false;
        $("btn-cancel-scan").hidden = true;
        $("v2-btn-start").disabled = false;
        $("v2-btn-cancel").hidden = true;
        setLiveStatus(msg.status || "completed", msg.stage || "Zakończono");
        state.activeScanId = null;
        $("topbar-go-results").hidden = false;
        showToast(`Skan zakończony: ${msg.stage || msg.status}.`, msg.status === "error" ? "err" : "ok");
        await refreshSessionsList(scanId);
      }
    };

    es.onerror = () => {
      closeEventSource();
    };
  }

  async function startScan(ev) {
    ev.preventDefault();
    try {
      const payload = collectScanPayload();
      const res = await apiFetch("/api/scans", { method: "POST", body: payload });
      state.activeScanId = res.scan_id;
      $("btn-start-scan").disabled = true;
      $("btn-cancel-scan").hidden = false;
      $("progress-panel").hidden = false;
      $("log-stream").replaceChildren();
      setLiveStatus("running", "W toku…");
      attachSSE(res.scan_id);
      showToast("Uruchomiono skan w tle.", "ok");
    } catch (err) {
      showToast(err.message, "err");
    }
  }

  async function cancelScan() {
    if (!state.activeScanId) return;
    try {
      await apiFetch(`/api/scans/${encodeURIComponent(state.activeScanId)}/cancel`, { method: "POST" });
      showToast("Wysłano sygnał bezpiecznego zatrzymania skanu.", "info");
    } catch (err) {
      showToast(err.message, "err");
    }
  }

  /* ── Widok Wyniki: sesje, tabela, macierz dowodów, szuflada ───────────── */
  async function refreshSessionsList(selectScanId = null) {
    try {
      const data = await apiFetch("/api/scans");
      state.sessions = data.scans || [];
      const sel = $("session-select");
      const currentVal = selectScanId || sel.value;

      if (!state.sessions.length) {
        sel.replaceChildren(el("option", { value: "", text: "Brak zapisanych sesji" }));
        $("nav-results-badge").hidden = true;
        return;
      }

      $("nav-results-badge").hidden = false;
      $("nav-results-badge").textContent = String(state.sessions.length);

      sel.replaceChildren(
        ...state.sessions.map((s) =>
          el("option", {
            value: s.scan_id,
            text: s.mode === "single_email"
              ? `[v2] ${s.label} — ${s.status}`
              : `[v1] ${s.label} — ${s.status} (${s.counters ? s.counters.unique : 0} adr., max ${s.top_score}/100)`,
          })
        )
      );

      const chosen = state.sessions.some((s) => s.scan_id === currentVal)
        ? currentVal
        : state.sessions[0].scan_id;
      sel.value = chosen;
      if (chosen) {
        await loadScanDetails(chosen);
      }
    } catch (err) {
      showToast(err.message, "err");
    }
  }

  async function loadScanDetails(scanId) {
    if (!scanId) return;
    try {
      const data = await apiFetch(`/api/scans/${encodeURIComponent(scanId)}`);
      state.currentScan = data;
      const isV2 = Boolean(data.mode === "single_email" || (data.result && data.result.mode === "single_email"));
      if (isV2 && data.result) {
        $("results-empty-state").hidden = true;
        $("results-table-panel").hidden = true;
        $("results-extras-panel").hidden = true;
        $("v2-dossier-panel").hidden = false;
        $("results-summary-strip").replaceChildren();
        ["btn-export-json", "btn-export-csv", "btn-export-txt", "btn-toggle-raw-json"].forEach(
          (id) => {
            $(id).disabled = false;
          }
        );
        renderV2Dossier(data.result);
        if (!$("raw-json-panel").hidden) {
          $("raw-json-box").textContent = JSON.stringify(data.result, null, 2);
        }
        return;
      }
      $("v2-dossier-panel").hidden = true;
      const hasResult = Boolean(data.result && Array.isArray(data.result.results));
      $("results-empty-state").hidden = hasResult;
      $("results-table-panel").hidden = !hasResult;
      $("results-extras-panel").hidden = !hasResult;
      ["btn-export-json", "btn-export-csv", "btn-export-txt", "btn-toggle-raw-json"].forEach(
        (id) => {
          $(id).disabled = !hasResult;
        }
      );

      if (!hasResult) {
        $("results-summary-strip").replaceChildren();
        return;
      }

      const meta = data.result.metadata || {};
      const rows = data.result.results || [];
      const withSignals = rows.filter(
        (r) =>
          (r.breaches && r.breaches.length > 0) ||
          (r.infostealer && r.infostealer.email_hit) ||
          (r.ghunt_summary && r.ghunt_summary.exists) ||
          (r.user_scanner && r.user_scanner.registered_count > 0) ||
          (r.identity && r.identity.score_delta > 0) ||
          (r.free_apis && r.free_apis.sources_hit && r.free_apis.sources_hit.length > 0)
      ).length;
      const topScore = rows.length ? rows[0].score : 0;

      const summaryNodes = [
        makeStat("Wygenerowane", meta.candidates_input ?? rows.length),
        makeStat("Po deduplikacji", rows.length),
        makeStat("Z sygnałami", withSignals),
        makeStat("Najwyższy wynik", `${topScore}/100`),
      ];
      if (meta.xposedornot_budget) {
        const b = meta.xposedornot_budget;
        summaryNodes.push(makeStat("Budżet XON (h/d)", `${b.remaining_hour}/${b.remaining_day}`));
      }
      const faRes = data.result.free_api_results;
      if (faRes && faRes.one_time_credits_used && Object.keys(faRes.one_time_credits_used).length) {
        const totalOt = Object.values(faRes.one_time_credits_used).reduce((a, b) => a + Number(b), 0);
        summaryNodes.push(makeStat("Zużyte jednorazowe", totalOt));
      }
      $("results-summary-strip").replaceChildren(...summaryNodes);

      renderResultsTable();
      renderSubtab();
      if (!$("raw-json-panel").hidden) {
        $("raw-json-box").textContent = JSON.stringify(data.result, null, 2);
      }
    } catch (err) {
      showToast(err.message, "err");
    }
  }

  function cellStatus(kind, title) {
    const map = {
      hit: { sym: "●", cls: "mat-pill st-hit" },
      partial: { sym: "◐", cls: "mat-pill st-partial" },
      none: { sym: "○", cls: "mat-pill st-none" },
      skip: { sym: "—", cls: "mat-pill st-skip" },
      err: { sym: "✕", cls: "mat-pill st-err" },
    };
    const spec = map[kind] || map.skip;
    return el("span", { class: spec.cls, title, "aria-label": title, text: spec.sym });
  }

  function computeMatrixStates(item) {
    // GHunt
    let gh = ["skip", "GHunt: nie sprawdzono"];
    if (item.ghunt_summary) {
      if (item.ghunt_summary.exists) gh = ["hit", "GHunt: konto istnieje"];
      else if (item.ghunt_summary.status === "NOT_FOUND") gh = ["none", "GHunt: brak konta"];
      else gh = ["err", `GHunt: ${item.ghunt_summary.status}`];
    }

    // Wycieki / Infostealer
    let leak = ["skip", "Wycieki: nie sprawdzono"];
    const bCount = (item.breaches || []).length;
    const stealerHit = Boolean(item.infostealer && item.infostealer.email_hit);
    const ps = item.provider_statuses || {};
    const leakStatuses = [ps.leakcheck, ps.xposedornot, ps.hudsonrock].filter(Boolean);
    if (bCount > 0 || stealerHit) {
      leak = ["hit", `Wycieki: ${bCount}${stealerHit ? " + infostealer" : ""}`];
    } else if (leakStatuses.some((s) => s === "hit" || s === "not_found")) {
      leak = ["none", "Wycieki: brak trafień"];
    } else if (leakStatuses.some((s) => s === "error" || s === "rate_limited")) {
      leak = ["err", "Wycieki: błąd / limit HTTP"];
    }

    // User Scanner
    let us = ["skip", "User Scanner: nie sprawdzono"];
    if (item.user_scanner) {
      const reg = Number(item.user_scanner.registered_count || 0);
      if (reg >= 2) us = ["hit", `User Scanner: ${reg} serwisów`];
      else if (reg === 1) us = ["partial", "User Scanner: 1 serwis"];
      else if (item.user_scanner.status === "ok") us = ["none", "User Scanner: brak"];
      else if (item.user_scanner.status === "error") us = ["err", "User Scanner: błąd"];
    }

    // Maigret
    let mg = ["skip", "Maigret: nie dotyczy / nie sprawdzono"];
    if (item.maigret_hint) {
      const found = Number(item.maigret_hint.found_count || 0);
      if (found > 0) mg = ["partial", `Maigret: ${found} profili (poszlaka)`];
      else if (item.maigret_hint.status === "ok") mg = ["none", "Maigret: brak"];
      else if (item.maigret_hint.status === "error") mg = ["err", "Maigret: błąd"];
    }

    // Identity
    let id = ["skip", "Tożsamość: nie sprawdzono"];
    if (item.identity) {
      const d = Number(item.identity.score_delta || 0);
      if (d >= 10) id = ["hit", `Tożsamość: +${d} pkt`];
      else if (d > 0) id = ["partial", `Tożsamość: +${d} pkt`];
      else id = ["none", "Tożsamość: brak dopasowań"];
    }

    // Free APIs
    let api = ["skip", "API z kluczem: nie sprawdzono"];
    if (item.free_apis) {
      const hits = item.free_apis.sources_hit || [];
      if (hits.length > 0) api = ["hit", `API z kluczem: ${hits.join(", ")}`];
      else api = ["none", "API z kluczem: brak trafień"];
    }

    return { gh, leak, us, mg, id, api };
  }

  function extractBreachDateBounds(item) {
    const dates = (item.breaches || [])
      .map((b) => String(b.date || ""))
      .filter(Boolean)
      .sort();
    return {
      oldest: dates[0] || "9999-99-99",
      newest: dates[dates.length - 1] || "",
    };
  }

  function renderResultsTable() {
    const tbody = $("results-tbody");
    const rowsAll = (state.currentScan && state.currentScan.result && state.currentScan.result.results) || [];
    const q = $("filter-query").value.trim().toLowerCase();
    const conf = $("filter-confidence").value;
    const flag = $("filter-flag").value;
    const sortMode = $("filter-sort").value;

    const filtered = rowsAll.filter((item) => {
      if (conf && item.confidence !== conf) return false;
      if (flag && !(item.flags || []).includes(flag)) return false;
      if (q) {
        const hay = `${item.email} ${item.domain} ${(item.reasons || []).join(" ")}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    filtered.sort((a, b) => {
      if (sortMode === "breaches_desc") {
        return (b.breaches || []).length - (a.breaches || []).length || b.score - a.score;
      }
      if (sortMode === "newest_desc") {
        return extractBreachDateBounds(b).newest.localeCompare(extractBreachDateBounds(a).newest) || b.score - a.score;
      }
      if (sortMode === "oldest_asc") {
        return extractBreachDateBounds(a).oldest.localeCompare(extractBreachDateBounds(b).oldest) || b.score - a.score;
      }
      if (sortMode === "email_asc") {
        return String(a.email).localeCompare(String(b.email));
      }
      return b.score - a.score || String(a.email).localeCompare(String(b.email));
    });

    if (!filtered.length) {
      tbody.replaceChildren(
        el(
          "tr",
          {},
          el("td", {
            colspan: "10",
            text: "Brak kandydatów spełniających wybrane filtry.",
          })
        )
      );
      return;
    }

    const trs = filtered.slice(0, 500).map((item) => {
      const m = computeMatrixStates(item);
      const flagsWrap = el(
        "td",
        {},
        ...(item.flags || []).map((f) => el("span", { class: "flag-tag", text: f }))
      );
      return el(
        "tr",
        {
          tabindex: "0",
          onclick: () => openDetailDrawer(item),
          onkeydown: (e) => {
            if (e.key === "Enter" || e.key === " ") {
              e.preventDefault();
              openDetailDrawer(item);
            }
          },
        },
        el("td", { class: "email-cell", text: item.email }),
        el("td", { class: "num score-cell", text: `${item.score}` }),
        el("td", {}, el("span", { class: `conf-badge conf-${item.confidence}`, text: item.confidence })),
        el("td", { class: "mat" }, cellStatus(m.gh[0], m.gh[1])),
        el("td", { class: "mat" }, cellStatus(m.leak[0], m.leak[1])),
        el("td", { class: "mat" }, cellStatus(m.us[0], m.us[1])),
        el("td", { class: "mat" }, cellStatus(m.mg[0], m.mg[1])),
        el("td", { class: "mat" }, cellStatus(m.id[0], m.id[1])),
        el("td", { class: "mat" }, cellStatus(m.api[0], m.api[1])),
        flagsWrap
      );
    });
    tbody.replaceChildren(...trs);
  }

  function renderSubtab() {
    const body = $("subtab-content");
    const res = (state.currentScan && state.currentScan.result) || {};
    const tab = state.currentSubtab;

    if (tab === "pivots") {
      const pivots = (state.currentScan && state.currentScan.pivots) || [];
      if (!pivots.length) {
        body.replaceChildren(el("p", { class: "muted-note", text: "Brak nowych tropów (discovered_pivots) w tym raporcie." }));
        return;
      }
      body.replaceChildren(
        el(
          "div",
          { class: "pivot-list" },
          ...pivots.map((p) =>
            el(
              "div",
              { class: "pivot-row" },
              el("span", { class: "pivot-val", text: p }),
              el("button", {
                type: "button",
                class: "btn btn-secondary btn-sm",
                text: "Dodaj do formularza",
                onclick: () => addPivotToForm(p),
              })
            )
          )
        )
      );
      return;
    }

    if (tab === "company") {
      const ctx = (res.free_api_results && res.free_api_results.company_context) || {};
      const entries = Object.entries(ctx);
      if (!entries.length) {
        body.replaceChildren(el("p", { class: "muted-note", text: "Brak kontekstu firmowego/domenowego (wymaga domeny własnej oraz kluczy WHOIS/Shodan/VT/CEIDG/GUS)." }));
        return;
      }
      body.replaceChildren(
        ...entries.map(([k, v]) =>
          el("div", { class: "drawer-section" }, el("h3", { text: k }), el("pre", { class: "code-box", text: JSON.stringify(v, null, 2) }))
        )
      );
      return;
    }

    if (tab === "maigret") {
      const mg = res.maigret;
      if (!mg || !mg.by_username || !Object.keys(mg.by_username).length) {
        body.replaceChildren(el("p", { class: "muted-note", text: "Brak wyników Maigret w tym raporcie." }));
        return;
      }
      body.replaceChildren(
        ...Object.entries(mg.by_username).map(([uname, info]) =>
          el(
            "div",
            { class: "drawer-section" },
            el("h3", { text: `${uname} — znalezionych: ${(info.sites || []).length}` }),
            el(
              "ul",
              { class: "drawer-list" },
              ...(info.sites || []).slice(0, 20).map((s) =>
                el("li", {}, safeLink(s.url, s.name || s.url))
              )
            )
          )
        )
      );
      return;
    }

    if (tab === "dorking") {
      const disc = (res.free_api_results && res.free_api_results.discovery) || {};
      const found = (res.free_api_results && res.free_api_results.found_public_emails) || [];
      if (!found.length && !Object.keys(disc).length) {
        body.replaceChildren(el("p", { class: "muted-note", text: "Brak wyników dorkingu / wyszukiwania kodu (wymaga kluczy Tavily, SerpApi, Serper lub GitHub PAT)." }));
        return;
      }
      const nodes = [];
      if (found.length) {
        nodes.push(
          el("div", { class: "drawer-section" }, el("h3", { text: "Publicznie wykryte adresy" }), el("ul", { class: "drawer-list" }, ...found.map((e) => el("li", { class: "mono-email", text: e }))))
        );
      }
      nodes.push(el("pre", { class: "code-box", text: JSON.stringify(disc, null, 2) }));
      body.replaceChildren(...nodes);
    }
  }

  function addPivotToForm(raw) {
    const val = String(raw || "").trim();
    if (!val) return;
    if (val.startsWith("http://") || val.startsWith("https://")) {
      const kw = $("in-keywords");
      kw.value = kw.value ? `${kw.value}, ${val}` : val;
    } else if (val.includes(".") && !val.includes(" ") && !val.includes("@")) {
      const dm = $("in-domains");
      dm.value = dm.value ? `${dm.value} ${val}` : val;
    } else {
      const un = $("in-usernames");
      un.value = un.value ? `${un.value}, ${val}` : val;
    }
    switchView("scanner");
    showToast(`Dodano trop do formularza: ${val}`, "ok");
  }

  function openDetailDrawer(item) {
    state.drawerEmail = item.email;
    $("drawer-email").textContent = item.email;
    $("drawer-meta").replaceChildren(
      el("span", { class: `conf-badge conf-${item.confidence}`, text: `${item.score}/100 · ${item.confidence}` }),
      el("span", { class: "quota-tag", text: item.pattern_type || item.pattern || "generated" }),
      ...(item.flags || []).map((f) => el("span", { class: "flag-tag", text: f }))
    );

    const sections = [];
    sections.push(
      el(
        "div",
        { class: "drawer-section" },
        el("h3", { text: "Uzasadnienie wyniku" }),
        el("ul", { class: "drawer-list" }, ...(item.reasons || []).map((r) => el("li", { text: r })))
      )
    );

    if (item.breaches && item.breaches.length) {
      sections.push(
        el(
          "div",
          { class: "drawer-section" },
          el("h3", { text: `Zdeduplikowane wycieki (${item.breaches.length})` }),
          el(
            "ul",
            { class: "drawer-list" },
            ...item.breaches.map((b) =>
              el("li", {
                text: `${b.title || b.name}${b.date ? ` (${b.date})` : ""} — źródła: ${(b.sources || []).join(", ")}`,
              })
            )
          )
        )
      );
    }

    const addJsonSection = (title, obj) => {
      if (!obj || (typeof obj === "object" && !Object.keys(obj).length)) return;
      sections.push(
        el("div", { class: "drawer-section" }, el("h3", { text: title }), el("pre", { class: "code-box", text: JSON.stringify(obj, null, 2) }))
      );
    };

    addJsonSection("GHUNT-Masscan", item.ghunt_summary);
    addJsonSection("User Scanner", item.user_scanner);
    addJsonSection("Tożsamość (--identity)", item.identity);
    addJsonSection("API z kluczem (--need-api-free)", item.free_apis);
    addJsonSection("Maigret (poszlaka)", item.maigret_hint);

    $("drawer-body").replaceChildren(...sections);
    $("drawer-backdrop").hidden = false;
    $("detail-drawer").hidden = false;
    $("btn-close-drawer").focus();
  }

  function closeDetailDrawer() {
    $("drawer-backdrop").hidden = true;
    $("detail-drawer").hidden = true;
  }

  function triggerExport(fmt) {
    if (!state.currentScan || !state.currentScan.scan_id) return;
    const url = `/api/scans/${encodeURIComponent(state.currentScan.scan_id)}/export?format=${encodeURIComponent(fmt)}`;
    const a = document.createElement("a");
    a.href = url;
    a.download = "";
    document.body.appendChild(a);
    a.click();
    a.remove();
  }

  /* ── Widok Klucze API ─────────────────────────────────────────────────── */
  async function loadKeys() {
    try {
      const data = await apiFetch("/api/keys");
      state.keys = data;
      renderKeysView(data);
    } catch (err) {
      showToast(err.message, "err");
    }
  }

  function renderKeysView(data) {
    $("keys-summary-heading").textContent = `Klucze API: ${data.configured_count}/${data.total_count}`;
    $("nav-keys-badge").textContent = `${data.configured_count}/${data.total_count}`;
    $("mod-state-free-apis").textContent = `${data.configured_count}/${data.total_count}`;
    $("mod-state-free-apis").className =
      data.configured_count > 0 ? "mod-state state-ok" : "mod-state state-miss";

    const byCat = {};
    for (const s of data.services || []) {
      if (!byCat[s.category]) byCat[s.category] = [];
      byCat[s.category].push(s);
    }

    const catPanels = Object.entries(data.categories || {}).map(([catKey, catLabel]) => {
      const list = byCat[catKey] || [];
      const rows = list.map((svc) => {
        const inputRefs = {};
        const inputNodes = (svc.fields || []).map((f) => {
          const inp = el("input", {
            type: "password",
            autocomplete: "new-password",
            placeholder: f.configured ? `${f.env_var} (${f.masked})` : f.env_var,
            "aria-label": f.env_var,
          });
          inputRefs[f.env_var] = inp;
          return inp;
        });

        const statusBadge = svc.configured
          ? el("span", { class: "mod-state state-ok", text: "ustawiony" })
          : el("span", { class: "mod-state", text: "brak" });

        const quotaBadge = el("span", {
          class: `quota-tag quota-${svc.quota_type}`,
          text: svc.quota_type === "one_time_starter" ? "jednorazowy" : svc.quota_type === "manual_approval" ? "weryfikacja" : "odnawialny",
        });

        const metaParts = [svc.quota_label];
        if (svc.overridden_by_env) metaParts.push("nadpisany przez zmienną env");
        if (svc.tos_note) metaParts.push(svc.tos_note);

        return el(
          "div",
          { class: "key-row" },
          el(
            "div",
            { class: "key-info" },
            el("div", { class: "key-title-line" }, el("span", { class: "key-name", text: svc.name }), statusBadge, quotaBadge),
            el("span", { class: "key-meta", text: metaParts.filter(Boolean).join(" · ") }),
            el("span", { class: "key-meta" }, safeLink(svc.signup_url, "Rejestracja API"))
          ),
          el("div", { class: "key-inputs" }, ...inputNodes),
          el(
            "div",
            { class: "key-controls" },
            el("button", {
              type: "button",
              class: "btn btn-primary btn-sm",
              text: "Zapisz",
              onclick: async () => {
                const values = {};
                for (const [k, inp] of Object.entries(inputRefs)) {
                  if (inp.value.trim()) values[k] = inp.value.trim();
                }
                if (!Object.keys(values).length) {
                  showToast("Wpisz wartość klucza przed zapisaniem.", "err");
                  return;
                }
                try {
                  const updated = await apiFetch(`/api/keys/${encodeURIComponent(svc.id)}`, {
                    method: "PUT",
                    body: { values, target: $("keys-target-select").value },
                  });
                  renderKeysView(updated);
                  showToast(`Zapisano klucz dla ${svc.id} (0600).`, "ok");
                } catch (err) {
                  showToast(err.message, "err");
                }
              },
            }),
            svc.configured
              ? el("button", {
                  type: "button",
                  class: "btn btn-danger btn-sm",
                  text: "Usuń",
                  onclick: async () => {
                    try {
                      const updated = await apiFetch(`/api/keys/${encodeURIComponent(svc.id)}?target=both`, {
                        method: "DELETE",
                      });
                      renderKeysView(updated);
                      showToast(`Usunięto klucz ${svc.id} z plików .env.`, "ok");
                    } catch (err) {
                      showToast(err.message, "err");
                    }
                  },
                })
              : null
          )
        );
      });
      return el("div", { class: "panel" }, el("h2", { text: catLabel }), ...rows);
    });

    $("keys-categories-container").replaceChildren(...catPanels);
  }

  async function verifyKeys() {
    const box = $("keys-verify-results");
    box.hidden = false;
    box.replaceChildren(el("span", { text: "Testowanie skonfigurowanych kluczy…" }));
    try {
      const res = await apiFetch("/api/keys/verify", {
        method: "POST",
        body: { proxy: $("in-proxy").value.trim() },
      });
      const rows = res.results || [];
      if (!rows.length) {
        box.replaceChildren(el("span", { text: res.message || "Brak aktywnych kluczy." }));
        return;
      }
      box.replaceChildren(
        ...rows.map((r) => el("div", { text: `${r.id}: ${r.status} — ${r.detail}` }))
      );
    } catch (err) {
      box.replaceChildren(el("span", { text: `Błąd: ${err.message}` }));
    }
  }

  /* ── Widok Diagnostyka ────────────────────────────────────────────────── */
  async function loadDoctor() {
    try {
      const data = await apiFetch("/api/doctor");
      state.doctor = data;
      const checks = data.checks || [];
      applyDoctorToModuleStates(checks);
      $("doctor-tbody").replaceChildren(
        ...checks.map((c) => {
          const isOk = c.status === "OK";
          const statusCls = isOk ? "mod-state state-ok" : c.status.includes("OPCJONALNY") ? "mod-state" : "mod-state state-miss";
          const fixCell = c.fix
            ? el(
                "td",
                {},
                el("code", { text: c.fix }),
                " ",
                el("button", {
                  type: "button",
                  class: "btn-link",
                  text: "Kopiuj",
                  onclick: () => copyText(c.fix, "Skopiowano komendę naprawczą."),
                })
              )
            : el("td", { text: "—" });
          return el(
            "tr",
            {},
            el("td", {}, el("strong", { text: c.name })),
            el("td", {}, el("span", { class: statusCls, text: c.status })),
            el("td", { text: c.detail }),
            fixCell
          );
        })
      );
    } catch (err) {
      showToast(err.message, "err");
    }
  }

  /* ── Podpinanie zdarzeń ───────────────────────────────────────────────── */
  function bindEvents() {
    document.querySelectorAll(".nav-btn").forEach((btn) => {
      btn.addEventListener("click", () => switchView(btn.dataset.view));
    });

    document.querySelectorAll(".mode-btn").forEach((btn) => {
      btn.addEventListener("click", () => switchScannerMode(btn.dataset.mode));
    });
    $("v2-email").addEventListener("input", updateV2ProviderHint);
    $("v2-btn-dry-run").addEventListener("click", runV2DryRun);
    $("v2-form").addEventListener("submit", startV2Scan);
    $("v2-btn-cancel").addEventListener("click", cancelScan);

    $("in-profile").addEventListener("change", updateProfileDescription);
    $("scan-form").addEventListener("submit", startScan);
    $("btn-dry-run").addEventListener("click", runDryRun);
    $("btn-cancel-scan").addEventListener("click", cancelScan);
    $("btn-close-plan").addEventListener("click", () => {
      $("plan-panel").hidden = true;
    });
    $("btn-clear-form").addEventListener("click", () => {
      ["in-first", "in-last", "in-usernames", "in-numbers", "in-keywords", "in-domains", "in-proxy"].forEach(
        (id) => {
          $(id).value = "";
        }
      );
      showToast("Wyczyszczono pola formularza.", "ok");
    });

    $("btn-preset-full").addEventListener("click", () => {
      ["mod-ghunt", "mod-leaks", "mod-user-scanner", "mod-maigret", "mod-identity"].forEach((id) => {
        $(id).checked = true;
      });
      if (state.meta && state.meta.keys_configured_count > 0) {
        $("mod-free-apis").checked = true;
      }
      syncModuleTileVisibility();
    });

    document.querySelectorAll('.mod-tile .mod-head input[type="checkbox"]').forEach((cb) => {
      cb.addEventListener("change", syncModuleTileVisibility);
    });

    $("btn-jump-keys").addEventListener("click", () => switchView("keys"));
    $("topbar-go-results").addEventListener("click", () => switchView("results"));
    $("btn-empty-go-scanner").addEventListener("click", () => switchView("scanner"));

    $("session-select").addEventListener("change", (e) => loadScanDetails(e.target.value));
    ["filter-query", "filter-confidence", "filter-flag", "filter-sort"].forEach((id) => {
      const evtName = id === "filter-query" ? "input" : "change";
      $(id).addEventListener(evtName, renderResultsTable);
    });

    $("btn-export-json").addEventListener("click", () => triggerExport("json"));
    $("btn-export-csv").addEventListener("click", () => triggerExport("csv"));
    $("btn-export-txt").addEventListener("click", () => triggerExport("txt"));
    $("btn-toggle-raw-json").addEventListener("click", () => {
      const panel = $("raw-json-panel");
      panel.hidden = !panel.hidden;
      if (!panel.hidden && state.currentScan && state.currentScan.result) {
        $("raw-json-box").textContent = JSON.stringify(state.currentScan.result, null, 2);
      }
    });
    $("btn-close-raw-json").addEventListener("click", () => {
      $("raw-json-panel").hidden = true;
    });

    document.querySelectorAll(".subtab").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.currentSubtab = btn.dataset.subtab;
        document.querySelectorAll(".subtab").forEach((b) => b.classList.toggle("is-active", b === btn));
        renderSubtab();
      });
    });

    $("btn-close-drawer").addEventListener("click", closeDetailDrawer);
    $("drawer-backdrop").addEventListener("click", closeDetailDrawer);
    $("btn-copy-email").addEventListener("click", () => {
      if (state.drawerEmail) copyText(state.drawerEmail, `Skopiowano: ${state.drawerEmail}`);
    });
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape" && !$("detail-drawer").hidden) closeDetailDrawer();
    });

    $("btn-verify-keys").addEventListener("click", verifyKeys);
    $("btn-refresh-doctor").addEventListener("click", loadDoctor);
  }

  async function boot() {
    bindEvents();
    syncModuleTileVisibility();
    try {
      await loadMeta();
      await loadDoctor();
      await refreshSessionsList();
    } catch (err) {
      showToast(`Błąd inicjalizacji panelu: ${err.message}`, "err");
    }
  }

  boot();
})();
