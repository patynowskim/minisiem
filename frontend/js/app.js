/**
 * Główny moduł interfejsu użytkownika miniSIEM (`js/app.js`).
 *
 * Gotowe w starterze (Zero-Edit Boot + wzorzec referencyjny):
 * - Rejestracja callbacków sesji `HttpOnly` (`onLoginSuccess` / `onLogoutSuccess`), uruchamianych przez `main.js` / `auth.js`.
 * - Przełączanie widoków `#viewDashboard` / `#viewConfig` (`#navDashboard`, `#navConfig`).
 * - Kompletny, bezpieczny wzorzec CRUD oraz kart dla modelu `Host` (`renderHostsCards`,
 *   `renderHostsAdminTable`, obsługa `<dialog id="hostEditDialog">` i `<dialog id="confirmDeleteDialog">`).
 *
 * Zadania do samodzielnej implementacji:
 * 1. Etap 1 — Kontrola widoczności RBAC oraz Rejestr reputacji adresów IP:
 *    - ukrycie zakładki `#navConfig` klasą `.hidden` dla kont o roli innej niż `"ADMIN"` w `onLoginSuccess(user)`,
 *    - `renderIocsAdminTable` (formularz `#iocForm` jest już podpięty): lista IP, zmiana statusu i usuwanie w `<dialog>`.
 * 2. Etap 2 — Telemetria maszyn (`handleFetchTelemetry`):
 *    pobranie metryk przez `logsApi.getTelemetry(host.id)` i wyświetlenie CPU, RAM, Dysku, Uptime i statusu.
 * 3. Etap 5 — Potok logów, tabela alertów, podgląd `raw_log`, motyw Dark/Light i higiena sesji:
 *    - `initThemeToggle()`: przełącznik klasy `body.dark` na przycisku `#themeToggle` z zapisem w `localStorage`,
 *    - `handleCollectLogs(host)`: wyzwolenie `logsApi.fetchHostLogs(host.id)` i odświeżenie alertów,
 *    - `renderAlertsTable(alerts)` + `openRawLogModal(alertItem)`: bezpieczne budowanie wierszy tabeli `#alertsBody`,
 *      aktualizacja liczników KPI (`#kpiAlertsTotal`, `#kpiCriticalCount`), obsługa filtrów (`#filterSeverity`, `#filterHost`)
 *      oraz podgląd surowego logu w `<dialog id="rawLogDialog">` WYŁĄCZNIE przez `createEl` / `textContent` (zakaz `innerHTML`!),
 *    - `clearSensitiveDOM()`: fizyczne wyczyszczenie kontenerów danych (`#hostsContainer`, `#alertsBody`,
 *      `#hostsListAdmin`, `#iocListAdmin`) i wyzerowanie liczników KPI w `onLogoutSuccess`.
 */

import { hostsApi, iocsApi, logsApi } from "./api.js";
import { onLoginSuccess, onLogoutSuccess } from "./auth.js";
import { createEl, clearContainer } from "./dom.js";

let cachedHosts = [];
let pendingDeleteAction = null;

// =====================================================================
// POMOCNICZE BANERY STATUSU I OKNO POTWIERDZENIA (<dialog>)
// =====================================================================

function showBanner(selector, message, type = "info") {
  const banner = document.querySelector(selector);
  if (!banner) return;
  if (!message) {
    banner.textContent = "";
    banner.className = "siem-status-banner hidden";
    return;
  }
  banner.textContent = message;
  banner.className = `siem-status-banner ${type}`;
}

function showDashboardStatus(message, type = "info") {
  showBanner("#dashboardStatus", message, type);
}

function showConfigStatus(message, type = "info") {
  showBanner("#configStatus", message, type);
}

/**
 * Otwiera nieblokujące okno <dialog id="confirmDeleteDialog"> (zamiast zakazanego window.confirm).
 */
function askDeleteConfirmation(descriptionText, onConfirm) {
  const dialog = document.querySelector("#confirmDeleteDialog");
  const textEl = document.querySelector("#confirmDeleteText");
  if (!dialog || !textEl) return;

  textEl.textContent = descriptionText;
  pendingDeleteAction = onConfirm;
  dialog.showModal();
}

function setActiveView(viewName) {
  const viewDashboard = document.querySelector("#viewDashboard");
  const viewConfig = document.querySelector("#viewConfig");
  const navDashboard = document.querySelector("#navDashboard");
  const navConfig = document.querySelector("#navConfig");

  if (viewName === "config") {
    viewDashboard?.classList.add("hidden");
    viewConfig?.classList.remove("hidden");
    navDashboard?.classList.remove("active");
    navConfig?.classList.add("active");
  } else {
    viewConfig?.classList.add("hidden");
    viewDashboard?.classList.remove("hidden");
    navConfig?.classList.remove("active");
    navDashboard?.classList.add("active");
  }
}

// =====================================================================
// TODO (Etap 5): Przełącznik motywu Dark / Light z zapisem w localStorage
// =====================================================================

function initThemeToggle() {
  const toggleBtn = document.querySelector("#themeToggle");
  if (!toggleBtn) return;

  const THEME_KEY = "minisiem-theme";
  const applyTheme = (isDark) => {
    document.body.classList.toggle("dark", isDark);
    toggleBtn.textContent = isDark ? "Motyw: Ciemny" : "Motyw: Jasny";
  };

  const saved = localStorage.getItem(THEME_KEY);
  applyTheme(saved === "dark");

  toggleBtn.addEventListener("click", () => {
    const isDark = !document.body.classList.contains("dark");
    applyTheme(isDark);
    localStorage.setItem(THEME_KEY, isDark ? "dark" : "light");
  });
}

// =====================================================================
// WZORZEC GOTOWY: Karty oraz CRUD monitorowanych maszyn (Host)
// =====================================================================

function populateHostFilter(hosts) {
  const selectEl = document.querySelector("#filterHost");
  if (!selectEl) return;

  const previousValue = selectEl.value;
  clearContainer(selectEl);
  selectEl.appendChild(createEl("option", { text: "Wszystkie maszyny", attrs: { value: "" } }));

  for (const host of hosts) {
    selectEl.appendChild(
      createEl("option", {
        text: `${host.hostname} (${host.ip_address})`,
        attrs: { value: String(host.id) },
      })
    );
  }
  selectEl.value = previousValue;
}

function renderHostsCards(hosts) {
  const container = document.querySelector("#hostsContainer");
  const kpiHosts = document.querySelector("#kpiHostsCount");
  if (kpiHosts) {
    kpiHosts.textContent = String(hosts.length);
  }
  if (!container) return;

  clearContainer(container);

  if (hosts.length === 0) {
    container.appendChild(
      createEl("p", {
        className: "siem-muted",
        text: "Brak skonfigurowanych maszyn. Przejdź do zakładki Konfiguracja, aby dodać hosta.",
      })
    );
    return;
  }

  for (const host of hosts) {
    const telemetryBox = createEl("div", {
      className: "siem-telemetry-box",
      attrs: { id: `telemetry-host-${host.id}` },
      children: [
        createEl("span", { text: "CPU: --%" }),
        createEl("span", { text: "RAM: --%" }),
        createEl("span", { text: "Dysk: --%" }),
        createEl("span", { text: "Uptime: --" }),
        createEl("span", { text: "Status: nieodczytany" }),
      ],
    });

    const btnTelemetry = createEl("button", {
      className: "siem-btn",
      text: "Odśwież metryki",
      attrs: { type: "button" },
    });
    btnTelemetry.addEventListener("click", () => handleFetchTelemetry(host, telemetryBox));

    const btnLogs = createEl("button", {
      className: ["siem-btn", "siem-btn-primary"],
      text: "Pobierz i analizuj logi",
      attrs: { type: "button" },
    });
    btnLogs.addEventListener("click", () => handleCollectLogs(host));

    const card = createEl("article", {
      className: ["siem-card", "siem-host-card"],
      children: [
        createEl("div", {
          className: "siem-host-header",
          children: [
            createEl("div", {
              children: [
                createEl("h3", { className: "siem-host-title", text: host.hostname }),
                createEl("div", {
                  className: "siem-host-meta",
                  text: `${host.ip_address} • ${host.os_type} • ${host.connection_mode}`,
                }),
              ],
            }),
            createEl("span", {
              className: ["siem-badge", host.is_active ? "badge-ok" : "badge-warning"],
              text: host.is_active ? "ACTIVE" : "INACTIVE",
            }),
          ],
        }),
        telemetryBox,
        createEl("div", {
          className: "siem-host-actions",
          children: [btnTelemetry, btnLogs],
        }),
      ],
    });

    container.appendChild(card);
  }
}

function openHostEditModal(host) {
  const dialog = document.querySelector("#hostEditDialog");
  if (!dialog) return;

  document.querySelector("#editHostId").value = String(host.id);
  document.querySelector("#editHostHostname").value = host.hostname;
  document.querySelector("#editHostIp").value = host.ip_address;
  document.querySelector("#editHostOsType").value = host.os_type;
  document.querySelector("#editHostConnMode").value = host.connection_mode;
  document.querySelector("#editHostSshUser").value = host.ssh_user || "";
  document.querySelector("#editHostSshPort").value = String(host.ssh_port);
  document.querySelector("#editHostActive").checked = Boolean(host.is_active);

  dialog.showModal();
}

function renderHostsAdminTable(hosts) {
  const tbody = document.querySelector("#hostsListAdmin");
  if (!tbody) return;

  clearContainer(tbody);

  if (hosts.length === 0) {
    tbody.appendChild(
      createEl("tr", {
        children: [
          createEl("td", {
            className: "siem-muted",
            text: "Brak zarejestrowanych maszyn.",
            attrs: { colspan: "6" },
          }),
        ],
      })
    );
    return;
  }

  for (const host of hosts) {
    const editBtn = createEl("button", {
      className: "siem-btn",
      text: "Edytuj",
      attrs: { type: "button" },
    });
    editBtn.addEventListener("click", () => openHostEditModal(host));

    const deleteBtn = createEl("button", {
      className: ["siem-btn", "siem-btn-danger"],
      text: "Usuń",
      attrs: { type: "button" },
    });
    deleteBtn.addEventListener("click", () => {
      askDeleteConfirmation(
        `Czy na pewno chcesz usunąć maszynę "${host.hostname}" (${host.ip_address}) wraz z jej historią alertów?`,
        async () => {
          await hostsApi.remove(host.id);
          showConfigStatus(`Usunięto maszynę ${host.hostname}.`, "success");
          await refreshAllData();
        }
      );
    });

    const row = createEl("tr", {
      children: [
        createEl("td", { className: "siem-mono", text: host.id }),
        createEl("td", { text: host.hostname }),
        createEl("td", { className: "siem-mono", text: host.ip_address }),
        createEl("td", { text: host.os_type }),
        createEl("td", { className: "siem-mono", text: host.connection_mode }),
        createEl("td", {
          children: [
            createEl("div", { className: "siem-host-actions", children: [editBtn, deleteBtn] }),
          ],
        }),
      ],
    });
    tbody.appendChild(row);
  }
}

// =====================================================================
// TODO (Etap 1): Tabela oraz formularz Rejestru Reputacji IP (IoC)
// =====================================================================

function renderIocsAdminTable(iocs) {
  const tbody = document.querySelector("#iocListAdmin");
  if (!tbody) return;

  clearContainer(tbody);

  if (iocs.length === 0) {
    tbody.appendChild(
      createEl("tr", {
        children: [
          createEl("td", {
            className: "siem-muted",
            text: "Brak wpisów w rejestrze adresów IP.",
            attrs: { colspan: "5" },
          }),
        ],
      })
    );
    return;
  }

  for (const ioc of iocs) {
    const badgeClass =
      ioc.status === "TRUSTED"
        ? "badge-trusted"
        : ioc.status === "BANNED"
          ? "badge-banned"
          : "badge-unknown";

    const statusSelect = createEl("select", {
      attrs: { "aria-label": `Zmień status dla ${ioc.ip_address}` },
      children: ["UNKNOWN", "TRUSTED", "BANNED"].map((st) =>
        createEl("option", {
          text: st,
          attrs: st === ioc.status ? { value: st, selected: "selected" } : { value: st },
        })
      ),
    });
    statusSelect.value = ioc.status;
    statusSelect.addEventListener("change", async () => {
      try {
        await iocsApi.update(ioc.id, { status: statusSelect.value });
        showConfigStatus(`Zmieniono status IP ${ioc.ip_address} na ${statusSelect.value}.`, "success");
        await loadIocsAdmin();
      } catch (err) {
        showConfigStatus(err.message, "error");
        statusSelect.value = ioc.status;
      }
    });

    const deleteBtn = createEl("button", {
      className: ["siem-btn", "siem-btn-danger"],
      text: "Usuń",
      attrs: { type: "button" },
    });
    deleteBtn.addEventListener("click", () => {
      askDeleteConfirmation(
        `Czy na pewno chcesz usunąć adres IP "${ioc.ip_address}" z rejestru reputacji?`,
        async () => {
          await iocsApi.remove(ioc.id);
          showConfigStatus(`Usunięto adres IP ${ioc.ip_address}.`, "success");
          await loadIocsAdmin();
        }
      );
    });

    const lastSeenText = ioc.last_seen
      ? new Date(ioc.last_seen).toISOString().replace("T", " ").slice(0, 19)
      : "--";

    const row = createEl("tr", {
      children: [
        createEl("td", { className: "siem-mono", text: ioc.ip_address }),
        createEl("td", {
          children: [createEl("span", { className: ["siem-badge", badgeClass], text: ioc.status })],
        }),
        createEl("td", { text: ioc.notes || "-" }),
        createEl("td", { className: "siem-mono", text: lastSeenText }),
        createEl("td", {
          children: [
            createEl("div", { className: "siem-host-actions", children: [statusSelect, deleteBtn] }),
          ],
        }),
      ],
    });
    tbody.appendChild(row);
  }
}

async function loadIocsAdmin() {
  try {
    const iocs = await iocsApi.getAll();
    renderIocsAdminTable(iocs);
  } catch (err) {
    showConfigStatus(err.message, "error");
  }
}

// =====================================================================
// TODO (Etap 2 i Etap 5): Telemetria, potok logów, tabela alertów i modal raw_log
// =====================================================================

async function handleFetchTelemetry(host, telemetryBox) {
  showDashboardStatus("");
  try {
    const data = await logsApi.getTelemetry(host.id);
    const badgeClass =
      data.status === "OK"
        ? "badge-ok"
        : data.status === "WARNING"
          ? "badge-warning"
          : "badge-offline";

    clearContainer(telemetryBox);
    telemetryBox.appendChild(createEl("span", { text: `CPU: ${data.cpu_percent}%` }));
    telemetryBox.appendChild(createEl("span", { text: `RAM: ${data.ram_percent}%` }));
    telemetryBox.appendChild(createEl("span", { text: `Dysk: ${data.disk_percent}%` }));
    telemetryBox.appendChild(createEl("span", { text: `Uptime: ${data.uptime}` }));
    telemetryBox.appendChild(
      createEl("span", {
        children: [
          document.createTextNode("Status: "),
          createEl("span", { className: ["siem-badge", badgeClass], text: data.status }),
        ],
      })
    );
  } catch (err) {
    clearContainer(telemetryBox);
    telemetryBox.appendChild(
      createEl("span", {
        children: [
          document.createTextNode("Status: "),
          createEl("span", { className: ["siem-badge", "badge-offline"], text: "OFFLINE" }),
        ],
      })
    );
    showDashboardStatus(`Telemetria [${host.hostname}]: ${err.message}`, "error");
  }
}

async function handleCollectLogs(host) {
  showDashboardStatus(`Pobieranie i analiza logów z maszyny ${host.hostname}...`, "info");
  try {
    const summary = await logsApi.fetchHostLogs(host.id);
    const archiveInfo = summary.archive_file ? ` (archiwum: ${summary.archive_file})` : "";
    showDashboardStatus(
      `[${host.hostname}] Pobrano zdarzeń: ${summary.fetched_records}, utworzono alertów: ${summary.alerts_created}${archiveInfo}.`,
      "success"
    );
    await Promise.all([loadAlerts(), loadIocsAdmin()]);
  } catch (err) {
    showDashboardStatus(`Potok logów [${host.hostname}]: ${err.message}`, "error");
  }
}

function openRawLogModal(alertItem) {
  const dialog = document.querySelector("#rawLogDialog");
  const metaEl = document.querySelector("#rawLogMeta");
  const contentEl = document.querySelector("#rawLogContent");
  if (!dialog || !metaEl || !contentEl) return;

  const hostObj = cachedHosts.find((h) => h.id === alertItem.host_id);
  const hostLabel = hostObj ? `${hostObj.hostname} (${hostObj.ip_address})` : `Host #${alertItem.host_id}`;
  const tsText = alertItem.timestamp
    ? new Date(alertItem.timestamp).toISOString().replace("T", " ").slice(0, 19) + " UTC"
    : "--";

  metaEl.textContent =
    `Czas: ${tsText} | Maszyna: ${hostLabel} | Poziom: ${alertItem.severity} | ` +
    `Typ: ${alertItem.alert_type} | Źródło: ${alertItem.source_ip} | Użytkownik: ${alertItem.target_user}`;
  contentEl.textContent = alertItem.raw_log || "";
  dialog.showModal();
}

function renderAlertsTable(alerts) {
  const tbody = document.querySelector("#alertsBody");
  if (!tbody) return;

  clearContainer(tbody);

  const kpiTotal = document.querySelector("#kpiAlertsTotal");
  const kpiCritical = document.querySelector("#kpiCriticalCount");
  if (kpiTotal) {
    kpiTotal.textContent = String(alerts.length);
  }
  if (kpiCritical) {
    kpiCritical.textContent = String(alerts.filter((a) => a.severity === "CRITICAL").length);
  }

  if (alerts.length === 0) {
    tbody.appendChild(
      createEl("tr", {
        children: [
          createEl("td", {
            className: "siem-muted",
            text: "Brak zarejestrowanych alertów dla wybranych kryteriów.",
            attrs: { colspan: "8" },
          }),
        ],
      })
    );
    return;
  }

  for (const alertItem of alerts) {
    const hostObj = cachedHosts.find((h) => h.id === alertItem.host_id);
    const hostName = hostObj ? hostObj.hostname : `#${alertItem.host_id}`;
    const tsText = alertItem.timestamp
      ? new Date(alertItem.timestamp).toISOString().replace("T", " ").slice(0, 19)
      : "--";

    const sevClass =
      alertItem.severity === "CRITICAL"
        ? "badge-critical"
        : alertItem.severity === "WARNING"
          ? "badge-warning"
          : "badge-info";

    const detailsBtn = createEl("button", {
      className: "siem-btn",
      text: "Pokaż log",
      attrs: { type: "button" },
    });
    detailsBtn.addEventListener("click", () => openRawLogModal(alertItem));

    const row = createEl("tr", {
      children: [
        createEl("td", { className: "siem-mono", text: tsText }),
        createEl("td", { text: hostName }),
        createEl("td", {
          children: [createEl("span", { className: ["siem-badge", sevClass], text: alertItem.severity })],
        }),
        createEl("td", { className: "siem-mono", text: alertItem.alert_type }),
        createEl("td", { className: "siem-mono", text: alertItem.source_ip }),
        createEl("td", { className: "siem-mono", text: alertItem.target_user }),
        createEl("td", { text: alertItem.message }),
        createEl("td", { children: [detailsBtn] }),
      ],
    });
    tbody.appendChild(row);
  }
}

async function loadAlerts() {
  const severity = document.querySelector("#filterSeverity")?.value || "";
  const hostId = document.querySelector("#filterHost")?.value || "";
  try {
    const alerts = await logsApi.getAlerts({ severity, host_id: hostId });
    renderAlertsTable(alerts);
  } catch (err) {
    showDashboardStatus(err.message, "error");
  }
}

async function refreshAllData() {
  showDashboardStatus("");
  try {
    cachedHosts = await hostsApi.getAll();
    renderHostsCards(cachedHosts);
    renderHostsAdminTable(cachedHosts);
    populateHostFilter(cachedHosts);
    await Promise.all([loadAlerts(), loadIocsAdmin()]);
  } catch (err) {
    showDashboardStatus(err.message, "error");
  }
}

function clearSensitiveDOM() {
  cachedHosts = [];
  clearContainer(document.querySelector("#hostsContainer"));
  clearContainer(document.querySelector("#alertsBody"));
  clearContainer(document.querySelector("#hostsListAdmin"));
  clearContainer(document.querySelector("#iocListAdmin"));

  const kpiHosts = document.querySelector("#kpiHostsCount");
  const kpiTotal = document.querySelector("#kpiAlertsTotal");
  const kpiCritical = document.querySelector("#kpiCriticalCount");
  if (kpiHosts) kpiHosts.textContent = "0";
  if (kpiTotal) kpiTotal.textContent = "0";
  if (kpiCritical) kpiCritical.textContent = "0";

  showDashboardStatus("");
  showConfigStatus("");
}

// =====================================================================
// INICJALIZACJA APLIKACJI
// =====================================================================

export function initApp() {
  initThemeToggle();

  const navTabs = document.querySelector("#siemNavTabs");
  const guestNotice = document.querySelector("#guestNotice");
  const hostForm = document.querySelector("#hostForm");
  const hostEditForm = document.querySelector("#hostEditForm");
  const hostEditDialog = document.querySelector("#hostEditDialog");
  const confirmDialog = document.querySelector("#confirmDeleteDialog");
  const iocForm = document.querySelector("#iocForm");

  document.querySelector("#guestLoginBtn")?.addEventListener("click", () => {
    document.querySelector("#loginBtn")?.click();
  });

  document.querySelector("#navDashboard")?.addEventListener("click", () => setActiveView("dashboard"));
  document.querySelector("#navConfig")?.addEventListener("click", () => setActiveView("config"));

  document.querySelector("#refreshHostsBtn")?.addEventListener("click", refreshAllData);
  document.querySelector("#refreshAlertsBtn")?.addEventListener("click", loadAlerts);
  document.querySelector("#filterSeverity")?.addEventListener("change", loadAlerts);
  document.querySelector("#filterHost")?.addEventListener("change", loadAlerts);

  document.querySelector("#closeRawLogBtn")?.addEventListener("click", () => {
    document.querySelector("#rawLogDialog")?.close();
  });

  // WZORZEC GOTOWY: Dodawanie maszyny
  hostForm?.addEventListener("submit", async (e) => {
    e.preventDefault();
    showConfigStatus("");

    const payload = {
      hostname: document.querySelector("#hostHostname")?.value.trim() || "",
      ip_address: document.querySelector("#hostIp")?.value.trim() || "",
      os_type: document.querySelector("#hostOsType")?.value || "WINDOWS",
      connection_mode: document.querySelector("#hostConnMode")?.value || "LOCAL",
      ssh_user: document.querySelector("#hostSshUser")?.value.trim() || null,
      ssh_port: Number(document.querySelector("#hostSshPort")?.value || 22),
      is_active: true,
    };

    try {
      await hostsApi.create(payload);
      hostForm.reset();
      document.querySelector("#hostSshPort").value = "22";
      showConfigStatus(`Dodano maszynę ${payload.hostname}.`, "success");
      await refreshAllData();
    } catch (err) {
      showConfigStatus(err.message, "error");
    }
  });

  // WZORZEC GOTOWY: Zapis edycji maszyny w oknie <dialog>
  hostEditForm?.addEventListener("submit", async (e) => {
    e.preventDefault();
    showConfigStatus("");

    const hostId = Number(document.querySelector("#editHostId")?.value);
    const payload = {
      hostname: document.querySelector("#editHostHostname")?.value.trim() || "",
      ip_address: document.querySelector("#editHostIp")?.value.trim() || "",
      os_type: document.querySelector("#editHostOsType")?.value || "WINDOWS",
      connection_mode: document.querySelector("#editHostConnMode")?.value || "LOCAL",
      ssh_user: document.querySelector("#editHostSshUser")?.value.trim() || null,
      ssh_port: Number(document.querySelector("#editHostSshPort")?.value || 22),
      is_active: Boolean(document.querySelector("#editHostActive")?.checked),
    };

    try {
      await hostsApi.update(hostId, payload);
      hostEditDialog?.close();
      showConfigStatus("Zaktualizowano dane maszyny.", "success");
      await refreshAllData();
    } catch (err) {
      showConfigStatus(err.message, "error");
    }
  });

  document.querySelector("#cancelHostEditBtn")?.addEventListener("click", () => {
    hostEditDialog?.close();
  });

  // Obsługa modalnego potwierdzenia usunięcia
  document.querySelector("#confirmDeleteYesBtn")?.addEventListener("click", async () => {
    confirmDialog?.close();
    if (typeof pendingDeleteAction === "function") {
      const action = pendingDeleteAction;
      pendingDeleteAction = null;
      try {
        await action();
      } catch (err) {
        showConfigStatus(err.message, "error");
      }
    }
  });

  document.querySelector("#confirmDeleteNoBtn")?.addEventListener("click", () => {
    pendingDeleteAction = null;
    confirmDialog?.close();
  });

  // GOTOWE: Obsługa formularza dodawania adresu IP do rejestru (#iocForm — wymaga implementacji iocsApi.create w Etapie 1)
  iocForm?.addEventListener("submit", async (e) => {
    e.preventDefault();
    showConfigStatus("");
    try {
      await iocsApi.create({
        ip_address: document.querySelector("#iocIp")?.value.trim() || "",
        status: document.querySelector("#iocStatus")?.value || "UNKNOWN",
        notes: document.querySelector("#iocNotes")?.value.trim() || null,
      });
      iocForm.reset();
      showConfigStatus("Dodano adres IP do rejestru.", "success");
      await loadIocsAdmin();
    } catch (err) {
      showConfigStatus(err.message, "error");
    }
  });

  // Subskrypcje sesji (muszą być zarejestrowane przed wywołaniem initAuth() w main.js!)
  onLoginSuccess((user) => {
    guestNotice?.classList.add("hidden");
    navTabs?.classList.remove("hidden");
    const navConfig = document.querySelector("#navConfig");
    if (user?.role === "ADMIN") {
      navConfig?.classList.remove("hidden");
    } else {
      navConfig?.classList.add("hidden");
    }
    setActiveView("dashboard");
    refreshAllData();
  });

  onLogoutSuccess(() => {
    navTabs?.classList.add("hidden");
    document.querySelector("#viewDashboard")?.classList.add("hidden");
    document.querySelector("#viewConfig")?.classList.add("hidden");
    guestNotice?.classList.remove("hidden");
    clearSensitiveDOM();
  });
}
