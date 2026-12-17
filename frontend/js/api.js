/**
 * Centralny klient HTTP REST API (js/api.js).
 *
 * Gotowe w starterze:
 * - Wrapper `request()` (token JWT w pamięci RAM modułu + obsługa ciasteczka `HttpOnly`
 *   przez `credentials: "include"` oraz globalny callback `onUnauthorized`).
 * - Obiekt `authApi` (100% kompatybilny z `js/auth.js` z Lab 03).
 * - Wzorcowy obiekt `hostsApi` (pełny CRUD `/api/hosts`).
 *
 * Zadania do samodzielnej implementacji:
 * - Etap 1: Uzupełnij metody `getAll`, `create`, `update`, `remove` w obiekcie `iocsApi`.
 * - Etap 2–5: Uzupełnij metody `getTelemetry`, `fetchHostLogs`, `getAlerts` w obiekcie `logsApi`.
 */

// Dopasowanie hosta (127.0.0.1 vs localhost) do paska adresu przeglądarki gwarantuje,
// że ciasteczko sesyjne HttpOnly (SameSite=Lax) działa poprawnie również po odświeżeniu F5.
const API_HOST =
  typeof window !== "undefined" && window.location.hostname === "localhost"
    ? "localhost"
    : "127.0.0.1";
const API_BASE = `http://${API_HOST}:8000/api`;

let authToken = null;
let onUnauthorizedCallback = null;

export function setToken(token) {
  authToken = token;
}

export function getToken() {
  return authToken;
}

export function clearToken() {
  authToken = null;
}

export function onUnauthorized(callback) {
  onUnauthorizedCallback = callback;
}

/**
 * Bazowy wrapper dla zapytań Fetch API z obsługą sesji i błędów sieciowych.
 */
async function request(endpoint, options = {}) {
  const url = `${API_BASE}${endpoint}`;
  const headers = { ...(options.headers || {}) };

  if (authToken) {
    headers["Authorization"] = `Bearer ${authToken}`;
  }

  if (
    options.body &&
    !(options.body instanceof FormData) &&
    !(options.body instanceof URLSearchParams)
  ) {
    headers["Content-Type"] = "application/json";
  }

  let response;
  try {
    response = await fetch(url, {
      ...options,
      headers,
      credentials: "include",
    });
  } catch {
    throw new Error(
      "Brak łączności z serwerem API (sprawdź, czy backend działa pod adresem http://127.0.0.1:8000)."
    );
  }

  if (response.status === 401 && endpoint !== "/auth/login") {
    clearToken();
    if (typeof onUnauthorizedCallback === "function") {
      onUnauthorizedCallback();
    }
  }

  return response;
}

/**
 * Pomocnicze odczytanie komunikatu błędu z odpowiedzi JSON FastAPI (400 / 401 / 404 / 422 / 501 / 502).
 */
async function extractErrorMessage(res, fallbackMessage) {
  let data = {};
  try {
    data = await res.json();
  } catch {
    data = {};
  }
  if (typeof data.detail === "string") {
    return data.detail;
  }
  if (Array.isArray(data.detail) && data.detail.length > 0) {
    return data.detail.map((item) => item.msg).join("; ");
  }
  return fallbackMessage;
}

/**
 * GOTOWE: Klient uwierzytelniania (/api/auth) — zgodny z auth.js z Lab 03.
 */
export const authApi = {
  async register(username, password) {
    const res = await request("/auth/register", {
      method: "POST",
      body: JSON.stringify({ username, password }),
    });
    if (!res.ok) {
      throw new Error(await extractErrorMessage(res, "Błąd podczas rejestracji użytkownika."));
    }
    return await res.json();
  },

  async login(username, password) {
    const params = new URLSearchParams();
    params.append("username", username);
    params.append("password", password);

    const res = await request("/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: params,
    });
    if (!res.ok) {
      throw new Error(await extractErrorMessage(res, "Niepoprawny login lub hasło."));
    }
    return await res.json();
  },

  async logout() {
    try {
      await request("/auth/logout", { method: "POST" });
    } catch {
      // Ignorujemy błąd sieciowy podczas wylogowania
    }
    clearToken();
  },

  async getMe() {
    const res = await request("/auth/me");
    if (!res.ok) {
      return null;
    }
    try {
      return await res.json();
    } catch {
      return null;
    }
  },
};

/**
 * WZORZEC GOTOWY: Klient zarządzania maszynami (/api/hosts).
 */
export const hostsApi = {
  async getAll() {
    const res = await request("/hosts");
    if (!res.ok) {
      throw new Error(await extractErrorMessage(res, "Nie udało się pobrać listy maszyn."));
    }
    return await res.json();
  },

  async create(hostData) {
    const res = await request("/hosts", {
      method: "POST",
      body: JSON.stringify(hostData),
    });
    if (!res.ok) {
      throw new Error(await extractErrorMessage(res, "Nie udało się dodać maszyny."));
    }
    return await res.json();
  },

  async update(hostId, hostData) {
    const res = await request("/hosts/" + encodeURIComponent(hostId), {
      method: "PUT",
      body: JSON.stringify(hostData),
    });
    if (!res.ok) {
      throw new Error(await extractErrorMessage(res, "Nie udało się zaktualizować maszyny."));
    }
    return await res.json();
  },

  async remove(hostId) {
    const res = await request("/hosts/" + encodeURIComponent(hostId), {
      method: "DELETE",
    });
    if (!res.ok) {
      throw new Error(await extractErrorMessage(res, "Nie udało się usunąć maszyny."));
    }
    return true;
  },
};

/**
 * TODO (Etap 1): Klient rejestru reputacji adresów IP (/api/iocs).
 * Wzoruj się na obiekcie `hostsApi` powyżej.
 */
export const iocsApi = {
  async getAll() {
    const res = await request("/iocs");
    if (!res.ok) {
      throw new Error(await extractErrorMessage(res, "Nie udało się pobrać rejestru adresów IP."));
    }
    return await res.json();
  },

  async create(iocData) {
    const res = await request("/iocs", {
      method: "POST",
      body: JSON.stringify(iocData),
    });
    if (!res.ok) {
      throw new Error(await extractErrorMessage(res, "Nie udało się dodać adresu IP do rejestru."));
    }
    return await res.json();
  },

  async update(iocId, iocData) {
    const res = await request("/iocs/" + encodeURIComponent(iocId), {
      method: "PUT",
      body: JSON.stringify(iocData),
    });
    if (!res.ok) {
      throw new Error(await extractErrorMessage(res, "Nie udało się zaktualizować wpisu IP."));
    }
    return await res.json();
  },

  async remove(iocId) {
    const res = await request("/iocs/" + encodeURIComponent(iocId), {
      method: "DELETE",
    });
    if (!res.ok) {
      throw new Error(await extractErrorMessage(res, "Nie udało się usunąć wpisu IP."));
    }
    return true;
  },
};

/**
 * TODO (Etapy 2–5): Klient telemetrii, potoku ETL logów oraz odczytu alertów.
 */
export const logsApi = {
  async getTelemetry(hostId) {
    const res = await request("/hosts/" + encodeURIComponent(hostId) + "/telemetry");
    if (!res.ok) {
      throw new Error(await extractErrorMessage(res, "Nie udało się pobrać telemetrii maszyny."));
    }
    return await res.json();
  },

  async fetchHostLogs(hostId) {
    const res = await request("/hosts/" + encodeURIComponent(hostId) + "/logs", {
      method: "POST",
    });
    if (!res.ok) {
      throw new Error(await extractErrorMessage(res, "Nie udało się pobrać i przeanalizować logów."));
    }
    return await res.json();
  },

  async getAlerts(filters = {}) {
    const params = new URLSearchParams();
    if (filters.severity) {
      params.append("severity", filters.severity);
    }
    if (filters.host_id) {
      params.append("host_id", String(filters.host_id));
    }
    const query = params.toString();
    const res = await request("/alerts" + (query ? `?${query}` : ""));
    if (!res.ok) {
      throw new Error(await extractErrorMessage(res, "Nie udało się pobrać listy alertów."));
    }
    return await res.json();
  },
};
