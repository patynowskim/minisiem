/**
 * Funkcje pomocnicze do bezpiecznego budowania drzewa DOM (js/dom.js).
 *
 * Bezpieczeństwo (Wykład 02 & Wykład 08 — OWASP A05:2025 Cross-Site Scripting):
 * - Funkcja `createEl` wstawia treść wyłącznie przez właściwość `textContent`
 *   (nigdy `innerHTML`), dzięki czemu znaki `<`, `>`, `&`, `"` pochodzące z logów
 *   systemowych są traktowane przez przeglądarkę jako czysty tekst, a nie kod HTML/JS.
 */

/**
 * Tworzy element DOM z zadanymi klasami, tekstem, atrybutami i dziećmi.
 *
 * @param {string} tagName - Nazwa znacznika HTML (np. "tr", "td", "button", "span")
 * @param {Object} [options]
 * @param {string|string[]} [options.className] - Klasa lub tablica klas CSS
 * @param {string|number} [options.text] - Tekst wstawiany bezpiecznie przez textContent
 * @param {Object<string, string>} [options.attrs] - Mapa atrybutów HTML (np. { type: "button" })
 * @param {Object<string, string>} [options.dataset] - Pola data-* elementu
 * @param {Array<Node|null|undefined>} [options.children] - Węzły potomne
 * @returns {HTMLElement}
 */
export function createEl(tagName, options = {}) {
  const el = document.createElement(tagName);

  if (options.className) {
    const classes = Array.isArray(options.className)
      ? options.className.filter((cls) => cls && cls.trim().length > 0)
      : String(options.className).split(/\s+/).filter((cls) => cls.length > 0);
    if (classes.length > 0) {
      el.classList.add(...classes);
    }
  }

  if (options.text !== undefined && options.text !== null) {
    el.textContent = String(options.text);
  }

  if (options.attrs) {
    for (const [key, value] of Object.entries(options.attrs)) {
      if (value !== undefined && value !== null) {
        el.setAttribute(key, String(value));
      }
    }
  }

  if (options.dataset) {
    for (const [key, value] of Object.entries(options.dataset)) {
      if (value !== undefined && value !== null) {
        el.dataset[key] = String(value);
      }
    }
  }

  if (Array.isArray(options.children)) {
    for (const child of options.children) {
      if (child instanceof Node) {
        el.appendChild(child);
      }
    }
  }

  return el;
}

/**
 * Bezpiecznie usuwa wszystkie węzły potomne z kontenera DOM.
 * @param {HTMLElement|null} container
 */
export function clearContainer(container) {
  if (container) {
    container.replaceChildren();
  }
}
