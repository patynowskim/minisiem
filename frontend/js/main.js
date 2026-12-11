/**
 * Główny punkt wejścia aplikacji frontendu miniSIEM (js/main.js).
 *
 * Wzorzec architektoniczny z Wykładów 02–03 (Separation of Concerns):
 * - Plik `main.js` pełni rolę deklaratywnego punktu startowego (bootstrap)
 *   i nie zawiera logiki biznesowej ani bezpośredniej manipulacji DOM.
 * - Skrypt jest ładowany w `<head>` pliku `index.html` z atrybutem `type="module"`
 *   (domyślnie odroczonym jak `defer`), więc wykonuje się po sparsowaniu drzewa DOM.
 */

import { initApp } from "./app.js";
import { initAuth } from "./auth.js";

// 1. Rejestracja widoków, formularzy oraz callbacków onLoginSuccess / onLogoutSuccess
initApp();

// 2. Uruchomienie modułu uwierzytelniania i weryfikacja aktywnej sesji HttpOnly (F5)
initAuth();
