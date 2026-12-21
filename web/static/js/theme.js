// gozone theme bootstrap — runs synchronously in <head> before the body is
// painted, applying the persisted (or OS-preferred) colour theme to <html> so
// there is no flash of the default (light) theme on navigation (FOUC). When no
// theme is stored, live OS colour-scheme changes are applied without a reload.
// Kept in a separate 'self' file (not inline) so the Content-Security-Policy
// script-src 'self' is respected. The full UI (sidebar state, toggle icon) is
// wired up later by app.js, which runs at the end of <body> and needs the body
// DOM.
(function() {
    var stored = null;
    try {
        stored = localStorage.getItem('gozone-theme');
    } catch (e) {
        // localStorage can be unavailable (private mode / blocked cookies);
        // fall back to the system preference rather than throwing in the
        // critical <head> path.
    }

    var systemQuery = null;
    if (!stored && typeof window.matchMedia === 'function') {
        systemQuery = window.matchMedia('(prefers-color-scheme: dark)');
    }

    var theme = stored || (systemQuery && systemQuery.matches ? 'dark' : 'light');
    document.documentElement.setAttribute('data-theme', theme);

    if (systemQuery) {
        var onSystemThemeChange = function() {
            // A manual toggle after page load stores an explicit choice;
            // once one exists it wins over OS changes for this page too.
            var current = null;
            try {
                current = localStorage.getItem('gozone-theme');
            } catch (err) {
                /* storage blocked: keep following the OS preference */
            }
            if (current) return;
            document.documentElement.setAttribute('data-theme', systemQuery.matches ? 'dark' : 'light');
            // Keep the sidebar toggle's sun/moon icon in sync. updateThemeIcon
            // lives in app.js (loaded at the end of <body>), so it only exists
            // by the time this listener can fire — the guard also covers a
            // firing during the critical <head> path if that ever changes.
            if (typeof updateThemeIcon === 'function') updateThemeIcon();
        };
        if (typeof systemQuery.addEventListener === 'function') {
            systemQuery.addEventListener('change', onSystemThemeChange);
        } else if (typeof systemQuery.addListener === 'function') {
            // Legacy MediaQueryList API (Safari < 14, older Chromium).
            systemQuery.addListener(onSystemThemeChange);
        }
    }
})();
