// Hides leftover ad containers using generic cosmetic selectors from the
// bundled filter lists (network blocking leaves empty frames behind).
// The service worker checks settings/allowlist and inserts rules/cosmetic.css.
(() => {
  "use strict";
  // YouTube handled entirely by src/content/youtube-bundle.js — running
  // 13k generic selectors against YT's DOM was adding seconds to page load.
  if (/(?:^|\.)youtube(?:-nocookie)?\.com$/.test(location.hostname)) return;
  const api = typeof browser !== "undefined" ? browser : chrome;
  // Orphaned-script safety: sendMessage throws after an extension reload.
  try {
    api.runtime.sendMessage({ type: "apply-cosmetics" }, () => void api.runtime.lastError);
  } catch {}
})();
