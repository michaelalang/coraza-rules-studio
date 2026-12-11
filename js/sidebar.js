const KEY = "rule-studio-sidebar";
const MIN = 200;
const MAX = 560;

function pageOf(sidebar) {
  return sidebar.closest(".pf-v6-c-page") || sidebar.parentElement;
}

function applyWidth(page, handle, px) {
  const width = Math.round(Math.min(MAX, Math.max(MIN, px)));
  page.style.setProperty("--pf-v6-c-page__sidebar--Width", `${width}px`);
  handle.setAttribute("aria-valuenow", String(width));
  return width;
}

export function installSidebarResize(root) {
  const scope = root || document;
  const handle = scope.getElementById("sidebar-resize");
  const sidebar = scope.getElementById("sidebar");
  if (!handle || !sidebar || handle.dataset.ready) return;
  handle.dataset.ready = "true";
  const page = pageOf(sidebar);
  try {
    const stored = Number(localStorage.getItem(KEY));
    if (stored) applyWidth(page, handle, stored);
  } catch {
    /* private mode */
  }
  handle.addEventListener("pointerdown", (event) => {
    if (event.button !== 0) return;
    if (window.matchMedia("(max-width: 74.99rem)").matches) return;
    event.preventDefault();
    const startX = event.clientX;
    const start = sidebar.getBoundingClientRect().width;
    handle.classList.add("is-dragging");
    page.classList.add("is-resizing-sidebar");
    const move = (ev) => applyWidth(page, handle, start + ev.clientX - startX);
    const stop = (ev) => {
      if (ev.pointerId !== event.pointerId) return;
      handle.classList.remove("is-dragging");
      page.classList.remove("is-resizing-sidebar");
      handle.removeEventListener("pointermove", move);
      handle.removeEventListener("pointerup", stop);
      handle.removeEventListener("pointercancel", stop);
      try { localStorage.setItem(KEY, handle.getAttribute("aria-valuenow") || ""); } catch { /* private mode */ }
    };
    handle.setPointerCapture(event.pointerId);
    handle.addEventListener("pointermove", move);
    handle.addEventListener("pointerup", stop);
    handle.addEventListener("pointercancel", stop);
  });
  handle.addEventListener("keydown", (event) => {
    if (event.key !== "ArrowLeft" && event.key !== "ArrowRight" && event.key !== "Home" && event.key !== "End") return;
    if (window.matchMedia("(max-width: 74.99rem)").matches) return;
    event.preventDefault();
    const current = sidebar.getBoundingClientRect().width;
    const next = event.key === "Home" ? MIN : event.key === "End" ? MAX : current + (event.key === "ArrowRight" ? 16 : -16);
    const width = applyWidth(page, handle, next);
    try { localStorage.setItem(KEY, String(width)); } catch { /* private mode */ }
  });
}
