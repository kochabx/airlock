import { el } from "./core.js";

// Dropdowns. Native <select> popups cannot be styled, so each select is
// paired with a button and a listbox; the hidden select stays the source
// of truth (value, change events, form semantics).
export const svgNS = "http://www.w3.org/2000/svg";

export function icon(path) {
  const svg = document.createElementNS(svgNS, "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("aria-hidden", "true");
  const p = document.createElementNS(svgNS, "path");
  p.setAttribute("d", path);
  svg.append(p);
  return svg;
}

export const dropdowns = [];
export let openDropdown = null;

export function closeDropdown() {
  if (!openDropdown) return;
  openDropdown.menu.hidden = true;
  openDropdown.trigger.setAttribute("aria-expanded", "false");
  openDropdown.wrap.classList.remove("open");
  openDropdown = null;
}

export function enhanceSelect(select) {
  const wrap = el("div", null, "select");
  const trigger = el("button", null, "select-trigger");
  trigger.type = "button";
  trigger.setAttribute("aria-haspopup", "listbox");
  trigger.setAttribute("aria-expanded", "false");
  const label = select.getAttribute("aria-label") || (select.closest("label") ? select.closest("label").firstChild.textContent.trim() : "");
  if (label) trigger.setAttribute("aria-label", label);
  const current = el("span", "", "select-value");
  trigger.append(current, icon("m6 9 6 6 6-6"));
  const menu = el("div", null, "select-menu");
  menu.setAttribute("role", "listbox");
  menu.hidden = true;
  const items = [...select.options].map((option) => {
    const item = el("button", null, "select-item");
    item.type = "button";
    item.setAttribute("role", "option");
    item.dataset.value = option.value;
    item.append(el("span", option.textContent), icon("m5 12 5 5 9-10"));
    item.addEventListener("click", () => {
      closeDropdown();
      trigger.focus();
      if (select.value === option.value) return;
      select.value = option.value;
      sync();
      select.dispatchEvent(new Event("change", { bubbles: true }));
    });
    menu.append(item);
    return item;
  });
  function sync() {
    const chosen = select.options[select.selectedIndex];
    current.textContent = chosen ? chosen.textContent : "";
    for (const item of items) item.setAttribute("aria-selected", String(item.dataset.value === select.value));
  }
  const self = { wrap, trigger, menu, sync };
  function open() {
    closeDropdown();
    menu.hidden = false;
    wrap.classList.add("open");
    trigger.setAttribute("aria-expanded", "true");
    openDropdown = self;
    (items.find((i) => i.dataset.value === select.value) || items[0]).focus();
  }
  trigger.addEventListener("click", () => (openDropdown === self ? closeDropdown() : open()));
  trigger.addEventListener("keydown", (e) => {
    if (e.key === "ArrowDown" || e.key === "ArrowUp") { e.preventDefault(); open(); }
  });
  menu.addEventListener("keydown", (e) => {
    const i = items.indexOf(document.activeElement);
    if (e.key === "ArrowDown") { e.preventDefault(); items[Math.min(i + 1, items.length - 1)].focus(); }
    else if (e.key === "ArrowUp") { e.preventDefault(); items[Math.max(i - 1, 0)].focus(); }
    else if (e.key === "Home") { e.preventDefault(); items[0].focus(); }
    else if (e.key === "End") { e.preventDefault(); items[items.length - 1].focus(); }
    else if (e.key === "Escape" || e.key === "Tab") { closeDropdown(); trigger.focus(); if (e.key === "Escape") e.preventDefault(); }
  });
  select.addEventListener("change", sync);
  select.classList.add("native-select");
  select.tabIndex = -1;
  select.setAttribute("aria-hidden", "true");
  wrap.append(trigger, menu);
  select.after(wrap);
  sync();
  dropdowns.push(self);
}

// syncSelects refreshes the dropdowns after code sets a select's value.
export function syncSelects() {
  for (const d of dropdowns) d.sync();
}

document.addEventListener("click", (e) => {
  if (openDropdown && !openDropdown.wrap.contains(e.target)) closeDropdown();
});


// fillSelect replaces a select's options and rebuilds its dropdown.
export function fillSelect(select, items) {
  const previous = select.value;
  select.replaceChildren(...items.map(([value, label]) => {
    const o = el("option", label);
    o.value = value;
    return o;
  }));
  if (items.some(([value]) => value === previous)) select.value = previous;
  const wrap = select.nextElementSibling;
  if (wrap && wrap.classList.contains("select")) {
    wrap.remove();
    dropdowns.splice(dropdowns.findIndex((d) => d.wrap === wrap), 1);
  }
  enhanceSelect(select);
}

// choices renders values as toggle chips; checked ones are kept.
export function choices(box, values, name) {
  const keep = new Set([...box.querySelectorAll("input:checked")].map((i) => i.value));
  box.replaceChildren();
  for (const v of values) {
    const input = el("input");
    input.type = "checkbox";
    input.name = name;
    input.value = v;
    input.checked = keep.has(v) || values.length === 1;
    const chip = el("label", null, "choice");
    chip.append(input, el("span", v));
    box.append(chip);
  }
}


export function checked(box) {
  return [...box.querySelectorAll("input:checked")].map((i) => i.value);
}
