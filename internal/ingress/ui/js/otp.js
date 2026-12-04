import { $ } from "./core.js";

// createOTP wires a group of six one-digit inputs (the element with id
// group): typing advances, Backspace steps back, arrows move, and pasting a
// whole code fills from the focused box. onComplete runs when the sixth digit
// lands; onEnter when Enter is pressed on a full code.
export function createOTP(group, { onComplete = () => {}, onEnter = () => {} } = {}) {
  const boxes = [...$(group).querySelectorAll("input")];
  const value = () => boxes.map((b) => b.value).join("");
  const set = (box, digit) => { box.value = digit; box.classList.toggle("filled", digit !== ""); };

  function fill(from, digits) {
    let i = from;
    for (const d of digits) {
      if (i >= boxes.length) break;
      set(boxes[i++], d);
    }
    boxes[Math.min(i, boxes.length - 1)].focus();
    if (value().length === boxes.length) onComplete();
  }

  boxes.forEach((box, i) => {
    box.addEventListener("input", () => {
      const digits = box.value.replace(/\D/g, "");
      set(box, "");
      if (digits) fill(i, digits);
    });
    box.addEventListener("keydown", (e) => {
      if (e.key === "Backspace" && !box.value && i > 0) { set(boxes[i - 1], ""); boxes[i - 1].focus(); e.preventDefault(); }
      else if (e.key === "ArrowLeft" && i > 0) boxes[i - 1].focus();
      else if (e.key === "ArrowRight" && i < boxes.length - 1) boxes[i + 1].focus();
      else if (e.key === "Enter" && value().length === boxes.length) onEnter();
    });
    box.addEventListener("paste", (e) => {
      const digits = (e.clipboardData.getData("text") || "").replace(/\D/g, "");
      if (!digits) return;
      e.preventDefault();
      fill(i, digits);
    });
    box.addEventListener("focus", () => box.select());
  });

  return {
    boxes,
    value,
    clear() { for (const b of boxes) set(b, ""); },
    focus() { boxes[0].focus(); },
    setDisabled(disabled) { for (const b of boxes) b.disabled = disabled; },
  };
}
