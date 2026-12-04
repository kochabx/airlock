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

// askTOTP asks for the reviewer's TOTP at the moment of a decision. submit
// runs with the code; a wrong code keeps the dialog open for another try,
// any other error closes it and is rethrown. It resolves with submit's
// result (true for an empty response), or null when the reviewer cancels.
let dialogOTP;
export function askTOTP(title, description, submit, action = "批准") {
  const dialog = $("totp-dialog");
  const form = $("totp-form");
  const error = $("totp-error");
  const button = $("totp-submit");
  dialogOTP ??= createOTP("totp-boxes", { onComplete: () => form.requestSubmit() });
  $("totp-title").textContent = title;
  $("totp-description").textContent = description;
  $("totp-description").hidden = !description;
  button.textContent = action;
  error.hidden = true;
  dialogOTP.clear();
  dialogOTP.setDisabled(false);
  button.disabled = false;

  return new Promise((resolve, reject) => {
    let busy = false;
    const fail = (message) => {
      error.textContent = message;
      error.hidden = false;
      const group = $("totp-boxes");
      group.classList.remove("shake");
      void group.offsetWidth; // restart the animation
      group.classList.add("shake");
      dialogOTP.clear();
      dialogOTP.focus();
    };
    const finish = (value, err) => {
      form.removeEventListener("submit", onSubmit);
      $("totp-cancel").removeEventListener("click", onCancel);
      dialog.removeEventListener("cancel", onCancel);
      dialog.close();
      if (err) reject(err); else resolve(value);
    };
    async function onSubmit(e) {
      e.preventDefault();
      if (busy) return;
      const code = dialogOTP.value();
      if (!/^[0-9]{6}$/.test(code)) { fail("请输入 6 位数字验证码"); return; }
      busy = true;
      button.disabled = true;
      dialogOTP.setDisabled(true);
      try {
        finish((await submit(code)) ?? true); // an empty 204 still means done
      } catch (err) {
        busy = false;
        button.disabled = false;
        dialogOTP.setDisabled(false);
        if (err?.code === "totp_invalid") fail(err.message);
        else finish(null, err);
      }
    }
    function onCancel(e) {
      e.preventDefault();
      if (!busy) finish(null);
    }
    form.addEventListener("submit", onSubmit);
    $("totp-cancel").addEventListener("click", onCancel);
    dialog.addEventListener("cancel", onCancel);
    dialog.showModal();
    dialogOTP.focus();
  });
}
