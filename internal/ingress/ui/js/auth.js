import { openPendingPlan, pendingPlanKey } from "./approvals.js";
import { api } from "./api.js";
import { $, avatar, store } from "./core.js";
import { refreshGateway } from "./gateway.js";
import { showTab, syncNavLabels } from "./nav.js";
import { createOTP } from "./otp.js";

// auth.js: the signed-in session and the sign-in screens (setup, password,
// TOTP enrollment and verification) plus the avatar menu.

export function hasCredentials(role) {
  return Boolean(sso && (role !== "admin" || sso.roles?.includes("admin")));
}

// sso is null (unknown), false (not configured or signed out) or the
// signed-in {subject, roles}.
export let sso = null;

// The sign-in TOTP submits itself once six digits are in.
function submitTOTP() {
  if (!$("auth-totp").querySelector("button[type=submit]")?.disabled) $("auth-totp").requestSubmit();
}
const authOTP = createOTP("auth-totp-boxes", { onComplete: submitTOTP, onEnter: submitTOTP });

export function authError(error) {
  $("auth").hidden = false;
  $("auth-error").textContent = error.message;
  $("auth-error").hidden = false;
  if (!$("auth-totp").hidden) {
    // A rejected code is spent; start over with empty boxes.
    authOTP.clear();
    const group = $("auth-totp-boxes");
    group.classList.remove("shake");
    void group.offsetWidth;
    group.classList.add("shake");
    authOTP.focus();
  }
}

export async function refreshSSO() {
  const me = await api(null, "GET", "/ui/auth/me").catch(error => {
    if (error.status === 401) return null;
    throw error;
  });
  sso = me?.stage === "active" ? me : null;
  $("me").hidden = !sso;
  document.querySelector('[data-tab="users"]').hidden = !sso?.roles?.includes("admin");
  syncNavLabels();
  if (sso) {
    const av = avatar(me.subject);
    $("me-avatar").className = av.className;
    $("me-avatar").textContent = av.textContent;
    $("me-name").textContent = me.subject;
    $("me-roles").textContent = (me.roles || []).join(" · ");
    $("enroll-qr").removeAttribute("src");
    $("enroll-secret").textContent = "";
    $("auth").hidden = true;
    return;
  }
  const methods = me?.next ? null : await api(null, "GET", "/ui/auth/methods");
  const step = me?.next || (methods.setup ? "setup" : "login");
  const screens = {
    setup: ["setup", "初始化管理员"],
    login: ["login", "登录"],
    change_password: ["change", "设置新密码"],
    enroll_totp: ["enroll", "绑定验证器"],
    totp: ["totp", "两步验证"]
  };
  const [panel, title] = screens[step];
  for (const [id] of Object.values(screens)) $("auth-" + id).hidden = id !== panel;
  $("auth-title").textContent = title;
  $("auth-restart").hidden = !me?.next;
  $("auth-sso").hidden = !methods?.sso;
  $("auth").hidden = false;
  if (panel === "totp" || step === "enroll_totp") {
    authOTP.clear();
    setTimeout(() => authOTP.focus());
  }
  if (step === "enroll_totp") {
    $("auth-totp").hidden = false;
    const offer = await api(null, "POST", "/ui/auth/totp/enroll");
    $("enroll-qr").src = offer.qr;
    $("enroll-secret").textContent = offer.secret;
    $("enroll-account").textContent = offer.account;
  }
}

export function bindAuth() {
  function submit(id, endpoint, body) {
    $(id).addEventListener("submit", async event => {
      event.preventDefault();
      const button = event.submitter;
      if (button) button.disabled = true;
      $("auth-error").hidden = true;
      try {
        await api(null, "POST", "/ui/auth/" + endpoint, body());
        event.target.reset();
        await refreshSSO();
        if (sso) {
          refreshGateway();
          if (store.getItem(pendingPlanKey)) await openPendingPlan();
          else showTab("approvals", true);
        }
      } catch (error) {
        authError(error);
      } finally {
        if (button) button.disabled = false;
      }
    });
  }
  function password(id, confirmation) {
    const value = $(id).value;
    if (value !== $(confirmation).value) throw new Error("两次密码不一致");
    return value;
  }
  submit("auth-setup", "setup", () => ({
    token: $("setup-token").value.trim(),
    username: $("setup-user").value.trim(),
    password: password("setup-password", "setup-confirm")
  }));
  submit("auth-login", "password", () => ({
    username: $("login-user").value.trim(),
    password: $("login-password").value
  }));
  submit("auth-change", "password/change", () => ({
    password: password("change-password", "change-confirm")
  }));
  submit("auth-totp", "totp", () => ({ code: authOTP.value() }));
  const logout = async () => {
    try {
      await api(null, "POST", "/ui/auth/logout");
      location.reload();
    } catch (error) {
      if (error.status === 401) location.reload();
      else authError(error);
    }
  };
  $("logout").addEventListener("click", logout);
  // Avatar menu: my account and sign out.
  const menu = $("me-menu"), toggle = $("me-toggle");
  const setMenu = open => { menu.hidden = !open; toggle.setAttribute("aria-expanded", String(open)); };
  toggle.addEventListener("click", event => { event.stopPropagation(); setMenu(menu.hidden); });
  document.addEventListener("click", event => { if (!menu.hidden && !menu.contains(event.target)) setMenu(false); });
  document.addEventListener("keydown", event => { if (event.key === "Escape" && !menu.hidden) { setMenu(false); toggle.focus(); } });
  $("me-account").addEventListener("click", () => { setMenu(false); showTab("account", true); });
  for (const b of document.querySelectorAll(".config-switch button")) {
    b.addEventListener("click", () => showTab(b.dataset.sub, b.dataset.sub === "config"));
  }
  for (const toggle of document.querySelectorAll(".pw-toggle")) {
    toggle.addEventListener("click", () => {
      const input = toggle.parentElement.querySelector("input");
      const show = input.type === "password";
      input.type = show ? "text" : "password";
      toggle.classList.toggle("on", show);
      toggle.setAttribute("aria-label", show ? "隐藏密码" : "显示密码");
      input.focus();
    });
  }
  $("auth-restart").addEventListener("click", logout);
}
