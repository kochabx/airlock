import { useEffect, useRef, useState } from "react";
import { clearCache, post } from "../lib/api.ts";
import { go } from "../lib/tabs.ts";
import { useFeedback } from "./feedback.tsx";
import { Avatar, Icon, icons } from "./ui.tsx";

export function UserMenu({ subject, roles }: { subject: string; roles: string[] }) {
  const [open, setOpen] = useState(false);
  const { guard } = useFeedback();
  const wrap = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const close = (e: MouseEvent) => {
      if (!wrap.current?.contains(e.target as Node)) setOpen(false);
    };
    const esc = (e: KeyboardEvent) => {
      if (e.key === "Escape") setOpen(false);
    };
    document.addEventListener("click", close);
    document.addEventListener("keydown", esc);
    return () => {
      document.removeEventListener("click", close);
      document.removeEventListener("keydown", esc);
    };
  }, [open]);
  const logout = () =>
    guard(async () => {
      await post("/ui/auth/logout").catch(() => undefined);
      clearCache();
      location.reload();
    });
  return (
    <div id="me" ref={wrap}>
      <button type="button" className="user-chip" aria-haspopup="menu" aria-expanded={open} title={roles.join(" · ")} onClick={() => setOpen(!open)}>
        <Avatar name={subject} />
        <span className="user-text">
          <b>{subject}</b>
        </span>
        <Icon d={icons.chevronDown} className="chev" />
      </button>
      {open && (
        <div className="me-menu" role="menu">
          <button
            type="button"
            role="menuitem"
            onClick={() => {
              setOpen(false);
              go("account");
            }}
          >
            <svg viewBox="0 0 24 24" aria-hidden="true">
              <circle cx="12" cy="8" r="4" />
              <path d="M4 21c1.5-4 4.5-6 8-6s6.5 2 8 6" />
            </svg>
            我的账号
          </button>
          <hr className="me-sep" />
          <button type="button" role="menuitem" className="me-danger" onClick={() => void logout()}>
            <svg viewBox="0 0 24 24" aria-hidden="true">
              <path d="M15 4h3a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2h-3M10 16l-4-4 4-4M6 12h10" />
            </svg>
            退出登录
          </button>
        </div>
      )}
    </div>
  );
}
