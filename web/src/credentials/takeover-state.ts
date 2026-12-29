import { loginSessionFailure, type BrowserSession } from "./login-browser";

export const REMOTE_KEYS: Array<[string, string]> = [
  ["Tab", "Tab · 切换输入框"],
  ["Backspace", "退格"],
  ["Enter", "回车"],
  ["Escape", "Esc · 关闭弹层"],
  ["ControlOrMeta+A", "全选"],
  ["Delete", "Delete · 删除"],
  ["Home", "Home · 行首"],
  ["End", "End · 行尾"],
  ["ArrowLeft", "← 向左"],
  ["ArrowRight", "→ 向右"],
  ["ArrowUp", "↑ 向上"],
  ["ArrowDown", "↓ 向下"],
  ["PageUp", "Page Up · 上翻页"],
  ["PageDown", "Page Down · 下翻页"],
];
export const KEYBOARD_KEYS = new Set(REMOTE_KEYS.map(([key]) => key));
export const clamp = (value: number, lo: number, hi: number) =>
  Math.max(lo, Math.min(hi, value));
export const END = {
  done: {
    title: "已交还 AI",
    text: "浏览器控制权已归还，登录状态待验证。请以当前页面的验证为准。",
  },
  no_account: {
    title: "已跳过此站点登录",
    text: "此站点将继续匿名验证，其它站点照常登录；有账号后，可在项目页允许重试登录。",
  },
  lost: {
    title: "本次接管已失效",
    text: "当前链接已失去浏览器操作权，请返回项目查看最新状态。",
  },
  recovery: {
    title: "浏览器需要恢复",
    text: "本次接管无法继续，操作结果尚未确认。请返回项目恢复浏览器；尚未结束的登录请求可在此取消。",
  },
  unconfirmed: {
    title: "交还结果待确认",
    text: "尚未确认浏览器控制权已交还，后续输入已停止。正在核对请求状态，也可取消本次登录后返回项目。",
  },
  dismissed: {
    title: "已取消本次登录",
    text: "本次登录请求已取消，需要时仍可申请登录。请返回项目查看后续工作。",
  },
} as const;
export type EndKind = keyof typeof END;

export function sessionEnd(session?: BrowserSession): EndKind | "" {
  if (session?.takeover_status === "handed_back") return "done";
  if (session?.takeover_status === "expired") return "lost";
  if (session?.takeover_status === "cancelled") {
    if (session.takeover_reason === "operator_no_account") return "no_account";
    if (session.takeover_reason === "operator_cancelled") return "dismissed";
    return loginSessionFailure(session) || "lost";
  }
  if (session?.handback_pending) return "unconfirmed";
  const failure = session && loginSessionFailure(session);
  if (failure) return failure;
  return "";
}

export function remotePoint(
  element: HTMLImageElement,
  clientX: number,
  clientY: number,
) {
  const rect = element.getBoundingClientRect();
  return {
    x: clamp(
      ((clientX - rect.left) * element.naturalWidth) / rect.width,
      0,
      element.naturalWidth - 1,
    ),
    y: clamp(
      ((clientY - rect.top) * element.naturalHeight) / rect.height,
      0,
      element.naturalHeight - 1,
    ),
  };
}
