import { useCallback, useEffect, useRef, useState } from "react";
import {
  browserApi,
  browserFailureForCode,
  humanAction,
  isConfirmedHandback,
  isUncertainBrowserCode,
  loginBrowserFailure,
  loginProjectId,
  loginSessionTerminal,
  useLoginBrowserSession,
  type BrowserSession,
} from "./login-browser";
import { projectLoginPath } from "./project-login";
import { api, ApiError, projectPath } from "../lib/api";
import { sessionEnd, type EndKind } from "./takeover-state";

/** One takeover request: its state, the live frame stream, the serialized
 * remote input queue and the handback / dismiss requests. */
export function useTakeoverSession(sessionId: string) {
  const sessionQuery = useLoginBrowserSession(sessionId);
  const sessionRef = useRef<BrowserSession | undefined>(sessionQuery.data);
  if (sessionQuery.data) sessionRef.current = sessionQuery.data;
  const session = sessionQuery.data || sessionRef.current;
  const projectRef = useRef("");
  if (session)
    projectRef.current = loginProjectId(session) || projectRef.current;
  const projectId = projectRef.current;
  const backTo = projectId ? projectLoginPath(projectId) : "/";
  const [frame, setFrame] = useState("");
  const [connected, setConnected] = useState(false);
  const [ended, setEnded] = useState<EndKind | "">(() => sessionEnd(session));
  const endedRef = useRef(ended);
  const terminalRef = useRef<EndKind | "">(
    session && loginSessionTerminal(session) ? ended : "",
  );
  const [error, setError] = useState("");
  const [connectionError, setConnectionError] = useState("");
  const [busy, setBusy] = useState(false);
  const [reloadNonce, setReloadNonce] = useState(0);
  const [address, setAddress] = useState("");
  const [typeText, setTypeText] = useState("");
  const [confirmSkip, setConfirmSkip] = useState(false);
  const [handbackOpen, setHandbackOpen] = useState(false);
  const [identityReceipt, setIdentityReceipt] = useState("");
  const [savedHint, setSavedHint] = useState("");
  const [hintError, setHintError] = useState("");
  const [handbackBusy, setHandbackBusy] = useState(false);
  const [dismissBusy, setDismissBusy] = useState(false);
  const [cleanupPending, setCleanupPending] = useState(
    !!session?.cleanup_pending,
  );
  const [recoveryRequired, setRecoveryRequired] = useState(
    !!session?.recovery_required,
  );
  const [inputFrozen, setInputFrozen] = useState(false);
  const inputFrozenRef = useRef(false);
  const dismissRef = useRef(false);
  const handbackRef = useRef(false);
  const frameRef = useRef({ alive: false, stopped: !sessionId || !!ended });
  const queueRef = useRef(Promise.resolve(false));
  const queueVersion = useRef(0);
  const pendingActions = useRef(0);

  // Browser faults stop input; an acknowledged request terminal cannot be downgraded.
  const finish = useCallback((kind: EndKind, confirmed = false) => {
    if (terminalRef.current) return terminalRef.current === kind;
    if (confirmed) terminalRef.current = kind;
    if (endedRef.current === kind) return true;
    endedRef.current = kind;
    frameRef.current.stopped = true;
    queueVersion.current++;
    setFrame("");
    setTypeText("");
    setAddress("");
    setError("");
    setConnectionError("");
    setHandbackOpen(false);
    setConfirmSkip(false);
    setEnded(kind);
    return true;
  }, []);

  useEffect(() => {
    const kind = sessionEnd(session);
    const accepted =
      kind && finish(kind, !!session && loginSessionTerminal(session));
    if (accepted && session && loginSessionTerminal(session)) {
      setCleanupPending(!!session.cleanup_pending);
      setRecoveryRequired(
        session.takeover_status === "cancelled" && !!session.recovery_required,
      );
    }
  }, [
    session?.takeover_status,
    session?.takeover_reason,
    session?.failure_code,
    session?.recovery_required,
    session?.cleanup_pending,
    session?.handback_pending,
    finish,
  ]);

  useEffect(() => {
    if (!sessionQuery.error || terminalRef.current) return;
    const failure = loginBrowserFailure(sessionQuery.error);
    if (failure) finish(failure);
  }, [sessionQuery.error, finish]);

  // Serialize inputs so typing immediately after a click cannot lose characters.
  // An uncertain action invalidates queued input; it is never automatically replayed.
  const remote = useCallback(
    (payload: Record<string, unknown>): Promise<boolean> => {
      if (!sessionId || frameRef.current.stopped || inputFrozenRef.current)
        return Promise.resolve(false);
      const version = queueVersion.current;
      pendingActions.current++;
      setBusy(true);
      const task = queueRef.current.then(async () => {
        if (
          version !== queueVersion.current ||
          !frameRef.current.alive ||
          frameRef.current.stopped ||
          inputFrozenRef.current
        )
          return false;
        setError("");
        try {
          const result = await humanAction(sessionId, payload);
          if (!frameRef.current.alive) return false;
          if (payload.action === "publish_identity" && result.version) {
            setIdentityReceipt(
              `已发布账号状态 ${result.version}；网关注入${result.http_portable ? "可用" : "不可用"}，隔离浏览器 ${result.browser_portable ? "可复制" : "需使用原会话"}`,
            );
          }
          if (payload.action === "done") {
            if (!isConfirmedHandback(result)) {
              finish("unconfirmed");
              return false;
            }
            return finish("done", true);
          } else if (payload.action === "no_account")
            return finish("no_account", true);
          if (version !== queueVersion.current || frameRef.current.stopped)
            return false;
          return true;
        } catch (cause) {
          if (!frameRef.current.alive || terminalRef.current) return false;
          if (payload.action !== "done" && version !== queueVersion.current)
            return false;
          queueVersion.current++;
          const message = (cause as Error).message;
          const failure = loginBrowserFailure(cause);
          if (
            payload.action === "done" &&
            cause instanceof ApiError &&
            isUncertainBrowserCode(cause.code)
          )
            finish("unconfirmed");
          else if (failure) finish(failure);
          else if (payload.action === "done") finish("unconfirmed");
          else if (!(cause instanceof ApiError) || cause.status >= 500) {
            inputFrozenRef.current = true;
            setInputFrozen(true);
            setTypeText("");
            setError(
              `${message}。输入结果尚未确认，已停止继续输入。请取消本次登录后返回项目处理，勿重复发送。`,
            );
          } else setError(`${message}。请求未完成，请核对输入和请求状态。`);
          return false;
        }
      });
      queueRef.current = task;
      return task.finally(() => {
        pendingActions.current--;
        if (!pendingActions.current && frameRef.current.alive) {
          setBusy(false);
          if (!frameRef.current.stopped) setReloadNonce((value) => value + 1);
        }
      });
    },
    [sessionId, finish],
  );

  useEffect(() => {
    frameRef.current.alive = true;
    return () => {
      frameRef.current.alive = false;
      queueVersion.current++;
    };
  }, []);

  useEffect(() => {
    if (!session?.human || session.prepare_pending) return;
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout>;
    let running = false;
    // A backgrounded tab keeps no live viewer; skip the 1.5s PNG poll until it
    // is visible again instead of capturing and decoding frames nobody sees.
    const load = async () => {
      if (running || frameRef.current.stopped || document.hidden) return;
      running = true;
      try {
        const result = await browserApi<{ image: string; mimeType?: string }>(
          `/${encodeURIComponent(sessionId)}/screenshot`,
          "GET",
          undefined,
          controller.signal,
        );
        if (controller.signal.aborted || frameRef.current.stopped) return;
        setFrame(
          `data:${result.mimeType || "image/png"};base64,${result.image}`,
        );
        setConnected(true);
        setConnectionError("");
      } catch (cause) {
        if (controller.signal.aborted || frameRef.current.stopped) return;
        const message = (cause as Error).message;
        const failure =
          cause instanceof ApiError && isUncertainBrowserCode(cause.code)
            ? null
            : loginBrowserFailure(cause);
        if (failure) finish(failure);
        else setConnectionError(message);
      } finally {
        running = false;
        if (
          !controller.signal.aborted &&
          !frameRef.current.stopped &&
          !document.hidden
        )
          timer = setTimeout(() => void load(), 1500);
      }
    };
    const resume = () => {
      if (!document.hidden) {
        clearTimeout(timer);
        void load();
      }
    };
    void load();
    document.addEventListener("visibilitychange", resume);
    return () => {
      controller.abort();
      clearTimeout(timer);
      document.removeEventListener("visibilitychange", resume);
    };
  }, [
    sessionId,
    session?.human,
    session?.prepare_pending,
    reloadNonce,
    finish,
  ]);

  useEffect(() => {
    if (ended || !connected) return;
    const guard = (event: BeforeUnloadEvent) => {
      event.preventDefault();
      event.returnValue = "";
    };
    window.addEventListener("beforeunload", guard);
    return () => window.removeEventListener("beforeunload", guard);
  }, [ended, connected]);

  const disabled =
    !session?.human ||
    !!ended ||
    !connected ||
    !frame ||
    !!connectionError ||
    inputFrozen ||
    dismissBusy ||
    handbackBusy;
  const stateError =
    !ended && sessionQuery.error
      ? `读取登录请求状态失败：${sessionQuery.error.message}`
      : "";

  const handBack = async (hintText = "") => {
    if (disabled || pendingActions.current || handbackRef.current) return;
    handbackRef.current = true;
    setHandbackBusy(true);
    setHintError("");
    let saved = savedHint;
    try {
      const content = hintText.trim();
      if (content && !saved) {
        if (!projectId) throw new Error("正在读取项目状态，请稍后重试。");
        // Use the existing durable Hint path. Its commit must finish before
        // releasing the waiting Agent; an acknowledged Hint is not posted again.
        const hint = await api<{ id: string }>(
          projectPath(projectId, "hints"),
          {
            method: "POST",
            cache: "no-store",
            signal: AbortSignal.timeout(10000),
            body: JSON.stringify({
              content: `协同登录补充说明：\n${content}`,
              creator: "user",
            }),
          },
        );
        saved = hint.id;
        setSavedHint(hint.id);
      }
      const sent = await remote({ action: "done" });
      if (sent) setHandbackOpen(false);
      else
        setHintError(
          saved
            ? "提示已保存到项目「提示」。交还尚未完成，重试不会重复发送提示。"
            : "暂未交还控制权，请核对页面状态后重试。",
        );
    } catch (cause) {
      setHintError(`提示未确认保存，尚未交还 AI。${(cause as Error).message}`);
    } finally {
      handbackRef.current = false;
      setHandbackBusy(false);
    }
  };
  const dismiss = async () => {
    if (!sessionId || dismissRef.current) return;
    dismissRef.current = true;
    queueVersion.current++;
    setDismissBusy(true);
    setError("");
    try {
      const result = await humanAction(sessionId, { action: "dismiss" });
      if (frameRef.current.alive) {
        if (result.status === "cancelled") {
          const kind =
            result.reason === "operator_no_account"
              ? "no_account"
              : result.reason === "browser_unavailable"
                ? browserFailureForCode(result.failure_code) || "recovery"
                : "dismissed";
          if (finish(kind, true)) {
            setCleanupPending(!!result.cleanup_pending);
            setRecoveryRequired(!!result.recovery_required);
          }
        } else if (result.status === "expired") finish("lost", true);
        else if (isConfirmedHandback(result)) finish("done", true);
        else throw new Error("未收到登录请求已取消的确认。");
      }
    } catch (cause) {
      if (frameRef.current.alive && !terminalRef.current)
        setError(
          `取消尚未确认，请刷新请求状态或返回项目。${(cause as Error).message}`,
        );
    } finally {
      dismissRef.current = false;
      if (frameRef.current.alive) setDismissBusy(false);
    }
  };
  const confirmHandback = async () => {
    if (handbackRef.current || dismissRef.current) return;
    handbackRef.current = true;
    setHandbackBusy(true);
    setError("");
    try {
      const result = await humanAction(sessionId, { action: "done" });
      if (frameRef.current.alive) {
        if (isConfirmedHandback(result)) finish("done", true);
        else if (!terminalRef.current)
          setError("交还结果仍待确认，请稍后核对请求状态。");
      }
    } catch (cause) {
      if (frameRef.current.alive && !terminalRef.current) {
        const failure = loginBrowserFailure(cause);
        if (cause instanceof ApiError && isUncertainBrowserCode(cause.code))
          finish("unconfirmed");
        else if (failure) finish(failure);
        else setError(`交还结果仍待确认。${(cause as Error).message}`);
      }
    } finally {
      handbackRef.current = false;
      if (frameRef.current.alive) setHandbackBusy(false);
    }
  };

  return {
    sessionId,
    sessionQuery,
    session,
    projectId,
    backTo,
    frame,
    connected,
    ended,
    error,
    setError,
    connectionError,
    busy,
    setReloadNonce,
    address,
    setAddress,
    typeText,
    setTypeText,
    confirmSkip,
    setConfirmSkip,
    handbackOpen,
    setHandbackOpen,
    identityReceipt,
    savedHint,
    hintError,
    handbackBusy,
    dismissBusy,
    cleanupPending,
    recoveryRequired,
    inputFrozen,
    disabled,
    stateError,
    remote,
    handBack,
    dismiss,
    confirmHandback,
  };
}

export type Takeover = ReturnType<typeof useTakeoverSession>;
