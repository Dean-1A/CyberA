import { useState } from "react";
import { useParams } from "react-router-dom";
import { ConfigProvider } from "antd";
import { useTakeoverSession } from "./useTakeoverSession";
import { useTakeoverViewport } from "./useTakeoverViewport";
import TakeoverHeader from "./TakeoverHeader";
import { TakeoverInputBar, TakeoverToolbar } from "./TakeoverControls";
import RemoteScreen from "./RemoteScreen";
import { HandbackModal, SkipModal } from "./TakeoverModals";

export default function LoginTakeoverPage() {
  const { sessionId = "" } = useParams();
  return <TakeoverSession key={sessionId} sessionId={sessionId} />;
}

function TakeoverSession({ sessionId }: { sessionId: string }) {
  const takeover = useTakeoverSession(sessionId);
  const viewport = useTakeoverViewport(
    takeover.disabled,
    takeover.remote,
    takeover.setError,
  );
  const [focused, setFocused] = useState(false);
  const { ended } = takeover;

  return (
    <ConfigProvider
      theme={{ token: { motion: false } }}
      getPopupContainer={() => viewport.pageRef.current || document.body}
    >
      <main ref={viewport.pageRef} className="login-takeover-page">
        <TakeoverHeader takeover={takeover} />
        <section className="login-takeover-workspace" aria-label="登录操作台">
          <TakeoverToolbar takeover={takeover} viewport={viewport} />
          <RemoteScreen
            takeover={takeover}
            viewport={viewport}
            focused={focused}
            setFocused={setFocused}
          />
          {!ended && <TakeoverInputBar takeover={takeover} focused={focused} />}
        </section>
        <HandbackModal takeover={takeover} />
        <SkipModal takeover={takeover} />
      </main>
    </ConfigProvider>
  );
}
