import React from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { App as AntApp, ConfigProvider } from "antd";
import zhCN from "antd/locale/zh_CN";
import App from "./App";
import "./styles/style.css";
import "./styles/themes.css";

const client = new QueryClient({
  defaultOptions: {
    queries: { retry: 1, staleTime: 2000, refetchOnWindowFocus: false },
  },
});
createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <QueryClientProvider client={client}>
      <ConfigProvider
        locale={zhCN}
        theme={{
          token: {
            colorPrimary: "#0052D9",
            colorInfo: "#0052D9",
            colorSuccess: "#00A870",
            colorError: "#D54941",
            colorWarning: "#ED7B2F",
            colorText: "#1D2129",
            colorTextSecondary: "#4E5969",
            colorTextTertiary: "#86909C",
            colorBgLayout: "#FFFFFF",
            colorBgContainer: "#FFFFFF",
            colorBorder: "#D0D8E8",
            colorBorderSecondary: "#E5EAF3",
            borderRadius: 6, // = --radius-control
            fontFamily:
              '-apple-system, BlinkMacSystemFont, "PingFang SC", "Helvetica Neue", "Segoe UI", sans-serif',
            fontSize: 13,
          },
          components: {
            Menu: { itemHeight: 40 },
            Card: { headerFontSize: 13 },
            Table: {
              headerBg: "#F7F9FC",
              rowHoverBg: "#F2F6FC",
              borderColor: "#E5EAF3",
            },
          },
        }}
        // Two-character labels stay as written ("删除", not "删 除"), like
        // labels with an icon or more characters.
        button={{ autoInsertSpace: false }}
      >
        <AntApp>
          <BrowserRouter>
            <App />
          </BrowserRouter>
        </AntApp>
      </ConfigProvider>
    </QueryClientProvider>
  </React.StrictMode>,
);
