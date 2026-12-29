import { Suspense, useEffect, useState } from "react";
import {
  Link,
  matchPath,
  NavLink,
  Outlet,
  useLocation,
} from "react-router-dom";
import { Button, ConfigProvider, Drawer, Tooltip } from "antd";
import {
  AppstoreOutlined,
  MenuFoldOutlined,
  MenuOutlined,
  MenuUnfoldOutlined,
  SettingOutlined,
} from "@ant-design/icons";
import BrandMark from "./BrandMark";
import LoginBrowserIndicator from "../credentials/LoginBrowserIndicator";
import { QueryState } from "./components";
import "./workspace-shell.css";

const workspaceLinks = [
  { to: "/", label: "项目", icon: <AppstoreOutlined /> },
];
const settingsLinks = [
  { to: "/settings/models", label: "模型与额度", icon: <SettingOutlined /> },
];

/** Shared slim navigation shell. */
export default function WorkspaceShell() {
  const [collapsed, setCollapsed] = useState(true);
  const [mobileOpen, setMobileOpen] = useState(false);
  const location = useLocation();
  const activeLink = [...workspaceLinks, ...settingsLinks].find((item) =>
    matchPath(item.to, location.pathname),
  );
  useEffect(() => {
    setMobileOpen(false);
  }, [location.pathname, location.search]);

  const navigation = (compact = false) => (
    <>
      <Link
        className="workspace-shell-brand"
        to="/"
        aria-label="CyberA"
      >
        <BrandMark />
        {!compact && <span>CyberA</span>}
      </Link>
      <nav className="workspace-shell-navigation" aria-label="主导航">
        {workspaceLinks.map((item) => (
          <Tooltip
            key={item.to}
            title={compact ? item.label : undefined}
            placement="right"
          >
            <NavLink
              to={item.to}
              end
              className={({ isActive }) =>
                `workspace-shell-link${isActive ? " is-active" : ""}`
              }
              aria-label={item.label}
            >
              {item.icon}
              {!compact && <span>{item.label}</span>}
            </NavLink>
          </Tooltip>
        ))}
      </nav>
      <nav className="workspace-shell-settings" aria-label="设置">
        {settingsLinks.map((item) => (
          <Tooltip
            key={item.to}
            title={compact ? item.label : undefined}
            placement="right"
          >
            <NavLink
              to={item.to}
              end
              className={({ isActive }) =>
                `workspace-shell-link${isActive ? " is-active" : ""}`
              }
              aria-label={item.label}
            >
              {item.icon}
              {!compact && <span>{item.label}</span>}
            </NavLink>
          </Tooltip>
        ))}
      </nav>
    </>
  );

  return (
    <ConfigProvider theme={{ token: { motion: false } }}>
      <div className={`workspace-shell${collapsed ? " is-collapsed" : ""}`}>
        <a className="workspace-shell-skip" href="#workspace-main">
          跳至主要内容
        </a>
        <aside className="workspace-shell-sidebar">
          {navigation(collapsed)}
        </aside>
        <div className="workspace-shell-body">
          <header className="workspace-shell-header">
            <Button
              type="text"
              className="workspace-shell-desktop-toggle"
              icon={collapsed ? <MenuUnfoldOutlined /> : <MenuFoldOutlined />}
              aria-label={collapsed ? "展开侧边栏" : "收起侧边栏"}
              aria-expanded={!collapsed}
              onClick={() => setCollapsed(!collapsed)}
            />
            <Button
              type="text"
              className="workspace-shell-mobile-toggle"
              icon={<MenuOutlined />}
              aria-label="打开导航菜单"
              onClick={() => setMobileOpen(true)}
            />
            <div className="workspace-shell-breadcrumb">
              {activeLink?.to === "/" ? (
                <h1>{activeLink.label}</h1>
              ) : (
                <strong>{activeLink?.label}</strong>
              )}
            </div>
            <div className="workspace-shell-header-right">
              <LoginBrowserIndicator />
            </div>
          </header>
          <div
            id="workspace-main"
            className="workspace-shell-main"
            tabIndex={-1}
          >
            <Suspense fallback={<QueryState loading />}>
              <Outlet />
            </Suspense>
          </div>
        </div>
        <Drawer
          title="导航"
          placement="left"
          width={240}
          open={mobileOpen}
          onClose={() => setMobileOpen(false)}
          className="workspace-shell-mobile-drawer"
        >
          {navigation(false)}
        </Drawer>
      </div>
    </ConfigProvider>
  );
}
