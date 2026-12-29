// 使用已安装的 Pi 原生资源加载器验证全局规则发现；不启动模型或扩展。
import { pathToFileURL } from "node:url";

const { DefaultResourceLoader, SettingsManager, getAgentDir } = await import(
  pathToFileURL(process.env.PI_SDK_ENTRY).href
);
const loader = new DefaultResourceLoader({
  cwd: process.cwd(),
  agentDir: getAgentDir(),
  settingsManager: SettingsManager.inMemory(),
  noExtensions: true,
  noSkills: true,
  noPromptTemplates: true,
  noThemes: true,
});
await loader.reload();
console.log(JSON.stringify(loader.getAgentsFiles().agentsFiles));
