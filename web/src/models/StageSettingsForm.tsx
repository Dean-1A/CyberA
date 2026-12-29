import {
  Button,
  Form,
  Input,
  InputNumber,
  Select,
  Tag,
  type FormInstance,
} from "antd";
import AgentBudgetSettings from "./AgentBudgetSettings";
import type { Registry, Settings } from "./model-settings-api";
import { stageModelOptions } from "./model-deletion";
import { required } from "./ResourceEditor";

// The settings API stays keyed by scenario; DAST is the only one.
const scenario = "dast";

/** The stage and concurrency tab: DAST stage model pools and admission limits. */
export function StageSettingsForm({
  stageForm,
  settings,
  registry,
  allowedModels,
  busy,
  saveSettings,
}: {
  stageForm: FormInstance;
  settings: Settings | undefined;
  registry: Registry;
  allowedModels: string[];
  busy: boolean;
  saveSettings: (
    values: Pick<Settings, "stage_routes" | "admission" | "agent_runtime">,
  ) => Promise<void>;
}) {
  return (
    <Form
      form={stageForm}
      layout="vertical"
      onFinish={() =>
        void saveSettings(stageForm.getFieldsValue(true))
      }
    >
      <div className="model-settings-stage-grid">
        {([
              ["reason", "Decide（规划）"],
              ["explore", "Execute（执行）"],
              ...(settings?.scenarios?.[
                scenario
              ]?.stages.includes("approval")
                ? [["approval", "审批分析"]]
                : []),
              ...(settings?.stage_routes[scenario]
                ?.bootstrap?.length
                ? [["bootstrap", "Bootstrap"]]
                : []),
            ]
        ).map(([stage, label]) => (
          <Form.Item
            key={stage}
            label={label}
            name={["stage_routes", scenario, stage]}
          >
            <Select
              mode="multiple"
              maxCount={stage === "approval" ? 8 : 32}
              allowClear
              placeholder="选择模型"
              tagRender={({ label, value }) => (
                <Tag
                  closable={!busy}
                  onMouseDown={(event) => {
                    event.preventDefault();
                    event.stopPropagation();
                  }}
                  onClose={(event) => {
                    event.preventDefault();
                    const path = [
                      "stage_routes",
                      scenario,
                      stage,
                    ];
                    const pool: string[] =
                      stageForm.getFieldValue(path) || [];
                    stageForm.setFieldValue(
                      path,
                      pool.filter((id) => id !== value),
                    );
                  }}
                >
                  {label}
                </Tag>
              )}
              options={stageModelOptions(
                registry.models,
                allowedModels,
                settings?.stage_routes[scenario]?.[stage] ||
                  [],
                stage === "bootstrap",
              )}
            />
          </Form.Item>
        ))}
      </div>
      <div className="model-settings-fields">
        <Form.Item
          name={[
            "admission",
            "scenarios",
            scenario,
            "max_running_projects",
          ]}
          label="DAST 最多运行项目"
          rules={required}
        >
          <InputNumber min={0} max={100000} precision={0} />
        </Form.Item>
        <Form.Item
          name={[
            "admission",
            "scenarios",
            scenario,
            "project_run_limit",
          ]}
          label="单项目并发槽位"
          rules={required}
        >
          <InputNumber min={1} max={64} precision={0} />
        </Form.Item>
        <Form.Item
          name={[
            "admission",
            "scenarios",
            scenario,
            "max_active_runs",
          ]}
          label="DAST 执行上限"
          rules={required}
        >
          <Input placeholder="auto 或整数" />
        </Form.Item>
      </div>
      <AgentBudgetSettings scenario={scenario} />
      <h3>全局共享上限</h3>
      <div className="model-settings-fields">
        <Form.Item
          name={["admission", "max_running_projects"]}
          label="全局最多运行项目"
          rules={required}
        >
          <InputNumber min={0} max={100000} precision={0} />
        </Form.Item>
        <Form.Item
          label="全局执行上限"
          htmlFor="model-global-run-limit"
          name={["admission", "max_active_runs"]}
          rules={required}
        >
          <Input
            id="model-global-run-limit"
            placeholder="auto 或整数"
          />
        </Form.Item>
      </div>
      <Button
        type="primary"
        htmlType="submit"
        loading={busy}
        disabled={!settings}
        aria-label="保存阶段与并发"
        aria-busy={busy}
      >
        保存
      </Button>
    </Form>
  );
}
