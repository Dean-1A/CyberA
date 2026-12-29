import { Form, InputNumber, Switch } from "antd";

const INVESTIGATION_STAGES: [string, string][] = [
  ["reason", "Decide（规划）"],
  ["explore", "Execute（执行）"],
  ["conclude", "收口"],
];

export default function AgentBudgetSettings({
  scenario,
}: {
  scenario: string;
}) {
  return (
    <section>
      <h3>Agent 执行预算</h3>
      <div className="model-settings-fields">
        <Form.Item
          label="启用阶段预算"
          name={["agent_runtime", "enabled"]}
          valuePropName="checked"
        >
          <Switch />
        </Form.Item>
        <Form.Item
          label="项目总时限（秒）"
          name={[
            "agent_runtime",
            "scenarios",
            scenario,
            "project_timeout_seconds",
          ]}
          getValueFromEvent={(value) =>
            value === "" || value == null ? null : value
          }
          rules={[
            {
              validator: async (_, value) => {
                if (value == null) return;
                const numeric = Number(value);
                if (!Number.isInteger(numeric) || numeric < 60) {
                  throw new Error("项目总时限至少 60 秒");
                }
              },
            },
          ]}
        >
          <InputNumber
            min={60}
            max={604800}
            precision={0}
            step={60}
            placeholder="默认"
          />
        </Form.Item>
      </div>
      {INVESTIGATION_STAGES.map(([key, title]) => (
        <section key={`${scenario}-${key}`}>
          <h4>{title}</h4>
          <div className="model-settings-fields">
            <Form.Item
              label="时间上限（秒）"
              name={[
                "agent_runtime",
                "scenarios",
                scenario,
                key,
                "max_seconds",
              ]}
              getValueFromEvent={(value) => value ?? null}
            >
              <InputNumber
                min={1}
                max={86400}
                precision={0}
                placeholder="不限"
              />
            </Form.Item>
            <Form.Item
              label="轮数上限"
              name={[
                "agent_runtime",
                "scenarios",
                scenario,
                key,
                "max_turns",
              ]}
              getValueFromEvent={(value) => value ?? null}
            >
              <InputNumber
                min={1}
                max={100000}
                precision={0}
                placeholder="不限"
              />
            </Form.Item>
          </div>
        </section>
      ))}
      <div className="model-settings-fields">
        <Form.Item
          label="变动合并（秒）"
          name={["agent_runtime", "debounce_seconds"]}
          rules={[{ required: true, message: "请填写变动合并时间（0-60 秒）" }]}
        >
          <InputNumber min={0} max={60} precision={0} />
        </Form.Item>
        <Form.Item
          label="Decide 最小间隔（秒）"
          name={["agent_runtime", "min_reason_interval_seconds"]}
          rules={[{ required: true, message: "请填写最小间隔（1-300 秒）" }]}
        >
          <InputNumber min={1} max={300} precision={0} />
        </Form.Item>
      </div>
    </section>
  );
}
