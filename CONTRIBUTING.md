# 参与贡献（CONTRIBUTING）

感谢愿意花时间改进这个仓库。这里是一份尽量短的约定，方便你提交 Issue 或 PR。

## 先选对入口

- **内容纠错 / 事实错误** → 用 [内容纠错 Issue](https://github.com/Kaiser-DMr/esp32-lvm-gadget-static-analysis/issues/new?template=correction.yml) 表单
- **新系统版本 / 新候选适配** → 用 [适配报告 Issue](https://github.com/Kaiser-DMr/esp32-lvm-gadget-static-analysis/issues/new?template=adaptation.yml) 表单
- **提问 / 讨论** → 用 [提问 Issue](https://github.com/Kaiser-DMr/esp32-lvm-gadget-static-analysis/issues/new?template=question.yml) 表单
- **直接改文档 / 网页 / 代码** → 走 PR（大改动建议先开 Issue 对齐方向，避免白做）

## 提交 Issue 前

1. 先搜一下已有 Issue，避免重复。
2. 贴日志/遥测前**脱敏**：不要包含 VIN、车架号、账号、邮箱、精确位置、序列号、公网 IP。
3. 报适配结果时，尽量按下面清单贴全（缺项会导致无法判断）：
   - `GET /` 的完整 JSON；
   - `GET /events` 的前 30 行左右；
   - 车机 `uname -a`、`lvm version`（或 `lvm version 2>&1 | head -2`）的输出；
   - 用的哪个 blob / 哪份候选（文件名或 `sha256` 前 8 位）；
   - 现象：卡在哪一步（枚举 / pvscan / 执行 / 命令无回显）。

## 提交 PR

1. Fork → 从 `main` 切新分支，命名建议：`fix/…`、`docs/…`、`ui/…`、`feat/…`。
2. 一个 PR 只做一件事；提交信息一句话说清「改了什么 / 为什么」。
3. 发起 PR 时按模板勾选自查清单。

### 几条硬规则

- **不要改动 `esp32-lvm-gadget/` 下的 12 个原始文件**：那是归档，必须保持字节不变（如需说明差异，改 `REPORT.md` 或在 PR 描述里写）。
- **`docs/index.html` 保持单文件**：不引入外部 CSS/JS/字体/CDN 依赖，`file://` 双击就能打开；不破坏现有 5 个标签页与移动端布局。
- **改技术结论要同步**：`REPORT.md` 对应章节与 `docs/index.html` 对应步骤/数据要一起改，避免两处打架。
- **不删免责声明**：`REPORT.md` 顶部与 `README.md` 的免责/授权声明不得删除；转载/引用相关内容时保留署名、仓库链接与许可说明。
- **不接收的内容**：针对非自有车辆的实操记录或攻击请求、含未脱敏个人信息的日志、与项目无关的推广链接、违法或侵权内容。

### 涉及真实车辆/设备的结果

请只说事实：做了什么、在什么版本上、看到了什么、如何能复现。不要在仓库里提供针对他人车辆的指导；操作须在本人合法所有、非公共道路的车辆或隔离台架/实验环境中进行，并自行确认符合所在地法律法规。

## 评审与合并

- 维护者为个人业余时间处理，响应可能不及时；善意 ping 一次即可。
- 小改动（错别字、链接、表述）一般直接合并；涉及数据/结论/网页结构的改动会要求补依据或截图。
- 合并后如有问题可随时再开 Issue。

## 许可

向本仓库提交的贡献（Issue 中的文字、PR 改动）默认按 [CC BY-NC-SA 4.0](./LICENSE) 授权发布；如你不同意，请在提交时明确说明。
