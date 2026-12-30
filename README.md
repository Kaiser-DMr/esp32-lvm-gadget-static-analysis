# 2026.26.300.12 root 实现

[![License: CC BY-NC-SA 4.0](https://img.shields.io/badge/License-CC%20BY--NC--SA%204.0-lightgrey.svg)](./LICENSE)
[![Online](https://img.shields.io/badge/online-%E4%BA%A4%E4%BA%92%E5%9B%BE%E8%A7%A3-2ea44f)](https://kaiser-dmr.github.io/esp32-lvm-gadget-static-analysis/)
[![Docs](https://img.shields.io/badge/%E6%96%87%E6%A1%A3-%E7%AE%80%E4%BD%93%E4%B8%AD%E6%96%87-blue)](./REPORT.md)
[![PRs](https://img.shields.io/badge/PRs-welcome-brightgreen)](./CONTRIBUTING.md)

对 **esp32-lvm-gadget** 文件包的静态安全分析：它如何把一块 ESP32-S3 伪装成 U 盘、借车机 `lvm pvscan` 的元数据解析越界写拿到 root，以及这套东西在 **特斯拉 2026.26.300.12** 上到底靠不靠谱。

> 本仓库只做**分析与说明**，不构成对任何非自有车辆或设备的操作授权。请先读文末《免责声明与许可》。

## 先看这个（30 秒）

| 你想…… | 去哪里 |
|---|---|
| 不想读长文，看图就懂；或想照着一步步操作 | **[在线交互图解 + 小白操作台](https://kaiser-dmr.github.io/esp32-lvm-gadget-static-analysis/)**（源码 [`docs/index.html`](./docs/index.html)，单文件，可离线双击打开） |
| 看完整技术报告（结构、原理、前置条件、限制、可用性与风险评估） | [`REPORT.md`](./REPORT.md) |
| 下载原始文件（固件 sketch、blob、128MiB 镜像、候选表、证据） | [`esp32-lvm-gadget/`](./esp32-lvm-gadget) |
| 了解风险、合规与使用边界 | 下文「[风险与限制](#风险与限制)」与 [`REPORT.md`](./REPORT.md) 第 9、10 章 |
| 分享、引用或参与改进 | 下文「[分享这个项目](#分享这个项目)」「[提交与贡献](#提交与贡献)」 |

## 这是什么

本仓库整理并静态分析了一个针对特斯拉 2026.26.300.12 车机、通过漏洞取得 root 的文件包（`esp32-lvm-gadget`）。分析全程只读：解压、读字节、解析结构、比对哈希，**未烧录、未运行、未在车机上执行任何操作**。

- **目标系统**（文件自述）：特斯拉 2026.26.300.12 车机，`Linux infoz 5.4.302-INFOZ x86_64`，lvm2 2.03.31
- **利用链**：ESP32-S3 伪装 USB 大容量存储（128MiB，只有 21 个非零扇区）→ 车机 udev 的 `69-dm-lvm.rules` 以 root 调用 `lvm pvscan` → 解析伪造的 VG 元数据触发堆越界写 → 执行 PV 扇区 0 的脚本 → marker（验证用）或常驻 agent（通过 Wi-Fi/HTTP 收发 root 命令）
- **仓库内容**：静态分析报告、交互图解网页、压缩包内 12 个原始文件（未改动）、真车证据（自述）

### 核心结论（四条）

1. **有成功先例，但证据有限**：包内 `CAR_ROOT_EVIDENCE.md` 自述在真车上 44 个候选里的第 0 个 `B_66030` 一次命中，marker 回读含 `uid=0(root)`；但这是单次、自述、截断的证据，且对应 marker 版 blob，**不等于当前固件编译的 agent 版已端到端验证**。
2. **强版本绑定**：只命中 B 布局 + `cmd->filter` 偏移 0x66030 + 32 个 udev 环境变量（内核 5.4 无 `DISKSEQ`）+ lvm2 2.03.31；OTA 升级或换 A 布局即失效，现固件已移除 44 候选自动轮询，只写死 `B_66030`。
3. **通道脆弱**：单命令串行、命令 ≤480 字节、输出 ≤16 KiB、无超时；USB 重插可能拉起第二个 agent 导致重复执行；root 不持久化，拔盘/重启即失效。
4. **风险高**：固定热点口令 + 无鉴权明文 HTTP root 通道；盲打堆越界，失配时 `pvscan` 崩溃。仅限本人合法所有、非公共道路的车辆或隔离台架/实验环境。

## 仓库结构

```
.
├── README.md                 # 本文件：导航 / 分享 / 贡献
├── REPORT.md                 # 完整静态分析报告（§0–§11）
├── CONTRIBUTING.md           # 提交 Issue / PR 的约定
├── LICENSE                   # CC BY-NC-SA 4.0
├── docs/
│   └── index.html            # 交互图解 + 小白操作台（GitHub Pages 发布）
├── esp32-lvm-gadget/         # 压缩包内的 12 个原始文件（字节未改动）
│   ├── esp32-lvm-gadget.ino  # 固件：USB MSC + Wi-Fi AP + HTTP + 内嵌 agent
│   ├── usb_blob_cmd.h        # 当前固件实际 include 的 blob（agent 版）
│   ├── usb_blob.h            # 旧 blob（carfix / marker 版，未被引用）
│   ├── usb_blob_ref6.h       # 参考 blob（未引用）
│   ├── usb_candidates.h      # 44 个候选 blob 表（未引用）
│   ├── B_66030_v3_blob.bin   # 证据里的胜出候选（= usb_candidates[0]）
│   ├── B_66030_v3.img.gz     # 128MiB 全镜像（胜出配置）
│   ├── B_66030_agent.img.gz  # 128MiB 全镜像（agent 版）
│   ├── e300_carfix_v3.img.gz # 128MiB 全镜像（carfix 版）
│   ├── candidates.txt        # 44 个候选的 F 偏移与哈希清单
│   ├── CAR_ROOT_EVIDENCE.md  # 真车成功证据（自述）
│   └── README.md             # 原始说明（多处与代码不一致，见报告 §6）
└── .github/                  # Issue 表单模板 + PR 模板
```

在线版由 GitHub Pages 从 `main` 分支的 `/docs` 发布：<https://kaiser-dmr.github.io/esp32-lvm-gadget-static-analysis/>

## 分享这个项目

**链接**

- 在线交互图解（推荐分享这一个）：<https://kaiser-dmr.github.io/esp32-lvm-gadget-static-analysis/>
- 仓库地址：<https://github.com/Kaiser-DMr/esp32-lvm-gadget-static-analysis>

**分享文案（直接复制）**

- 一句话（中文）：
  `特斯拉 2026.26.300.12 root 实现：esp32-lvm-gadget 文件包静态分析 + 交互图解 → https://kaiser-dmr.github.io/esp32-lvm-gadget-static-analysis/`
- 中文（稍长）：
  `有人用 ESP32 伪装 U 盘 + 伪造 LVM2 元数据，让车机 udev 的 root lvm pvscan 越界写内存并执行扇区 0 脚本。我把这个文件包整理成了静态分析报告和交互式图解：https://kaiser-dmr.github.io/esp32-lvm-gadget-static-analysis/ （仅安全研究，勿用于非自有车辆）`
- English:
  `Static analysis + interactive explainer of esp32-lvm-gadget: an ESP32-S3 USB-MSC gadget that abuses LVM2 PV metadata parsing in root pvscan to gain root on Tesla 2026.26.300.12 head units. https://kaiser-dmr.github.io/esp32-lvm-gadget-static-analysis/ (research only)`

**引用（BibTeX）**

```bibtex
@misc{kaiser-dmr-esp32-lvm-gadget,
  author       = {Kaiser-DMr},
  title        = {2026.26.300.12 root 实现：esp32-lvm-gadget 静态分析报告},
  year         = {2026},
  howpublished = {\url{https://github.com/Kaiser-DMr/esp32-lvm-gadget-static-analysis}},
  note         = {Licensed under CC BY-NC-SA 4.0}
}
```

**转载/分享请保留**：作者署名、仓库链接、以及《免责声明与授权说明》（见 [`REPORT.md`](./REPORT.md) 顶部与下方）；**不得用于商业用途**，衍生作品需以相同许可共享。

## 提交与贡献

欢迎 Issue 与 PR。下面三类是最需要的，点链接直接填表：

| 类型 | 适合什么情况 | 入口 |
|---|---|---|
| 内容纠错 | 报告 / 图解 / README 里说错、说漏、过时的地方（请给出依据：偏移、哈希、计算或文档） | [新建「内容纠错」Issue](https://github.com/Kaiser-DMr/esp32-lvm-gadget-static-analysis/issues/new?template=correction.yml) |
| 版本 / 候选适配 | 你在别的系统版本、A 布局或其它候选上测出了新结果（贴 `/` 遥测 JSON、`/events` 片段、`uname -a`、lvm 版本） | [新建「适配报告」Issue](https://github.com/Kaiser-DMr/esp32-lvm-gadget-static-analysis/issues/new?template=adaptation.yml) |
| 问题 / 讨论 | 看图解或报告后还有疑问；动手时卡在某一步 | [新建「提问」Issue](https://github.com/Kaiser-DMr/esp32-lvm-gadget-static-analysis/issues/new?template=question.yml) |

**PR 四步**

1. Fork 仓库，新建分支（`fix/…`、`docs/…`、`ui/…`）
2. 改完自查（PR 模板里也有清单）：
   - 不改 `esp32-lvm-gadget/` 下的原始文件（归档，保持字节原样）
   - `docs/index.html` 保持单文件、无外部网络依赖，`file://` 双击可打开
   - 改技术结论时，同步 `REPORT.md` 对应章节与 `docs/index.html` 的对应页面
   - 贴遥测/日志前脱敏：不要含 VIN、账号、位置、序列号等个人信息
3. 提交信息一句话说清「改了什么 / 为什么」
4. 开 PR，按模板勾选自查项

**可以上手的事（good first issue）**

- 把 44 个候选（`usb_candidates.h` / `candidates.txt`）的 pe 值与偏移整理成对照表（已验证规律：`pe49 = F − 0x230`，A/B 布局的 pe55/59/61 差 +8/+16/+16）
- 按 `CAR_ROOT_EVIDENCE.md` 的方式，补充「agent 版 + 当前固件」在真车或 QEMU 上的复现记录（记得脱敏）
- 修正文档与代码不一致处：`usb_blob.h` vs `usb_blob_cmd.h`、`/marker` 已不存在、LBA 256..271 等（清单见 `REPORT.md` §6）
- 给 `docs/index.html` 加英文版，或改善移动端小屏体验

提交规范、评审方式等细节见 [`CONTRIBUTING.md`](./CONTRIBUTING.md)。维护为个人业余时间，响应可能不及时，请见谅。

## 风险与限制

- **无鉴权 root 通道**：Wi-Fi 口令写死（`lvmtest123`）、HTTP 明文、GET 即可下发命令，热点覆盖范围内任何知道口令的人都能以 root 操作。
- **盲打堆越界**：依赖 lvm2 构建布局、udev 环境变量个数（内核 5.4 无 `DISKSEQ`，为 32 个）与堆状态，失配时 `pvscan` 大概率崩溃。
- **版本绑定**：仅 B_66030（B 布局 / filter 0x66030 / env 32 / lvm2 2.03.31）；OTA、换 A 布局、升级内核均可能导致失效。
- **证据局限**：真车成功是一次、自述、截断的证据；当前 agent 版固件端到端成功没有随包证据。
- **不持久化**：root 只在板子插着期间存在；拔盘或重启车机即失效；USB 重插可能触发多 agent 重复执行。
- **合规**：仅限本人合法所有、非公共道路的车辆或隔离台架/实验环境；行车途中不要操作；注意保修与当地法规。

详细评估（含稳定性与潜在风险）见 [`REPORT.md`](./REPORT.md) 第 9、10 章。

## 免责声明与许可

> [!IMPORTANT]
> 本仓库仅用于**安全研究、漏洞机理理解与防御加固**，不构成对任何车辆或设备的入侵、改装或操作指导。请勿将相关内容用于任何未经授权的车辆、设备或系统；因误用、滥用造成的任何直接或间接损失与法律责任，作者不承担任何责任。

- **许可**：[CC BY-NC-SA 4.0](./LICENSE)（署名 — 非商业性使用 — 相同方式共享；不得删除本声明）
- **完整条款**：六条《免责声明与授权说明》见 [`REPORT.md`](./REPORT.md) 顶部
- **厂商 / 安全响应方**：如需沟通或调整内容，欢迎通过 Issue 联系

## 致谢

- 原始文件包 `esp32-lvm-gadget` 的作者与整理者
- 如果这个仓库对你有帮助，欢迎 Star，或把[在线图解](https://kaiser-dmr.github.io/esp32-lvm-gadget-static-analysis/)分享给做安全研究的朋友
