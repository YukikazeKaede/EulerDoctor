# EulerDoctor（欧拉急诊室）

> **2026 全国大学生计算机系统能力大赛（OS 应用开发赛道）参赛作品**  
> **定位**：基于 `eBPF` 内核系统调用追踪与 AI 智能体的 **openEuler 软件运行与环境故障自愈系统**

---

## 一、 项目目录结构

```text
2026全国大学生计算机系统能力大赛/
├── openEuler_AI_project_plan.md   # 项目完整计划书与架构设计
├── README.md                      # 项目说明、快速启动与 AI 工具披露声明
├── scripts/
│   └── setup_openeuler.sh         # openEuler 虚拟机 (192.168.168.128) 一键环境配置脚本
├── edoctor/                       # EulerDoctor 核心源码目录
│   ├── ebpf_tracer.py             # [OS内核层] 基于 BCC/eBPF 的异常系统调用与信号追踪器
│   ├── openeuler_probe.py         # [OS环境层] openEuler DNF/RPM/端口/动态库环境探针与本地知识库
│   ├── ai_doctor.py               # [AI诊断层] DeepSeek 智能体根因推理与自愈处方生成引擎
│   ├── healer_sandbox.py          # [自愈执行层] 支持事务快照与一键回滚的安全修复执行器
│   └── web_server.py              # [可视化层] FastAPI + 实时可视化急诊大屏服务
└── chaos_lab/                     # 答辩与测试专用：5大经典 Linux/openEuler 故障靶场
    └── run_chaos_case.py          # 一键触发 5 类典型软件闪退/缺库/权限/端口冲突故障
```

---

## 二、 在 openEuler 虚拟机 (`192.168.168.128`) 上快速启动

### 1. 将项目同步到 openEuler 虚拟机
在 Windows PowerShell 中（进入本项目目录后）执行：
```powershell
scp -r . root@192.168.168.128:/root/EulerDoctor
```

### 2. 在虚拟机中一键安装依赖
SSH 登录到 openEuler 虚拟机（`ssh root@192.168.168.128`），执行：
```bash
cd /root/EulerDoctor
bash scripts/setup_openeuler.sh
```

### 3. 运行第一个“内核 eBPF 抓错 + AI 诊断自愈”闭环演示
```bash
# 使用 EulerDoctor 托管运行故障靶场案例 1（模拟缺失旧版动态库/核心配置文件导致闪退）
sudo python3 -m edoctor.ai_doctor --case 1
```
或者启动 **Web 可视化急诊大屏**：
```bash
sudo python3 -m edoctor.web_server
```
随后在你的 Windows 浏览器中打开：**http://192.168.168.128:8000** 即可看到完整的图形化控制台！

---

## 三、 大赛合规声明：AI 辅助开发工具披露专区

根据《全国大学生计算机系统能力大赛操作系统设计赛》关于合理使用 AI 工具的官方规定，本团队在开发过程中使用的 AI 工具及作用边界如下：
1. **使用的工具与模型**：Antigravity IDE AI 助手、DeepSeek（`deepseek-chat` / `deepseek-reasoner`）。
2. **应用场景**：
   * 辅助生成 `BCC / eBPF` 内核探针模板代码及错误码映射字典；
   * 辅助编写前端可视化急诊大屏界面（HTML/TailwindCSS/ECharts）；
   * 在《EulerDoctor》运行时作为后端智能诊断引擎 API，结合本地 `eBPF` 采集上下文与 openEuler 知识库输出结构化修复建议。
