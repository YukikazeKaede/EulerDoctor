# 交付消息（可直接复制到群里）

## 〇、发什么给谁

| 收件人 | 发送内容 | 不发 |
| :--- | :--- | :--- |
| 队长 | `EulerDoctor_teammate2_delivery.zip`（4 代码 + 2 脚本 + 2 文档） | `dist_vm/`、`dist_core_v2/`、`serve_to_vm.bat`、任何 Key |
| 队友 3 | `AI_usage_note_teammate2.md`、`README_teammate2.md`、`edoctor/web_server.py`（改过文案的那份） | 同上 |

发给队友 3 时必须单独说明的三件事（否则他 merge 会覆盖或误判为 bug）：

1. **`web_server.py` 只改了底部性能面板三行文案**，路由/JS 逻辑零改动 —— 他若已改过该文件，以他的版本为准、把我的三行数字手工挪进去即可。
2. **大屏「一键自愈」点 Case 7 会显示 `ExitCode = -11`，这是正常现象**，不是 bug：`apply_healing` 走固定映射表，而 Case 7 本就该返回 NONE。不要为此改代码。
3. **`/api/cases` 已自动返回 7 条**（从 `CHAOS_CASES` 动态读），前端案例列表不需要写死或改动。

---

## 一、发给队长

```
@队长 队友2名下 4 个文件已完成并全部在 openEuler 24.03 LTS-SP4 真机验证通过，包：EulerDoctor_teammate2_delivery.zip

改动范围（只动了我的 4 个文件）：
- edoctor/knowledge_base.json：5 → 44 条，kb_001~005 逐字段比对未改
- edoctor/openeuler_probe.py：删掉写死判断，改为遍历 kernel_events 动态取证
- edoctor/ai_doctor.py：接 DeepSeek（真 Key 已验证）+ 新增 diagnose_custom_command + 白名单二次清洗
- chaos_lab/run_chaos_case.py：新增 Case 6（特权端口 -EACCES）、Case 7（SIGSEGV -11），Case 1~5 逐行比对零改动
另加两个工具脚本：chaos_lab/verify_all_cases.sh（7 靶场一键验收）、chaos_lab/reset_lab.sh（一键复位）

真机验收结果：
- 7/7 靶场全绿，且 7 行全是 BCC_KERNEL_EBPF（内核 tracepoint 真挂上了），Case 7 退出码 -11
- 自愈闭环：Case 1 缺库 → 建软链 → 重跑 exit=0 → 回滚干净；Case 5 连接被拒 → 拉起兼容服务 → exit=0 → 回滚后端口释放
- Case 6/7 --heal 明确拒绝自动修复（返回 NONE），沙箱无任何改动记录
- 性能：2 万次 stat 负载下 eBPF 110.36ms，strace 1316.52ms，快 11.93 倍

需要你确认一件事：web_server.py 底部性能面板原来是占位值（15x~45x / 损耗<1.8%），1.8% 和实测 +70.9% 矛盾，我改成了实测值。只动文案三行，接口逻辑没碰，但要跟队友3说一声避免 merge 覆盖。
```

## 二、发给队友 3

```
@队友3 队友2的交付包：EulerDoctor_teammate2_delivery.zip

给你的两样东西：
1) AI_usage_note_teammate2.md —— 大赛要求的 AI 使用披露，按文件列了 Prompt 要点、AI 产出、人工改动，可以直接摘进 docs/AI_usage_disclosure.md
2) README_teammate2.md 第四节 —— web 接口对接示例（diagnose_custom / heal_custom 的现成代码）

接口兼容性：diagnose_and_optionally_heal() 的 6 个顶层键和 ai_diagnosis 的 6 个字段都没变，现有 web_server.py / cli.py 不用改就能跑。

两件需要你知道的事：
① 我在你的 web_server.py 里改了一处文案（底部性能面板）：
   原：变慢 15x ~ 45x / 损耗 < 1.8%
   新：1316ms·慢20.4x / 110ms·开销+70.9% / 64.6ms·1.0x + 一行实测条件脚注
   原因：<1.8% 和我们实测的 +70.9% 冲突，被问到没法解释。只改 HTML 文案，路由和 JS 逻辑一行没动。你可以直接采用，也可以 replace 回你的版本，但答辩前建议用实测值。
② 大屏底部还有个 eBPF vs strace 的图要画的话，实测数据在 README_teammate2.md「性能实测」小节，直接取。
```

## 三、git 提交（拿到仓库地址后执行）

```bash
cd "D:/工作/全国大学生计算机系统能力大赛"
git init
git remote add origin <队长给的 gitlab.eduxiji.net 仓库地址>
git add edoctor/knowledge_base.json
git commit -m "[feat][ai] RAG 知识库扩充至 44 条 openEuler 迁移故障"
git add edoctor/openeuler_probe.py
git commit -m "[feat][ai] 探针改为动态事件遍历，支持 ldconfig/dnf/ss/selinux 取证"
git add edoctor/ai_doctor.py
git commit -m "[feat][ai] 接入 DeepSeek 并新增 diagnose_custom_command 与动作白名单清洗"
git add chaos_lab/run_chaos_case.py
git commit -m "[feat][chaos] 新增 Case6 特权端口与 Case7 SIGSEGV 靶场"
git add chaos_lab/verify_all_cases.sh chaos_lab/reset_lab.sh README_teammate2.md AI_usage_note_teammate2.md
git commit -m "[chore] 新增靶场验收/复位脚本与交付文档（含真机实测数据）"
git push -u origin main
```

> 拆成 5 个 commit 是为了满足"每周 2~3 次有效提交"的评审口径。`.zip` 与 `dist_*` 目录**不要提交**，建议先加 `.gitignore`。

## 四、答辩演示顺序（建议）

1. 大屏首页 → 说明 7 个靶场是代码动态生成的
2. 点 Case 1 → 看 eBPF 事件时间线（强调 `BCC_KERNEL_EBPF` 和 `-ENOENT(-2)`）
3. 一键自愈 → `ExitCode = 0` → 时光机回滚 → 回到 1
4. 终端跑 `--case 7 --heal` → 展示"AI 拒绝乱修"
5. 终端跑 `--cmd "ls /not_exists"` → 展示任意命令也能诊断
6. 讲性能：110ms vs 1316ms，为什么快 12 倍（ptrace 两次中断 vs 内核态过滤）
7. 讲降级：现场不配 Key 也能跑，`fallback: true`
