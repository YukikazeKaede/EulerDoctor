# 竞赛 GitLab 建仓与规范化提交指南

> 依据：《2026 华东区域赛技术方案》第四节 + 《章程》第八条（AI 辅助标注）+ 《05 任务书》§5.1。
> 平台地址以赛项官网下发为准（`https://os.educg.net`）；仓库根 URL 与项目名请严格按平台模板填写，不要自创。

---

## 一、建仓前的三件事（顺序不能反）

1. **账号绑定**：用报名时登记的邮箱在平台注册并激活，确认能看到"我的赛题/仓库"入口。**12-01 之后不可增换队员**，账号必须在此之前对应到正确队伍。
2. **项目命名与描述**（技术方案第四节硬性要求）：

   | 字段 | 填写内容 |
   | :--- | :--- |
   | 项目名 | `OS应用开发-EulerDoctor`（若平台自动加后缀，按平台生成结果为准） |
   | 项目描述 | `上海应用技术大学，<队伍ID>，<队伍名>，OS应用开发赛道，EulerDoctor` |
   | 可见性 | 按赛制要求（通常为私有或赛项组内可见，以平台说明为准） |

3. **本地仓库先自检再推**：

   ```bash
   bash scripts/precommit_check.sh          # 7 条封版命令，必须 0 ERR
   ```

   > 首次推送前**一定**先提交 `.gitignore`。顺序错了会把 `*.zip`、`*.pdf`、报名材料一起推上去，清理历史要用 `git filter-repo`，非常麻烦。

---

## 一点五、团队 GitHub 协作（2026-12-08 起的主仓库）

队长提供的是**私有** GitHub 仓库 `https://github.com/YukikazeKaede/EulerDoctor`：
未登录访问返回 404 属正常（私有库不暴露存在性），**不是地址错**。

### 接入顺序

1. **把 GitHub 用户名发给队长**（要 `github.com/<name>` 里那段，不是邮箱/显示名）
2. 队长加为 collaborator 后，邮箱里点接受邀请
3. 验证权限：`git ls-remote https://github.com/YukikazeKaede/EulerDoctor.git` 能列出 ref 即通

### 禁止直接 push 或 force push

远端已有队长放入的历史，本地（若按第二节从空仓库建起）是**独立历史**，直接推会：

```
! [rejected] main -> main (non-fast-forward)
```

强推 `--force` 会覆盖队长的工作。正确做法是**以远端为基，把我们的改动作为新提交叠上去**：

```bash
cd ~/work
git clone https://github.com/YukikazeKaede/EulerDoctor.git EulerDoctor_remote
cd EulerDoctor_remote && git log --oneline | head -10     # 先看清远端有什么

# 只覆盖我们确实更新的路径，避免冲掉队长的新改动
SRC=~/work/全国大学生计算机系统能力大赛
for d in edoctor chaos_lab packaging scripts tests docs team_tasks; do
    [ -d "$SRC/$d" ] && rsync -a --exclude __pycache__ "$SRC/$d/" "./$d/"
done
cp "$SRC"/{LICENSE,NOTICE,.gitignore,.gitattributes,pyproject.toml,requirements.txt,README.md} .

git add -A
git commit -m "[feat][merge] 合入队友2阶段三交付：Case3 修复、RPM 1.0.0-2、50 条单测、教学文档与真机截图"
git push origin main
```

`git status` 若显示队长刚推的文件被改动，**先停**，逐个确认保留谁的版本，不要 `git checkout -- .` 一把抹掉。

### 日常协作（每次开工前）

```bash
git pull --rebase origin main      # 先同步，再改
git add -p && git commit -m "[fix][module] 说明"
git push origin main
```

小步提交、每次推前 rebase，是避免"最后一天大合并"的唯一办法。

### 私有仓库的交付风险

私有库评委打不开。若技术方案要求"可访问的仓库地址"，需二选一：
① 把仓库转为 public（提交截止后）；② 同时推一份到竞赛平台 `os.educg.net` 的 GitLab。
**这条要在群里跟队长确认，不要拖到 12-24。**

---

## 二、首次建仓（本地 → 远端）

> **状态：本地已完成（2026-12-08）**。仓库 `main` 分支共 6 个提交、91 个文件，工作区干净，
> `scripts/pre_push_check.py` 全绿。**只剩添加远端并推送**（需要平台仓库地址与账号）。

```bash
cd <项目根目录>

git init -b main
git config core.quotepath false          # 中文文件名在 git status 里正常显示
git config core.autocrlf false           # 关键：防止 .sh 被转成 CRLF（Linux 上会 bad interpreter）
# 先提交 .gitattributes 固定 LF，再提交其余 —— 顺序反了，已有文件会带着 CRLF 进历史

git add .gitattributes            && git commit -m "[chore][git] enforce LF line endings and mark binaries"
git add .gitignore LICENSE NOTICE && git commit -m "[chore][release] add MulanPSL-2.0 license, NOTICE and gitignore"
git add requirements.txt pyproject.toml packaging/ \
                                  && git commit -m "[pkg][rpm] add packaging metadata and RPM spec"
git add edoctor/ chaos_lab/ scripts/ tests/ \
                                  && git commit -m "[feat][ebpf] import tracer, sandbox healer, AI diagnosis, chaos lab and tests"
git add docs/ team_tasks/ README.md openEuler_AI_project_plan.md 回传书_*.md \
                                  && git commit -m "[docs][design] import design docs, teaching guide, screenshots and archives"

git remote add origin <平台下发的仓库地址>
git push -u origin main
```

> 许可证是 **MulanPSL-2.0**（不是 Apache-2.0，早期草稿写错过，已按 05 任务书与主干统一）。

> `[AI-Assisted: ...]` 里写**实际用过的工具名**，不要笼统写"AI"。章程查的是"是否如实披露"，不是"用了多少"。

---

## 三、里程碑提交计划（把历史"补"成演进过程）

评委看的是"过程分"，最后一天一个 `init commit` 等于放弃这 10%。建议按下面的**时间线语义**拆分提交（提交日期可用 `GIT_AUTHOR_DATE` 还原，但**不要伪造未发生的工作**；若历史已丢，就按"导入模块"的方式一次提交并在 commit body 里说明"历史在团队内部仓库，此处为归档导入"）：

| # | 里程碑 | 典型提交信息 | 内容 |
| :---: | :--- | :--- | :--- |
| 1 | 阶段一：契约与骨架 | `[feat][core] scaffold project skeleton and interface contracts A/B/C/D` | `edoctor/__init__.py`、目录结构、`00` 规范 |
| 2 | 阶段一：内核追踪 | `[feat][ebpf] zero-race pipe barrier, fork-tree tracking, sockaddr parsing [AI-Assisted: Claude]` | `ebpf_tracer.py` |
| 3 | 阶段一：事务沙箱 | `[feat][sandbox] whitelist repair primitives with tx snapshot and rollback [AI-Assisted: Claude]` | `healer_sandbox.py` |
| 4 | 阶段二：知识库 | `[feat][ai] 44-entry cross-distro knowledge base with RAG gating [AI-Assisted: DeepSeek]` | `knowledge_base.json` |
| 5 | 阶段二：探针 | `[feat][probe] openEuler dynamic evidence collection (6 categories)` | `openeuler_probe.py` |
| 6 | 阶段二：双引擎 | `[feat][ai] DeepSeek + local fallback with action sanitizer and NONE boundary` | `ai_doctor.py` |
| 7 | 阶段二：靶场 | `[test][chaos] 7 reproducible failure cases with one-shot verify script` | `chaos_lab/` |
| 8 | 阶段三：单测 | `[test][unit] 50 root-free unit tests covering KB, RAG gating and sanitizer` | `tests/` |
| 9 | 阶段三：教学 | `[docs][teaching] 5 OS lab experiments guide (10% teaching score)` | `docs/OS_TEACHING_GUIDE.md` |
| 10 | 阶段三：合规 | `[pkg][rpm] RPM spec, LICENSE/NOTICE, process archive` | `packaging/`、`docs/process/` |
| 11 | 封版 | `[chore][release] freeze v1.0.0 with design doc, screenshots and demo video` | Tag `v1.0.0` |

**提交粒度原则**：一个提交只做一件事。`[docs]` 与 `[feat]` 混在一起会让评审无法判断"代码什么时候写完的"。

---

## 四、Commit Message 规范（前缀取自 05 §5.1）

```text
[feat][ebpf] 一句话说清做了什么
[fix][ai] 修了什么缺陷（可附 issue 号）
[test][unit] 补了什么用例
[pkg][rpm] 打包相关
[docs][design|teaching|compliance] 文档
[chore][release] 版本与冻结
```

正文（可选但推荐）写三行：**为什么改 / 影响面 / 怎么验证**。例如：

```text
[fix][ai] prefer stderr-named lib over interpreter noise when linking

Why: Case 1 首次自愈命中了 _init.cpython-*.so，建错软链导致重跑仍 exit=1
Impact: 仅 _missing_lib() 的候选排序，不改动作白名单
Verify: tests/test_ai_and_probe.py::TestEventTargetRegression 7/7
[AI-Assisted: Claude（初版排序逻辑）, 人工定位并改写]
```

---

## 五、推送前检查（每次都跑，别只跑第一次）

```bash
bash scripts/precommit_check.sh     # 0 ERR 才允许 push
git status --short                  # 确认没有 *.zip / *.pdf / 报名文件 被 add
git diff --cached --stat            # 确认改动范围符合预期
```

若曾误提交密钥：

```bash
# 1) 立即吊销该 Key（DeepSeek 控制台），改代码用环境变量
# 2) 清理历史（需 pip install git-filter-repo）
git filter-repo --path <泄露文件> --invert-paths
# 3) 强制推送并通知全组重新 clone（历史已改写，旧 clone 不能再 push）
```

---

## 六、Release 与交付物

- `.rpm` 二进制包**不进源码树**（`.gitignore` 已屏蔽），通过 **GitLab Release** 附件上传。
- 演示视频链接写进 `README.md`（技术方案硬性要求），不要只放在 Release 描述里。
- Tag 策略：

  ```bash
  git tag -a v1.0.0-rc1 -m "封版候选：截图/视频/PPT 待补"
  git tag -a v1.0.0     -m "最终提交版本：文档与合规齐备"
  git push origin v1.0.0
  ```

  12-21 ~ 12-24 期间只允许改文档错别字，代码冻结；任何代码改动都要重跑 `precommit_check.sh` 与靶场验收。

---

## 七、常见坑

| 现象 | 原因 | 处置 |
| :--- | :--- | :--- |
| `git status` 里中文文件名是 `\344\270\255...` | 默认 `core.quotepath=true` | `git config core.quotepath false` |
| 推上去的 `.sh` 在 Linux 里报 `$'\r': command not found` | Windows 编辑器存成 CRLF | `precommit_check.sh` 第 3 条会拦住；编辑器设 LF |
| 克隆后 `edoctor` 命令不存在 | 没 `pip install -e .` 或没装 RPM | 源码方式用 `python3 -m edoctor.ai_doctor`；或按 `packaging/README.md` 装包 |
| 仓库超限被拒 | 传了 zip/pdf/视频 | 视频走外链；二进制走 Release；`git filter-repo` 清理 |
| `edoctor.cli` 导入失败 | 队友 3 的 `cli.py` 尚未合入 | 先合入再发版；外壳脚本已做回落，不影响诊断功能 |
| `github.com` 上 404，但队长说仓库已建 | **私有仓库**：未登录访问不暴露存在性 | 正常现象，等 collaborator 邀请通过后即可访问；不要去改地址 |
| `schannel: InitializeSecurityContext failed: CRYPT_E_NO_REVOCATION_CHECK` | Windows 证书吊销检查连不上 CA 服务器（常见于代理/受限网络） | `git config --global http.schannelCheckRevoke false`；仍不行改用 SSH：`git remote set-url origin git@github.com:<owner>/<repo>.git`，`ssh -T git@github.com` 验证 |
| `! [rejected] main -> main (non-fast-forward)` | 远端已有历史，本地是独立历史 | **不要 `--force`**；按第「一点五」节 clone 远端后叠加提交 |
