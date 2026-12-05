## 关联任务

Closes #<Issue编号>

> 提示：填写 `Closes #编号` 后，当本 PR 合并时，GitHub Project 看板中对应的任务卡片会自动流转至 `Done`。

## 变更摘要

- 修改原因与核心内容：
- 涉及文件列表：

## 文件所有权与大赛合规自查

- [ ] 仅修改本人名下独占文件（符合 `team_tasks/00_团队协作与接口总规范.md` 与 `05` 阶段三矩阵）
- [ ] Commit Message 遵循规范前缀（`[feat][ebpf]` / `[feat][ai]` / `[feat][ui]` / `[test][unit]` / `[docs][teaching]` / `[pkg][rpm]`）
- [ ] 若本 PR 涉及 AI 辅助编写，已在 Commit Message 附加 `[AI-Assisted: ...]` 并同步记录至 `docs/AI_usage_disclosure.md`
- [ ] 确认未包含 API Key（`sk-...`）、个人证件/隐私文件（`报名文件/`、`反馈/`、`*.zip`、`*.pdf`）或未清理临时构建产物

## 验证结果

- [ ] 已运行 `python3 scripts/pre_push_check.py` 且全部通过
- [ ] 已运行 `python3 -m unittest discover -s tests -p "test_*.py" -v`（如有单测）
- [ ] （如涉及系统/内核/Web 实测）已在 openEuler 24.03 VM 验证，运行架构：`x86_64` / `AArch64`（请注明）
