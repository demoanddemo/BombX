# plans/

每个里程碑开工前，agent 先写 `M<n>.md`（照 `TEMPLATE.md`），然后**停下等维护者审批**。

- 如果 `scripts/gates/` 里还没有这个里程碑的门禁脚本，就把草案写在 `M<n>/gate_proposal.sh`，维护者审阅后复制过去。门禁目录受保护，agent 不能直接写。
- 计划审批通过后，任务清单就是执行顺序。执行中发现计划需要改，先改计划并在 `STATUS.md` 中注明，再继续。
