# guard/ — 更新护栏判定向量（M4.13）

`inputs.jsonl` / `expected.jsonl` / `CASES.md` 原样取自负责人提供的 ProxyAgentKit 开发包 `fixtures/`（50 条合成场景），只作只读数据，包内脚本没有运行。SHA-256 与包内 `SHA256SUMS` 一致：

```
4f7ac551846bbf7c834e0e81602037bea75a2fe20fe42746bc3d84402caece51  inputs.jsonl
e75f3547476c863ea88891d0a160d9ddeab7a5a9f4cd2f2e1f99f710d89ef14f  expected.jsonl
5b9589f492409045c986e0aef54e4d4e4a9f21138e6090122b470fff6489a208  CASES.md
```

`crates/aether-facade/src/guard.rs` 的单元测试 `kit_vectors_match` 把每条输入里的规则换成 `SourceRule`（domain → DOMAIN，suffix → DOMAIN-SUFFIX，keyword → DOMAIN-KEYWORD，cidr → IP-CIDR，port → DST-PORT，transport → NETWORK，default → FINAL），用真正的 `rules.arule` 编译器和匹配器求值，再用产品的判定函数 `judge` 得出结论，逐条比对 `before` / `after` 四个字段和 `status`。期望值不得为了让测试通过而修改。
