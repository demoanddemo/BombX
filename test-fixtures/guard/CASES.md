# 50 个合成场景

| ID | 情景 | 预期 |
| --- | --- | --- |
| T01 | 工作规则被删除，落入直连 | BLOCK |
| T02 | 家庭存储维持直连 | UNCHANGED |
| T03 | 会议切换到允许的备用线路 | CHANGED |
| T04 | 缺少内网解析快照 | UNKNOWN |
| T05 | 条件未命中后误走直连 domain | BLOCK |
| T06 | 条件未命中后误走直连 suffix | BLOCK |
| T07 | 条件未命中后误走直连 keyword | BLOCK |
| T08 | 条件未命中后误走直连 cidr | BLOCK |
| T09 | 条件未命中后误走直连 port | BLOCK |
| T10 | 条件未命中后误走直连 transport | BLOCK |
| T11 | 首条命中拒绝，后面的例外无效 domain | BLOCK |
| T12 | 首条命中拒绝，后面的例外无效 suffix | BLOCK |
| T13 | 首条命中拒绝，后面的例外无效 keyword | BLOCK |
| T14 | 首条命中拒绝，后面的例外无效 cidr | BLOCK |
| T15 | 首条命中拒绝，后面的例外无效 port | BLOCK |
| T16 | 首条命中拒绝，后面的例外无效 transport | BLOCK |
| T17 | 解析上游不在允许范围 external | BLOCK |
| T18 | 解析上游不在允许范围 system | BLOCK |
| T19 | 组名相同但固定出口变化 provider-b/01 | BLOCK |
| T20 | 组名相同但固定出口变化 provider-a/02 | BLOCK |
| T21 | 组名相同但固定出口变化 None | BLOCK |
| T22 | 会议出口改到未授权线路 | BLOCK |
| T23 | 已知违规优先于缺失证据 | BLOCK |
| T24 | 保留原线路 domain | UNCHANGED |
| T25 | 保留原线路 suffix | UNCHANGED |
| T26 | 保留原线路 keyword | UNCHANGED |
| T27 | 保留原线路 cidr | UNCHANGED |
| T28 | 保留原线路 port | UNCHANGED |
| T29 | 保留原线路 transport | UNCHANGED |
| T30 | 第一条不命中，第二条仍选工作组 domain | UNCHANGED |
| T31 | 第一条不命中，第二条仍选工作组 suffix | UNCHANGED |
| T32 | 第一条不命中，第二条仍选工作组 keyword | UNCHANGED |
| T33 | 第一条不命中，第二条仍选工作组 cidr | UNCHANGED |
| T34 | 第一条不命中，第二条仍选工作组 port | UNCHANGED |
| T35 | 第一条不命中，第二条仍选工作组 transport | UNCHANGED |
| T36 | IPv6 命中允许线路 | CHANGED |
| T37 | IPv6 范围外使用允许的兜底 | CHANGED |
| T38 | 解析切到允许的系统上游 | CHANGED |
| T39 | 同组切换到未固定的新成员 | CHANGED |
| T40 | 使用等价的快照解析结果 | UNCHANGED |
| T41 | 允许的拦截规则生效 | CHANGED |
| T42 | 缺 IP，不能跳过前置规则 192.0.2.0/24 | UNKNOWN |
| T43 | 缺 IP，不能跳过前置规则 2001:db8::/32 | UNKNOWN |
| T44 | 缺 IP，不能跳过前置规则 198.51.100.0/24 | UNKNOWN |
| T45 | 缺 IP，不能跳过前置规则 203.0.113.0/24 | UNKNOWN |
| T46 | 缺 IP，不能跳过前置规则 2001:db8:4::/48 | UNKNOWN |
| T47 | 解析快照缺失 work | UNKNOWN |
| T48 | 解析快照缺失 meet-b | UNKNOWN |
| T49 | 解析快照缺失 direct | UNKNOWN |
| T50 | 解析快照缺失 meet-a | UNKNOWN |
