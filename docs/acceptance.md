# SindreLink 产品验收

本文件用于 SindreLinkClient 与 SindreLinkServer 的首个发布候选。只验收 README 中约定的范围。DDNS、静态托管、负载均衡及已去除的功能不进入首版。**截至本清单建立时，以下是测试要求，不是通过记录。**

## 验收顺序

| 阶段 | 必做项 | 可接受的证据 |
| --- | --- | --- |
| 管理基线 | BUILD、ADMIN、DEVICE | Windows 与 Linux 上的实际构建和启动；密钥认证、独立设备凭证、撤销、在线状态、稳定重连、无效配置拒绝 |
| 数据通路 | TCP、UDP、P2P、RELAY | TCP/UDP 双向收发；两台授权机器跨独立网络测试，在客户端与服务端实际核对 XTCP 或 STCP，而不是从延迟猜测 |
| 网站 | WEB、CERT、ACCESS | 独立测试域名；实际 HTTP/HTTPS、WebSocket、SSE；访问控制的允许与拒绝；ACME 首次签发和续期更新记录 |
| 日常使用 | CLIENT、OBSERVE、RESTORE | 干净 Windows 桌面和 Linux 无界面环境、自启动、日志与真实连接状态；备份到新环境恢复并重跑核心用例 |
| 私有组网 | MESH_ENROLL、MESH_BOOT、MESH_DIRECT、MESH_RELAY、MESH_REVOKE、MESH_SOAK | Windows/Linux 干净安装只输入六位码；整机重启、跨独立网络直连与自动中转、撤销、24 小时稳定性分别取证。FRP XTCP/STCP 实测不能替代组网证据。 |
| 发布前 | SOAK 与最终证据审查 | 至少 24 小时，同一候选构建；断线和重启后重新连接，记录资源峰值及配置一致性 |

详细条件以 [验收矩阵](acceptance.json) 为准。运行任何网络测试前确认环境及目标明确由用户授权；测试不改生产 DNS、防火墙或公网端口。固定管理密钥由部署者配置，不把管理密钥下发为设备凭证。日志、截图与公开 CI 不包含密钥、认证头、会话、真实内网拓扑或未脱敏地址。

## 实机测试约定

- **正常链路**：记录两个客户端、FRP 服务端版本和隔离环境编号。使用合成测试数据校验回传内容。测试设备从独立网络发起连接；同机、同 LAN 和模拟器可作为回归，但不得代替跨网 P2P 测试。
- **中转**：在隔离测试环境阻断直连条件，重新发起连接，核对实际中转。记录耗时和降级原因；不承诺旧连接无缝迁移。解除限制后用新连接复验直连。
- **证书**：优先从 ACME staging 开始；续期需观察服务实际切换证书，不能仅凭配置生成或本地自签名判定。正式信任链核验需要独立授权域名。
- **失败恢复**：覆盖网络断开、进程重启、配置无效与恢复失败。失败不得覆盖上一份可用配置、不增加公网暴露。在干净副本做备份、恢复和卸载。
- **发布候选**：记录候选 Git SHA、二进制 SHA256、操作系统/网络环境、依赖版本、真实日志或报告引用。候选 SHA 改变时不得直接沿用旧记录标为通过。

## 记录与检查

把结果保存在团队可访问的验收记录中，不把账号、密钥或私有测试数据提交到公开仓库。记录对象为：

```json
{
  "schema": 1,
  "revision": "0000000000000000000000000000000000000000",
  "results": [
    {"id": "P2P", "status": "pending"}
  ]
}
```

`pass` 条目额外要求同一候选的 `revision`、矩阵指定的 `environment`、UTC `tested_at`、不含凭据的 HTTPS `evidence` 及描述实测结果的 `notes`。其他状态为 `pending`、`blocked` 和 `fail`；省略视为待验收。

私有组网任一条目要标为 `pass`，还需在记录顶层和该条目中各写入同一份 `artifacts`：`server`、`windows_installer` 和 `linux_package` 的实际 SHA-256（64 位小写十六进制）。审核时按证据核对这一候选产物，备用版本、仅构建、同机 DERP 试验和后台重启均不能替代对应实测。

```sh
python scripts/check_acceptance.py --evidence path/to/rc-results.json --revision "$(git rev-parse HEAD)"
```

退出码：0 记录齐全，1 有要求未通过，2 数据无效。脚本不读取链接、不证明实机结果、不发布制品。审核人员仍须核查每个证据链接、测试环境以及结果。PR 中的 Acceptance contract CI 只测试这份记录校验逻辑。
