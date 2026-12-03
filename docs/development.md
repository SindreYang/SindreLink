# v0 开发说明

当前分支为工程骨架与功能初版，不是生产发布。使用 Go 标准库，官方 frps、frpc 与 Caddy 暂作为可执行文件依赖（放 PATH 或配置绝对路径）。选择支持 XTCP fallbackTo 的同版本 frp。版本固定、打包与真实回归仍需完成。

## 使用
1. go build -o SindreLinkServer ./cmd/server；go build -o SindreLinkClient ./cmd/client。
2. 复制 examples/server.json 为 server.json，修改域名、32 字符以上随机密钥、证书、私钥及二进制路径；服务端必须使用有效 HTTPS 证书。示例占位符不得用于实际部署。
3. SindreLinkServer -config server.json。开放管理端口 8443、FRP 7000、需要的 TCP/UDP 公网映射；网站用 80/443。不要开放 17001 或 Caddy 管理端口 2019。
4. 客户端复制 examples/client.json，提供可信 CA PEM 文件，运行 SindreLinkClient -config client.json。身份文件及配置需限制本机访问权限。
5. 访问 https://域名:8443 输入密钥。添加 TCP/UDP 或私有 TCP 服务。私有服务从指定访问设备的 127.0.0.1:访问端口连接。
6. 网站上游可以是服务端可访问的地址或已明确发布的 TCP 映射。网站专用私有上游、路径规则、访问保护及证书状态仍待实现；不要把敏感服务映射为公网端口。

## 验收边界
- 当前 UI 显示配置启用与客户端进程反馈，不等同于代理健康、P2P 成功或真实流量。
- CLI 后台可由系统服务管理；桌面窗口、托盘、开机自启动安装程序尚待实现。
- FRP 子进程配置变更采用验证后重启，已有连接会中断；需改进热更新。
- 管理端短时故障不主动停止已运行的 frpc；重启时离线启动缓存、可靠回滚仍待实现。
- 设备撤销拒绝后续管理同步、FRP 登录/心跳/新代理等操作；已有连接即时关闭仍待验证。更改管理密钥不会自动清除磁盘中设备凭证，需实现完整轮换。
- 网络诊断、流量、网站密码及 IP 限制、完整备份恢复尚待实现。当前仅提供脱敏导出和基础日志。
- 测试覆盖配置与授权基本逻辑；真实 FRP TCP/UDP、XTCP/STCP、Caddy HTTPS、跨平台 GUI 必须另做集成测试。
