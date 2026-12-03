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

## 第二批实现
- desktop 子模块提供 Fyne 小窗口、托盘、浏览器管理入口、后台 agent 启停。与 CLI 共用 agent 核心，不需要同时运行 CLI。桌面依赖未纳入 headless Go 模块。
- 设备凭证哈希与管理密钥绑定，改变管理密钥后旧设备需删除本地 identity.json 并重新授权；不承诺已有连接即时断开。
- Web 可导入脱敏备份以恢复穿透和网站配置，仅对已存在的设备生效；诊断页展示管理 API 往返耗时与状态，不是 P2P 实测。
- 开机启动安装、网站密码/IP 限制、流量/直连实测及上游依赖打包仍未实现。

## 第三批实现
- 桌面端新增当前用户登录时启动设置（Windows 注册表 Run、Linux XDG autostart、macOS LaunchAgents）；不同桌面环境需实测，非系统服务级开机启动。
- 网站支持可选访问 IP/CIDR 和 bcrypt 密码哈希（用户名 link；使用 caddy hash-password 生成哈希）。导出的备份包含网站密码哈希，需保密。IP 限制匹配直连 Caddy 的地址，不信任任意代理转发头。
- 新增管理鉴权/设备撤销单测及 Linux 真实 FRP TCP、UDP、STCP 和 auto 模式连通测试，固定测试 frp v0.65.0。auto 测试不等同于跨 NAT 直连验证。
- FRP 与 Caddy 依赖仍需单独准备；网站私有上游、实际 P2P/流量统计、日志聚合、跨平台 GUI 构建及打包待验收。
