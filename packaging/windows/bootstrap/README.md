# Windows 单文件试用安装候选

该目录把已经校验的 Windows 试用 ZIP 封装为 `SindreLinkSetup.exe`。安装需通过正常 Windows 权限提示，在受限的 Program Files 临时目录展开固定的文件列表，然后用系统自带 Windows PowerShell 5.1 运行现有安装器。不会改变 PowerShell 执行策略，不会覆盖已有 Tailscale 配置。安装成功后以普通用户打开 `Program Files\SindreLink\SindreLinkDesktop.exe`。

`.github/workflows/windows-mesh.yml` 在一次性 Windows VM 构建并尝试实装。该候选没有 SindreLink 代码签名，也不自动上传或发布。VM 中的静默启动只覆盖安装路径，不能替代 Windows 用户实际双击后的权限提示、SmartScreen 和真实入网验收。企业策略限制脚本运行时应保持原有策略，不为安装而放开。

可独立运行归档边界测试：
```sh
go test -tags=installer_test ./packaging/windows/bootstrap
```
