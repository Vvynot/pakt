# 正式监听服务管理员部署模板

本目录只提供待审模板，不会安装、启用或启动服务。正式工作台只对 `remote-host` 和 `remote-host-ts` 调用固定的 `/usr/local/libexec/protocol-analyzer/activate-listener`；其他主机只能连接已有 agent。该助手仅通过 `sudo -n` 启动指定 unit，不依赖新版 Polkit。没有管理员预先部署并授权该特定动作时，应显示服务缺失或启动权限不足。

管理员在明确确认捕获范围、数据保留及访问主体后，才考虑部署：

1. 审计并构建与客户端兼容的 agent；将二进制及其父路径放在 root 所有且非普通用户可写的位置，核验摘要。模板中的 `/usr/local/libexec/protocol-analyzer/protocol-analyzer-agent` 是目标路径，不是已部署事实。固定 bridge 使用原有项目路径，需确认其协议兼容且客户端连接与服务使用相同 state。
2. 将 `REPLACE_INTERFACE` 替换为明确获准的单个宿主接口（最多 15 个 ASCII 字符，字母、数字、点、下划线或连字符）；不要省略 `--capture-interface`，因为空名单表示所有支持的接口。禁止以隔离演示 `pa21a` 冒充宿主接口。若要开放多个接口，逐个审核并显式添加参数。
3. 核对 state 为 `analyst` 私有 0700，现有状态及历史录制不会被其他运行中的代理占用。服务与 bridge 同为 `analyst`，保留现有锁与 0600 socket；启动可能恢复并改写以前未完成会话的恢复凭证。考虑现有文件占用、512 MiB 总配额、32 MiB 分段和 12 分钟最长运行时间；额度耗尽会提前停止。停止前允许 agent 正常封存，异常或强制停止只能声称已提交前缀。
4. 管理员审计 `activate-listener.template` 并将其安装为 root 所有、普通用户不可写的 `/usr/local/libexec/protocol-analyzer/activate-listener`，同时保护全部父目录。助手拒绝任何参数，唯一特权调用为 `/usr/bin/sudo -n -- /usr/bin/systemctl --no-ask-password start protocol-analyzer-listener.service`。管理员审阅并以 `visudo` 校验 `protocol-analyzer-listener.sudoers.template`，仅将其中针对 `analyst` 的完整字面命令作为最窄的 NOPASSWD 授权；不得使用通配、SETENV、宽泛 systemctl 规则或额外管理权限。该授权允许 analyst 直接执行同一字面命令，助手不是对 analyst 的额外安全边界。考虑其他 sudoers 规则的合并效果，部署后必须核验实际有效权限。不要修改文件 capabilities 或网络配置；本仓库操作不安装任何系统配置。部署系统 unit 后不设置开机自启。
5. 部署前验证 systemd 版本及每条隔离选项受支持；检查 `systemd-analyze verify` 和实际运行身份。运行中核对 `/proc/<pid>/status` 的 effective/bounding/ambient capabilities 仅包含 `CAP_NET_RAW`，无 `CAP_NET_ADMIN`；验证进程确处宿主网络命名空间且文件系统写入仅限指定 state。验证未授权账号、伪终端和非交互 SSH 均不能越权启动或操作，已授权账号只可启动该 unit。确认正常退出、超时、重复启动、冲突锁、旧 session 恢复以及未授权接口拒绝行为。不得将静态模板视为这些测试已通过。

本方案的 AF_PACKET 接口会观察选定接口上的实际流量，包括可能被捕获的 SSH 控制流量；真实采集只在有权查看的网络和明确批准的范围中执行。`ip -j link show` 只读预查不能证明抓包权限或服务接口白名单。当前仓库没有部署或真实宿主网卡捕获验收记录。

授权边界是目标 Linux 主机上的 `analyst` 账号，而不是某个桌面窗口或特定进程：该账号下能访问私有 socket 的进程都可能发起现有协议允许的操作；不要向不可信主体共享该账号。当前模板不提供逐客户端身份验证或捕获过滤授权。
