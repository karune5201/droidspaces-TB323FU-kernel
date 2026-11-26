# TB323FU Droidspaces 内核 · GitHub Actions 构建仓库

联想拯救者 Y700 五代（TB323FU / SM8850P canoe）的 GKI 自编内核，只为让
Droidspaces 的容器功能可用：`PID namespace`、`IPC namespace` 这些 GKI 默认
关死的选项全部打开，其余保持与厂商固件二进制兼容。

- 基线：`aosp-mirror/kernel_common @ 1750f757fabea014ecc59d327c0c9d3c15ab1e6d`（Linux 6.12.30）
- 产物 `uname -r`：`6.12.30-android16-5-g1750f757fabe-ab13938768-4k`（与设备当前内核逐字符一致）
- 目标 KMI：`android16-5`，4 KiB 页

## 怎么用

```bash
# 1. 在本目录建仓库
git init -b main
git add -A
git commit -m "TB323FU droidspaces kernel build"

# 2. 推到你的 GitHub（换成自己的仓库地址）
git remote add origin git@github.com:<你的账号>/<仓库名>.git
git push -u origin main

# 3. 打开 Actions → build-droidspaces-kernel → Run workflow
#    输入项保持默认即可（分支 / 提交 / 期望 release 三个默认值就是本机参数）
```

单次构建约 60–120 分钟（4 核 runner，repo sync + kleaf 全量）。

## 产物

| 文件 | 用途 |
| --- | --- |
| `droidspaces-TB323FU-anykernel3.zip` | AnyKernel3 刷机包（你要的那个） |
| `boot_droidspaces_TB323FU.img` | 保留 OEM AVB 签名的 boot.img，**推荐刷这个** |
| `Image` | 裸内核，自己打包/调试用 |
| `kernel_aarch64_dot_config` | 最终 .config，核对选项是否真的生效 |
| `KCONFIG_DIFF.md` | 相对你机器原厂配置的逐项差异 |
| `System.map`、`SHA256SUMS.txt` | 反查符号、校验完整性 |

`boot_droidspaces_TB323FU.img` 只有把原厂 `boot_a.img` 放进 `stock/` 才会产出：
本仓库已放好（96 MB，来自本机备份）。不想让仓库背这个体积就删掉
`stock/boot_a.img`，CI 会自动跳过该步，只出 AnyKernel3。

## 两个包的区别（必读）

这台机器 `verifiedbootstate=green` + `ro.boot.veritymode=enforcing`，即**伪回锁**
（ABL 报 locked，但实际可刷）。这种状态下：

- **AnyKernel3**：靠 `magiskboot` 解包再重打包 boot 分区，重打包后的镜像**不再带
  厂商 vbmeta 签名**。伪回锁的 ABL 会走 chained vbmeta 校验，签名链断了就是一阶段
  init 报 `ERROR_PUBLIC_KEY_REJECTED` 然后无限重启。`anykernel.sh` 里已经把
  `PATCH_VBMETA_FLAG=none`（否则 AnyKernel3 还会去改 vbmeta，破坏更彻底），但这只是
  不加剧，救不回签名。
- **boot.img（推荐）**：`scripts/repack_boot.py` 用原厂镜像做底，只替换内核区，
  厂商 vbmeta 原样保留、只重写不受签名保护的 64 字节 footer。已在本机实测：用原内核
  重打包出来的镜像与原厂分区 **SHA-256 完全一致**（`5173be64…0073`），说明这条路不改
  任何尾部结构。

所以顺序建议：先 `fastboot flash boot boot_droidspaces_TB323FU.img`；
AnyKernel3 留给已经关掉 AVB 校验/真解锁的场景。

刷完立刻验证：

```bash
adb shell uname -r          # 必须还是 6.12.30-android16-5-g1750f757fabe-ab13938768-4k
adb shell dmesg | grep -i "disagrees about version"   # 必须为空，否则厂商 .ko 没加载上
adb shell droidspaces check   # PID namespace / IPC namespace 应变 ✓
```

## 为什么能开、以及哪两项真开不了

GKI 冻结了 `task_struct` 等结构的 kABI，直接开 `CONFIG_SYSVIPC` 会把 `sysvsem`/
`sysvshm` 塞进结构里，所有厂商 `.ko` 的 CRC 全变，加载即拒。本仓库用 Droidspaces
官方的 6.12 kABI 补丁把这些字段挪进 `rt_priority` 与 cacheline 对齐的 `se` 之间那个
28 字节对齐空洞里（`__kabi_ignored` + `packed`），导出符号 CRC 一位不变。

已开（41 项，构建后逐项断言，被 kconfig 静默丢弃就 fail）：

- 必需：`SYSVIPC`、`POSIX_MQUEUE`、`IPC_NS`、`PID_NS`
- 硬件直通：`DEVTMPFS`（不挂载）
- 沙箱：`USER_NS`
- 网络：`MACVLAN`、`IPVLAN`、`VXLAN`、`IP6_NF_NAT`、`IP6_NF_TARGET_MASQUERADE`、
  `NETFILTER_XT_MATCH_ADDRTYPE`、`NETFILTER_XT_MATCH_RECENT`、`NETFILTER_XT_TARGET_CHECKSUM`
- ipset 全套 12 项 + `NETFILTER_XT_SET`（UFW / fail2ban）
- nftables 全套（`NF_TABLES` / `INET` / `NETDEV` / `NFT_NAT` / `NFT_MASQ` / `NFT_CT` /
  `NFT_LOG` / `NFT_LIMIT` / `NFT_COMPAT`）
- `BRIDGE_NF_EBTABLES`、`TMPFS_XATTR`、`TMPFS_POSIX_ACL`

不开（ABI 硬限制，不是漏了）：

| 选项 | 后果 |
| --- | --- |
| `CONFIG_CGROUP_PIDS` | 改 cgroup 结构，无对齐空洞可躲 → `--pids-limit` 不可用 |
| `CONFIG_CFS_BANDWIDTH` | 本机已是 `=y`，动了就破 ABI（保留 stock 值）→ `--cpus` 不可用 |
| `CONFIG_CGROUP_DEVICE` | cgroup controller 家族，ABI 风险，暂不开 |

## 仓库结构

```
.github/workflows/build.yml   CI：repo sync → 打补丁 → kleaf → 断言 → 打包
kernel/droidspaces_defconfig  defconfig fragment（41 项）
kernel/patches/0001..0003     sysvipc kABI 空洞 / 导出 ipc_ns / 保留 rust_helper_from_kuid
scripts/check_config.py       构建后断言 + 生成 config diff
scripts/repack_boot.py        替换 boot 内核，保留 OEM AVB（inplace / shift 两种模式）
ak3/anykernel.sh              AnyKernel3 配置（GKI：内核在 boot，不是 init_boot）
stock/kcfg-tb323fu.txt        本机原厂 .config，用于生成 diff
stock/boot_a.img              本机原厂 boot 备份（可选，96 MB）
```

## 三个容易踩的坑（都已处理）

1. **`-ab13938768` 必须伪造**：`kleaf` 从 `workspace_status.json` 读 `SCMVERSION`，
   CI 里已固定为 `-g1750f757fabe-ab13938768`，否则 release 字符串变了，311 个厂商
   模块全部 `disagrees about version of symbol`。
2. **`rust_helper_from_kuid` 会被 `CONFIG_TRIM_UNUSED_KSYMS=y` 裁掉**：开了
   `USER_NS` 后 `from_kuid()` 变成真函数，树内不再需要该 helper，但 system_dlkm 里
   的 stock `rust_binder.ko` 仍以 CRC `0x143d1b29` 导入它。补丁 0003 保住实现，CI 再
   把符号追加进 `gki/aarch64/symbols/lenovo` 白名单。
3. **内核在 boot，不在 init_boot**：本机 `boot` 是 header v4、`ramdisk_size=0` 的
   kernel-only 镜像，`init_boot` 才是 generic ramdisk。`anykernel.sh` 已按此配置，
   不要套用「有 init_boot 就刷 init_boot」的模板。
