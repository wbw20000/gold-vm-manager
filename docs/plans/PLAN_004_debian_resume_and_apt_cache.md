# PLAN_004（v2.1）：Debian 13 母镜像构建——云镜像安全断点续传与零信任 APT 软件包缓存复用

- **日期**：2026-12-08
- **目标版本**：`gold-vm-manager` `v1.7.14` / Build `29`
- **开发分支**：`feat/debian-resume-and-apt-cache`

---

## 一、核心目标与安全架构摘要

1. **云镜像安全断点续传**：
   - 在 `debian_artifacts.py` 内实现平台中立的 HTTP Range 校验原语（不导入仅 POSIX 可用的模块）：强 ETag 校验、`identity` 内容编码检查、`Content-Range` 严格 fullmatch、拒绝 `multipart/byteranges`、`fstat` 并发篡改检测。
   - 单写者互斥通过 `platform_compat.file_lock(cache_dir / f'{artifact.key}.part.lock', blocking=False)` 自我强制。
   - `.part` 仅绑定内容摘要（`artifact_key`、`expected_size`、`hash_algo`、`expected_digest`、`verified_offset`），支持跨镜像源/官方源无缝续传；每写入 8 MiB 及退出前 `os.fsync` 并原子更新 `verified_offset`。
   - 污染前缀自愈：续传拼合后若整文件 pin 摘要不匹配，自动截断清零并在当前候选不带 `Range` 全量重试一次，避免单次损坏导致候选误回退。
2. **零信任持久化 APT `.deb` 软件包缓存**：
   - 持久缓存目录/磁盘统一以 `-o nodev,nosuid,noexec` 挂载，**永不**直接作为 `Dir::Cache::archives`。
   - 客机完成 `apt-get update`（已验签 `InRelease`/`Packages` 就绪）后，通过 `apt-get install --print-uris -qq` 生成本次安装集的权威 `(filename, size, SHA256)` 清单。
   - **Stage-In**：将缓存挂载点中不在清单内的旧版/无关文件直接删除；对命中文件先核验大小后复制到本地 root `0700` 目录 `/var/cache/apt/gvm-stage/`，对本地副本计算 `sha256sum` 并与签名索引核对，一致才原子 `mv` 进入 `/var/cache/apt/archives/`，否则删除并计入 `apt_cache_rejected`。
   - **失败自动回退**：带缓存安装失败时自动 `dpkg --configure -a || true`、清空缓存导入的 `.deb` 并执行无缓存安装回退，记录 `apt_cache_fallback: true`。
   - **Stage-Out 后立即卸载**：安装成功后仅将本次清单内经校验的 `.deb` 原子回写缓存（需剩余空间 ≥ 512 MiB），随后立即 `sync && umount /mnt/gvm-apt-cache`。
   - **macOS 侧**：复用现有 `--share gvm-apt-cache:<dir>:rw`（零修改 `GoldDebianVM.swift`），构建前/后严格扫描子目录、链接、非 `.deb`、条目上限（10,000）与体积上限（1.5 GiB），构建中 1 秒采样遇子目录或 > 2 GiB 立即中止。
   - **Windows 侧**：4 GiB（`4294967296` 字节）稀疏 `qcow2` 缓存盘 + `.dirty` 脏标记重建 + 校验顺序（`qemu-img info` 虚拟大小与未加密 → `debian_launcher._verify_vm_qcow2_backing_chain` → `qemu-img check`）+ QEMU `-drive ...,discard=unmap` & `-device virtio-blk-pci,...,serial=GVMAPTCACHE`（无 `bootindex`）+ 客机 5 重 fail-closed 识别（仅认 `/dev/disk/by-id/virtio-GVMAPTCACHE`、整盘无分区、精确 4 GiB、非根盘/未挂载、`blkid -p` 仅放行空盘无 `-F` 格式化或已有 `ext4 + LABEL=GVM_APTCACHE`）。
3. **白名单清理构建下载缓存接口与并发互斥**：
   - 新增 `POST /api/debian/golden/cache/clear`，在 `self.lock` 下占 `operations['__golden__']` 槽位并获取非阻塞 `build.lock`（冲突返回 `409 busy`）。
   - Windows 优先尝试删除 `apt-cache-amd64.qcow2`（冲突立即 409 不留半删状态），仅按显式白名单删除 Debian 镜像、`.part*` 与 APT 缓存，绝不触碰 `mihomo-*`、`gvproxy*` 或工具回执。
   - 前端「高级」菜单新增「清理构建下载缓存」按钮及二次确认弹窗；诊断事件与 `golden-build.json` 增补 `debian_image_resumed`、`apt_cache_enabled`、`apt_cache_hits`、`apt_cache_rejected`、`apt_cache_fallback`。

## 二、安全不变量与回滚

- `packet_policy.py` 与 `GoldDebianVM.swift` 零修改。
- 生产运行期 VM（macOS `debian_launcher.run_vm` 与 Windows QEMU 运行态）绝不挂载构建缓存目录或 `serial=GVMAPTCACHE` 缓存盘。
- 若回滚至 `v1.7.13`，残留于 `STATE_DIR/debian/cache/` 下的缓存目录与 `.part*` 文件无害，可按需手动清理。
