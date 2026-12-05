# storage-dmcrypt-keyring-state-validator

LUKS 卷更换 keyring 后的 dm-crypt 状态验证器（纯 Python 标准库，兼容 **Python 3.8.2**）。

它把 `mapping / device / keyring entry / suspend / resume / mount / key remove / path`
等输入建模为一条有序事件流，重放后计算**每份 mapping 实际缓存的有效密钥**与
**块设备归属**，识别“两份看起来都有效的映射”，输出冲突映射、错误加密状态和
带依赖顺序的恢复计划，并提供重启（crypttab/fstab）模拟与 unittest 覆盖。

> 本工具是状态验证/推理模型，不调用 `dmsetup`/`keyctl`/`mount`，也不接触真实
> LUKS 卷；密钥用 SHA-256 指纹标识，用于判定缓存密钥与头部权威是否一致。

## 背景场景

`/dev/vda` 上的 LUKS 卷（UUID `LUKS-UUID-7f3a-...`）轮换 keyring：

1. 路径 A 在轮换前打开 `oldmap`，从 `kr-old` 快照旧主密钥 `fp=3e5e0a342c427591`，
   挂载 `/srv/data`。
2. 轮换写入 `kr-new`（新主密钥 `fp=468d2d7cc81cc537`），LUKS 头部权威更新，
   随后 `key.remove kr-old`。**dm 表中的密钥在 create 时已复制进内核，keyring
   替换/删除不会更新旧 mapping**，所以 `oldmap` 仍 active、`status` 正常。
3. 路径 B 经 `/dev/disk/by-id/...` 路径事件用 `kr-new` 打开同一设备得到
   `newmap`（缓存新密钥），并挂载 `/mnt/race` —— 两份映射、两个密钥组、
   同一后端，形成冲突与挂载竞争。
4. 对 `oldmap` 的 `suspend` 因 `/srv/data` 仍挂载而失败（`Device or resource busy`）；
   之后 `/srv/data` 被**晚卸载**，但 `oldmap` 本身仍在。

内置场景文件：[`examples/rotation_conflict.json`](examples/rotation_conflict.json)，
由 [`dmcrypt_validator/scenarios.py`](dmcrypt_validator/scenarios.py) 生成，测试与
示例共享同一份事实。

## 运行测试

```bash
python -m unittest -v
```

覆盖 26 个用例，分三组：

- `tests/test_key_rotation.py`：密钥轮换缓存语义、指纹一致性、`key remove`
  不驱逐已缓存密钥、仅口令槽轮换（主密钥不变）时判定为同密钥重复而非分歧、
  示例 JSON 与工厂一致。
- `tests/test_mount_race.py`：挂载竞争、同挂载点叠挂、suspended 上挂载、
  suspend/resume 往返、suspend 失败与 busy 持有者、旧 mapping 晚卸载使恢复步骤
  标记 `satisfied`、按恢复计划重放事件后冲突清零（含“未晚卸载则先 umount”分支）、
  在晚卸载前的事件前缀上定位竞争时刻。
- `tests/test_reboot.py`：正确 crypttab 重启后单映射健康；残留双 crypttab
  （旧 keyfile + 新 keyring）重启复现密钥分歧；重启丢弃运行时 mapping/keyring；
  重启冲突按计划恢复；未知 keyring 源产生诊断。
- `tests/test_cli.py`：文本/JSON 输出、冲突场景退出码 1、`--at 14` 前缀可见
  `MOUNT_COMPETITION`、`reboot` 子命令、裸路径参数。

## 命令行

```bash
# 验证内置冲突场景（有严重/错误时退出码为 1；--no-fail 强制 0）
python -m dmcrypt_validator validate examples/rotation_conflict.json
python -m dmcrypt_validator validate examples/rotation_conflict.json --json
python -m dmcrypt_validator validate examples/rotation_conflict.json --at 14 --json
python -m dmcrypt_validator validate examples/rotation_conflict.json --keep newmap

# 按场景 persistence(crypttab/fstab) 模拟重启后再验证
python -m dmcrypt_validator reboot examples/rotation_conflict.json --json

# 重新生成示例 JSON
python -m dmcrypt_validator example examples/rotation_conflict.json
```

文本报告包含五段：每份 mapping 的有效密钥与块设备归属、冲突映射、错误加密状态、
按严重度排序的 findings、带编号/命令/依据/状态的恢复顺序。

## Python API

```python
from dmcrypt_validator import load_scenario, replay_scenario, analyze

scenario = load_scenario("examples/rotation_conflict.json")
state = replay_scenario(scenario)          # 重放 events（含可选 devices/keyring 种子）
report = analyze(state, persistence=scenario.get("persistence"))

print(report.summary)
for view in report.mapping_views:
    print(view["name"], view["key_fp"], view["key_verdict"],
          view["backing_canonical"], view["active_mountpoints"])
for conflict in report.conflicts:
    print(conflict["kind"], conflict["mappings"], conflict["key_groups"])
for step in report.recovery:
    print(step["order"], step["status"], step["action"], step["command"])
```

恢复计划可转回事件并在状态机上重放，验证“恢复后干净”：

```python
from dmcrypt_validator import build_recovery_plan, plan_to_events, replay
plan = build_recovery_plan(state)
fixed = replay(scenario["events"] + plan_to_events(plan))
assert analyze(fixed).summary["healthy"]
```

## 输入事件协议

事件为 JSON 对象列表，`type` 支持点分/别名形式（如 `key.remove`、
`dmsetup.suspend`、`mapping.create`），未知类型记为诊断而不中断重放。

| 事件 | 关键字段 | 语义 |
| --- | --- | --- |
| `device.add` / `device.key-rotate` / `device.remove` | `id`、`paths[]`、`luks_uuid`、`header_key_fp` | 注册后端块设备与 `/dev/disk/by-*` 别名；轮换 LUKS 头部权威密钥 |
| `keyring.add` / `keyring.replace` | `id`、`description`、`key`(hex) 或 `key_fp`、`serial`、`device` | 注册/更新 keyring 条目及当前密钥指纹 |
| `key.remove` / `keyring.remove` | `entry`(id/description/serial) | 标记条目移除；不影响已缓存密钥的 mapping |
| `keyring.passphrase-rotate` | `entry`、`passphrase`/`passphrase_fp` | 仅改口令指纹，卷密钥不变（模拟 key-slot 换口令） |
| `mapping.create` | `name`、`backing`(设备或别名)、`keyring` 或 `key`/`key_fp`、`devnode`、`dm_uuid`、`dev_major/minor`、`via_path` | 创建 dm 映射并**快照有效密钥** |
| `mapping.remove` | `name`/`mapping` | 移除映射；仍有活动挂载时记录诊断 |
| `suspend` / `resume` | `mapping`、`ok`、`error` | 记录命令结果；`ok:false` 生成失败尝试且映射保持 active |
| `mount` / `umount` | `mapping`/`mountpoint`、`fstype`、`options` | 挂载记录保留历史；umount 标记晚卸载 |
| `path` | `path`、`action`(add/change/resolve/remove)、`target`、`mapping` | udev/路径事件，维护别名→规范设备索引 |

场景顶层还可有 `persistence.crypttab[]` 与 `persistence.fstab[]`，供
`simulate_reboot` 与恢复规划使用。

## 判定规则与错误码

- **有效密钥**：`Mapping.key_fp` 是 create 时从内联材料或 keyring 条目解析出的
  快照；之后 keyring 变更只影响 `KeyringEntry.key_fp`。
- **块设备归属**：所有 `backing`/`path` 引用经 `path_index` 与 `Device.paths`
  规范化到 `Device.id`（如 `/dev/disk/by-uuid/<uuid>` → `/dev/vda`）。
- **密钥判定**：与 LUKS 头部 `header_key_fp`（无头部时回退到唯一 present keyring
  条目）比较，得到 `match / stale / unverified / unresolved-key`。

| 代码 | 级别 | 含义 |
| --- | --- | --- |
| `ENC_KEY_DIVERGENCE` | critical | 同一后端多映射缓存不同密钥 |
| `CONFLICT_DUAL_MAPPING` | error | 同一后端存在 ≥2 份活动映射 |
| `ENC_STALE_CACHED_KEY` | error | mapping 缓存密钥落后于头部权威 |
| `ENC_KEY_UNRESOLVED` | error | mapping 无法解析有效密钥 |
| `KEYRING_HEADER_DESYNC` | error | keyring 当前密钥与 LUKS 头部不一致 |
| `MOUNT_COMPETITION` | error | 不同映射在同一后端上各有活动挂载 |
| `MOUNTPOINT_OVERMOUNT` | error | 同一挂载点被多映射重复挂载 |
| `MOUNT_ON_SUSPENDED` | error | 挂载位于 suspended 映射 |
| `MOUNT_ON_REMOVED_MAPPING` | error | 挂载指向已移除映射 |
| `MAPPING_REMOVED_WITH_HOLDERS` | error | 映射仍有挂载时被移除 |
| `KEYRING_ENTRY_REMOVED` | warning | 条目已移除但旧 mapping 靠缓存继续工作 |
| `KEYRING_CACHE_DRIFT` | warning | keyring 已轮换而 mapping 保留旧密钥 |
| `SUSPEND_ATTEMPT_FAILED` | warning | suspend 失败且最后一次未成功 |
| `PATH_UNRESOLVED` / `PATH_MAPPING_BACKING_MISMATCH` | warning | 路径无法解析或与映射后端不一致 |
| `INPUT_DIAGNOSTIC` | error | 事件流处理诊断（未知类型、引用缺失等） |

设备加密状态：`OK / DIVERGENT / DUPLICATE / STALE / UNVERIFIED / NO_MAPPING`。

## 恢复顺序（规划器输出）

1. 卸载退役映射上的所有挂载（晚卸载已记录则标记 `satisfied`，不重复执行）；
2. 在持有者释放后重试 `suspend`（携带上次失败原因；失败不可强制移除）；
3. `dmsetup remove`（或 `cryptsetup close`）退役映射；
4. 清理仅被退役映射引用的 keyring 条目（存活映射仍引用的保留）；
5. 必要时 `resume` 存活映射；
6. 先 `dmsetup table`/`cryptsetup status`/`findmnt` 验证密钥指纹与唯一归属；
7. 把业务挂载点迁回密钥一致的存活映射；
8. 固化 `/etc/crypttab`、`/etc/fstab` 并重启复验（`reboot` 子命令/测试覆盖）。

## 目录结构

```
dmcrypt_validator/
  keys.py        # SHA-256 密钥指纹
  model.py       # 状态实体与 finding 代码
  engine.py      # 事件归一化、状态机、路径规范化、权威密钥解析
  analyzer.py    # 有效密钥/归属/冲突/加密状态/findings
  recovery.py    # 有序恢复计划与 plan→事件
  reboot.py      # PersistentConfig 与重启模拟
  scenarios.py   # 内置冲突场景工厂
  report.py      # 中文文本/JSON 渲染
  cli.py         # validate / reboot / example
  __main__.py
examples/rotation_conflict.json
tests/           # 26 个 unittest（轮换/挂载竞争/重启/CLI）
```

## Python 版本说明

代码仅使用标准库，语法限制在 Python 3.8 可用子集（使用 `typing.Optional/List/Dict`
与 `from __future__ import annotations`，未使用 3.9+ 的内置泛型、`match`、
`removeprefix` 等）。当前容器内解释器为 Python 3.14，测试在该解释器下全部通过；
在 Python 3.8.2 环境直接执行 `python -m unittest` 即可。
