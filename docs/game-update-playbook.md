# UnlockerIsland 游戏修改机制与版本适配手册

本文是 `Snap.Hutao.Remastered.UnlockerIsland`（下称 Island）的标准化说明：它改了什么、怎么改、每个值来自哪里、游戏升到新版本（如 7.4）时按什么顺序更新并验证。所有结论以 `src/Snap.Hutao.Remastered.UnlockerIsland/` 源码为准（本文标注了文件与行号）。

> 注意：`CLAUDE.md` 中「Constants.cpp 的 `*Pattern` 是死代码、偏移全硬编码」的说法已过时。现行代码在 `hook/Hooks.cpp:243` 的 `ResolveOffsetsFromPatterns()` 里用 `Scanner::Scan` 逐条扫描 `Constants.cpp` 的特征码解析全部偏移。

## 1. 运行链路总览

```
宿主进程 (Snap.Hutao.Remastered / FullTrust)
  └─ 创建共享内存 4F3E8543-40F7-4808-82DC-21E48A6037A7 (HookEnvironment)
       └─ 注入 Island DLL → DllMain(PROCESS_ATTACH) → WorkerThread
            ├─ OpenFileMappingW + MapViewOfFile → g_pEnv
            ├─ 找 YuanShen.exe / GenshinImpact.exe 模块 → g_hModule
            ├─ MH_Initialize()
            ├─ SetupHooks()
            │    ├─ ProvideOffsets ? 使用宿主给的偏移 : ResolveOffsetsFromPatterns()
            │    ├─ ResolveCatherineOffsetsFromPatterns() / ResolveLegacyPaimonMenuOffsetsFromPatterns()
            │    ├─ 注册 21 个 IFunction 并 Initialize()（各自 MH_CreateHook / Patch）
            │    └─ 主钩子: SetFov(MasterHookSetFov) / SetUid / GameUpdate / SetWaterMaskUID
            └─ MH_EnableHook(MH_ALL_HOOKS) → 写回 g_pEnv->Offsets 与 State
```

- `dllmain.cpp:22-54`：`DllMain` 仅 `PROCESS_ATTACH` 时创建 `WorkerThread`；卸载时 `MH_DisableHook(MH_ALL_HOOKS)`、`MH_Uninitialize`、`State=Stopped`、`UnmapViewOfFile`。
- `dllmain.cpp:56-178`：WorkerThread。`InitializeHookEnvironment()` 打开共享内存映射，`Size`/`State=Started`；找不到两个游戏模块之一则 `State=Error`；`MH_Initialize()`；`DebugMode` 时开控制台打印全部 `HookEnvironment` 字段；`SetupHooks()`；`MH_EnableHook(MH_ALL_HOOKS)`。
- `HookEnvironment.h:7-47`：**ABI 禁止改布局**。字段顺序即共享内存布局，外部宿主（`Snap.Hutao.Remastered` 的 `GameIslandInterop.cs`）按同一结构读写。

## 2. 偏移从哪来：三种来源

1. **特征码扫描**（默认，`ProvideOffsets == FALSE`）：`SetupHooks()` 调用 `ResolveOffsetsFromPatterns(*offsets)`（`hook/Hooks.cpp:243-355`），先 `ZeroMemory`，再扫描 `Constants.cpp` 中的全部 `*Pattern`。
2. **宿主直接提供**（`ProvideOffsets == TRUE`）：直接使用 `g_pEnv->Offsets` 里宿主填好的 RVA，跳过 `ResolveOffsetsFromPatterns`；但凯瑟琳与派蒙菜单两组仍会“只补 0 值”地扫一遍（`hook/Hooks.cpp:365-389, 539-576`）。
3. **兜底/历史**：`Constants.h` 末尾 `extern g_ChinaOffsets/g_OverseaOffsets` 只有声明，`src/` 内无定义、无引用；`Test` 注入工具里的 7.1 硬编码偏移在 `ProvideOffsets` 未设时不会生效。

`Scanner::Scan(signature)`（`utils/Scanner.cpp:37-144`）：用 `GetModuleInformation` 取模块镜像，`VirtualQuery` 遍历 `MEM_COMMIT` 且非 `PAGE_GUARD` 的可读/可执行区，最长固定字节块 `memchr` 锚定，返回**第一个**命中；`Scan(cn, os)`（`:146-162`）按模块文件名是否含 `GenshinImpact.exe` 选串。`ResolveRelative(instruction, offset, instrSize)`（`:164-179`）= `*(int32*)(instruction+offset) + instruction + instrSize`。`ReadFieldOffset`（`:181-194`）读 4 字节小端。`MemoryUtils.cpp`：`GetFunctionAddress(offset)=g_hModule+offset`，`GetVirtualAddress(addr)=addr-g_hModule`。

### 2.1 解析方式分类

| 方式 | 代码位置 | 说明 |
|---|---|---|
| 直接地址 | `ResolveOffsetsFromPatterns` 的 `ScanDirect`（`Hooks.cpp:248-253`） | 签名命中处就是函数入口，转 RVA 存字段 |
| 相对调用目标 | `scanInputSwitch`（`:256-273`）、`ScanRel`（`:303-312`） | 命中处是 `call rel32` 等指令，`ResolveRelative` 得到目标函数 RVA |
| 输入设备上下文 | `scanInputSwitch` | 从签名处解析静态字段表（`:262`）、实例偏移（`:266` 读 +10）、目标调用（`:263`）；`UnityUtils.cpp:70-95` 用它们 `SwitchInputDevice(fn, device)` |
| 函数内 E8 定位 | `ScanPlayerDiveMosaic`（`:141-177`） | 用 `RtlLookupFunctionEntry` 限定调用方范围，取最后一个指向 `DisplayEffect` 的 `E8`；补丁地址是该调用点 |
| 指令模式派生 | `FindResinListFieldOffset`（`:181-207`）、`FindDialogueCooldownJump`（`:211-234`） | 在函数前 `0x60` 字节内找 `48 8B 8E disp32 48 85 C9 74/0F 84` 得字段位移；找 `0F 2E modrm disp32` 后紧跟 `76`/`0F 86` 得分支地址 |
| 固定偏移读值 | `ClosePage`（`:321-325`） | `ReadFieldOffset(Scan(ClosePageCallerPattern), 0x23)`，7.3 CN = `0x310`；**当前无功能使用该字段**（`InLevelClockPageSpeedUp` 直接用 `Scanner::Scan(InLevelClockPageClosePagePattern)` 的绝对地址，7.3 CN = `0xD0723F0`） |
| UIEntryConfig 指令序列 | `MatchesUIEntryConfigAccess` / `TryResolveUIEntryConfigAccess`（`:419-537`） | 在 `SetupPaimonConfig` 前 `0x600` 字节内匹配 `48 8B 05 disp32`（静态块）→ `48 8B 80 disp32`（静态字段）→ 空检查/分支 → `(48|4C) 8B modrm&0xC7==0x40 disp8`（entryConfigs） |

### 2.2 两服特征码选择

`Constants.cpp` 中成对的 `XxxPattern` / `XxxPatternOversea`：运行时按模块名自动选择（CN 用前者，OS 用后者）。`ResolveCatherineOffsetsFromPatterns` 则先扫 CN 串，未命中再扫 OS 串（仅补 0 值）。派蒙 actor 访问（`UnityUtils.cpp:12-35`）按 `g_pEnv->IsOversea` 分支：CN 用 `ActorManagerGetGlobalActorCallPattern`（`site` +3/+7 → 静态表，+19 读字段，+28 解析 `GetGlobalActor`）；OS 用 `ActorManagerAccessPatternOversea` + `GetPaimonEntityPatternOversea` + `GetActorByEntityPattern`。

## 3. 主钩子与每帧调度

| 钩子 | 目标偏移字段 | 处理 |
|---|---|---|
| `MasterHookSetFov` | `Offsets.SetFov` | `gameUpdateInit=true`；`DispatchUpdate()`（遍历 `g_functions` 中 `IsEnabled()` 的 `OnUpdate()`）；若 `changeFovValue>30.0f && EnableSetFov && !CheckResistInBeyd()` 则改写参数为 `FieldOfView`；调原 `originalSetFov` |
| `HookSetUID` | `Offsets.SetUid` | 把 uid 写入 `g_pEnv->Uid`，调原 |
| `HookGameUpdate` | `Offsets.GameUpdate` | 刷新 resist 缓存；若还没找到 Unity 主窗口则 `InitializeWndProcHooks()`；`Task::Tick()`；调原 |
| `HookSetWaterMaskUID` | `Offsets.SetWaterMaskUID` | `CacheResistState(text)`（见 §5）；调原；`HidePlayerInfo::HideUidWatermark()` |

`DispatchUpdate()`（`Hooks.cpp:125-139`）是唯一的每帧更新入口：先 `CheckResistInBeyd()`，更新 `isResistedLastFrame`，再对每个 `IsEnabled()` 的功能调 `OnUpdate()`。`Task::RunLater/Tick`（`utils/Task.cpp`）用于派蒙消失后的延迟重显等。

## 4. 21 个 IFunction 的修改方式

| 功能（文件） | 目标偏移/特征码 | 修改手段 | 开关与 resist |
|---|---|---|---|
| `FovOverride` | `SetFov` | 不单独挂钩；由 `MasterHookSetFov` 改写 float 参数 | `EnableSetFov`；resist 时不改 |
| `DisablePlayerPerspective` | `PlayerPerspective` | `MH_CreateHook`，启用且非 resist 时直接 return | `DisablePlayerPerspective` |
| `DisablePlayerDiveMosaic` | `PlayerDiveMosaic`（call 点） | 目标首字节非 `E8` 则 MinHook，`E8` 则 `Patch` 写 `B8 00 00 00 00`（mov eax,0）5 字节；`OnUpdate` 按开关 `SetIsPatched` | 恒 `IsEnabled`，看 `DisablePlayerDiveMosaic` |
| `DisableFog` | `SetFog`（原生 setter） | 不挂钩；每帧 `OnUpdate` 调 `setFog(!DisableFog)` | `DisableFog`；不查 resist |
| `EnableSetFps` | `GetFps` / `SetFps` | hook `GetFps`→`HookGetFrameCount`（原值取整到 60/45/30）；`OnUpdate` 调 `setFrameCount(60 或 TargetFps)` | `EnableSetFps`；resist 时锁 60 |
| `RemoveTeamProgress` | `OpenTeam` / `OpenTeamAdvanced` / `CheckEnter` | hook `OpenTeam()`；启用且 `OpenTeamAdvanced` 存在时调 `OpenTeamAdvanced(false)` 并 return，不走原函数 | `RemoveTeamProgress` |
| `HideQuestBanner` | `QuestBanner`（SetupView） | hook 后先调原；启用时 OS 用 `FindGameObject(QUEST_BANNER_PATH)+setActive(false)`；CN 读 `pThis+0x2C0` 得 page，再读 `page+0xC8` 得 banner，`setActive(banner,false)` | `HideQuestBanner` |
| `DisableCameraMove` | `CameraMove` | hook；启用且非 resist 时直接 `return true` | `DisableCameraMove` |
| `DisableDamageText` | `DamageText` | hook `ShowOneDamageTextEx`（15 参）；启用且非 resist 直接 return | `DisableDamageText` |
| `TouchMode` | `TouchInput` | 首次 `gameUpdateInit && TouchMode` 时 `SwitchInputDevice(fn, TouchScreen)`（经静态表实例调用） | `TouchMode` |
| `ResinItem` | `SetupResinList` + `ResinList`（字段位移） | hook 后调原；按 `offsets.ResinList` 取 `Il2CppList<ULONG64>*`，`RemoveAll` 过滤 5 个条目 id（106/201/107009/107012/220007）且对应开关为 FALSE 的项 | 任一开关为 FALSE 时 `IsEnabled` |
| `DisplayPaimon` | `AvatarPaimonAppear/Disappear`、`IsObjectActive`、`FindString`、`FindObject`、`ActorManager*` 特征码 | hook 消失函数（调原后调度延迟重显）；`OnUpdate` 节流查找三条派蒙路径缓存，不可见且冷却到期时调 `avatarPaimonAppear(GetPaimonAppearReceiver(), nullptr, true)` | `DisplayPaimon` |
| `HidePlayerInfo` | `SetupPlayerProfilePage`、`SetWaterMaskUID` | hook 资料页 setup，调原后对 UID/NAME/BIRTHDAY 三条路径 `setActive(false)`；UID 水印由 `SetWaterMaskUID` hook 触发 | `HidePlayerInfo` |
| `HideGrass` | `ObjectActive`（SetActive）+ `GetName` | hook；启用且非 resist、active 为真、名字含 `_Grass_` 且带 `GrassPrefix` 前缀之一时跳过原函数 | `HideGrass` |
| `GamepadHotSwitchFunc` | `IsObjectActive`、`CHAT_DIALOG_PATH`、XInput | 每 1000ms 查聊天框是否激活；XInput 线程每 50ms 轮询手柄/键鼠，延迟后 `PostMessageW` 主窗口切换输入设备 | `GamepadHotSwitch` |
| `InLevelClockPageSpeedUp` | `InLevelClockPageOkButtonClicked`、`InLevelClockPageCloseButtonClicked`、`InLevelClockPageClosePagePattern`（原始 Scan 绝对地址） | hook 确认按钮，启用时先调原再调 `closeClockPage(pThis)` | `InLevelClockPageSpeedUp` |
| `CombineHotkey` | `CombineEntry`（CraftEntry）、`CombineEntryPartner`、`CheckEnter`、`FindString` | hook；启用且非 resist 时用 `craftEntryPartner(findString("SynthesisPage"), nullptr×5)` 直接开合成页；热键 `WM_KEYDOWN` 置 `requestOpenCraft`，`OnUpdate` 消费并先 `checkCanEnter()` | `RedirectCombine` + `CombineHotkey` |
| `WeakMapCheck` | `CheckCanOpenMap` | hook；启用时 `return false` | `WeakMapCheck` |
| `FastSkipTalk` | `FastSkipTalk`（jbe 地址） | 不挂钩；`Patch` 按 `code[0]==0x76` 写 2 或 6 个 `0x90`；`OnUpdate` 按开关切换 | 恒 `IsEnabled`，看 `FastSkipTalk` |
| `CatherineRedirect` | `CatherineEntry`、`CatherineOpenDialog`、`CatherineDialogCtor`、`ExplorationEntry`、`FindString` | `CatherineEntry==CatherineOpenDialog`（7.3 合并）时 hook 共享入口，奇数调用改开探索页；否则 hook 入口（奇数探索页/偶数弹窗）并 hook 构造函数捕获 `s_dialogSystem` | `RedirectCatherine`；resist 时不改 |
| `LegacyPaimonMenu` | `SetupPaimonConfig` + 三个 `UIEntryConfig*` 派生值 | hook；先 `ApplyPatches`：按静态块→配置对象→`entryConfigs` 列表，把 `BeyondMall(38)`/`BeyondRecommended(41)` 的 `teyvatList` 在 `Main(1)`/`UGCFold(2)` 间切换，再调原 | `LegacyPaimonMenu` |

补丁实现 `utils/Patch.cpp`：构造时 `VirtualProtect(PAGE_EXECUTE_READWRITE)` 保存原字节；`Apply/Revert` 用 `memcpy` 写回（没有 `FlushInstructionCache`）。

## 5. resist（千星奇域 GUID）规则

`BeyondResist.cpp`：`CacheResistState(Il2CppString* text)` 由 `HookSetWaterMaskUID` 每次 UID 文本设置时调用。规则：
- 文本含 `GUID` 且命中 `BeyondBlackList`（`Constants.cpp` 当前仅 `L"32881931785"`）→ `g_cachedIsResisted = true`。
- 含 `GUID` 但未命中 → 把文本中的 `#FFFFFF99` 原地替换为 `#00FF00FF`（等长）。
- 无 GUID / 空文本 → 解除。

`CheckResistInBeyd()` 返回缓存。resist 时跳过/限制的功能：`FovOverride`（不改参）、`DisablePlayerPerspective`、`DisableCameraMove`、`DisableDamageText`、`HideGrass`、`CombineHotkey`、`CatherineRedirect`；`EnableSetFps` 在 resist 时强制 60。**不**检查 resist 的功能：`DisableFog`、`ResinItem`、`HidePlayerInfo`、`FastSkipTalk`、`WeakMapCheck`。

## 6. 宿主 ABI 与发布契约

- `HookEnvironment` 布局不可改（`HookEnvironment.h`）；`HookFunctionOffsets.h` 的字段顺序同样不可改。
- 宿主固定仓库 `https://github.com/CeruleanCode/Snap.ContentDelivery.git`（`ContentDeliveryManifest.cs` 的 `ExpectedRepository`），按安装的游戏版本精确匹配 `manifest.json` 的 `island[].gameVersion`，校验 `manifest.sig`（内嵌 ECDSA P-256 公钥）以及 `size` + `SHA-256` 后才会注入。
- `manifest.json` 的 `island[].fileName` 固定为 `Snap.Hutao.Remastered.UnlockerIsland_<gameVersion>.dll`。
- 发布新游戏版本 DLL 需要同时：更新 `manifest.json`（新条目 + 哈希/大小/sourceCommit）、用离线私钥重新签 `manifest.sig`、提交新 DLL 与更新后的客户端期望（如宿主版本列表/内嵌公钥）。

## 7. 新版本适配流程（以 7.4 为例）

前置：本机有新的 `YuanShen.exe` / `GenshinImpact.exe`；`python` + `pefile`（`pip install pefile`；本仓库脚本 `scripts/il2cpp-review.py` 还需 `capstone`）。

1. **记录样本**：`python scripts/island-offsets.py resolve <exe> --json docs/offsets/<version>-<client>.json`，记录 EXE 的 SHA-256、大小、客户端。
2. **静态解析**：脚本复刻运行时 `Hooks.cpp` 的全部解析（直接、相对调用、输入设备上下文、PlayerDiveMosaic 的 `RtlLookupFunctionEntry`、ResinList/FastSkipTalk 指令模式、Catherine、UIEntryConfig、派蒙 ActorManager）。输出 `offsets`、`aux`、`patternHits`（每条签名的命中数与首个命中）。**任一签名 0 命中或 >1 命中即为失败**：改对应 `Constants.cpp` 的 `*Pattern` 使其在该版本唯一命中并仍指向同一函数。
3. **语义核对**：签名唯一 ≠ 函数正确。用 `scripts/il2cpp-review.py <exe> <dump.cs> asm <RVA>` 反汇编候选、`class` 看所属类、`xrefs` 看调用者；对照上一版 `docs/game-7.3-signature-update.md` 的「已核对的目标」表与 il2cpp dump 确认函数身份、参数个数/类型（影响 hook 函数签名）与返回约定。
4. **派生值检查**：确认 `ResinList`、`FastSkipTalk`、`UIEntryConfig*`、`PlayerDiveMosaic`、`ClosePage`、`ActorManagerOffset` 等派生结果合理（与上一版比较或看指令上下文）。
5. **重编译**：MSBuild Release x64（见 `README.md` / CI）。本机需 MinHook（vcpkg manifest，见 `vcpkg.json`）。
6. **签名与清单**：更新 `manifest.json` 与 `manifest.sig`（`scripts/sign-manifest.ps1` 需 PowerShell 7；私钥保持离线）。
7. **实机验证**：用宿主（本地离线版）或 `Snap.Hutao.Remastered.UnlockerIsland.Test` 注入，`DebugMode=TRUE` 看控制台打印的偏移与日志，逐项开关测试功能；特别关注 resist、凯瑟琳、派蒙、树脂、快速对话。

### 7.1 常见失配与对策

| 症状 | 可能原因 | 处理 |
|---|---|---|
| 某签名 0 命中 | 游戏编译变化/函数内联/寄存器分配变化 | 用 `il2cpp-review.py asm` 看函数开头字节，改 `Constants.cpp` 对应 `*Pattern` 的通配或锚点 |
| 某签名 >1 命中 | 特征码太短/太通用 | 加长固定字节或纳入唯一的相对调用/常量 |
| 签名命中但功能错乱 | 命中到相似函数 | 用 `class`/`xrefs` + 上一版文档核对函数身份与参数 |
| `PlayerDiveMosaic` 为 0 | 调用方首字节不再等于 `RtlLookupFunctionEntry` 的 Begin，或没有指向 `DisplayEffect` 的 E8 | 确认 `PlayerDiveMosaicPattern` 命中的是函数起点；注意运行时读的是 PE EXCEPTION 目录（`RtlLookupFunctionEntry`），不是 `.pdata` 节原始字节 |
| `ResinList` 为 0 | 首条指令模式变化（`48 8B 8E disp32 48 85 C9 74/0F 84`） | 反汇编 `SetupResinList` 开头 0x60 字节找新的列表字段加载 |
| `FastSkipTalk` 为 0 | `ucomiss` 后分支不再是 `76`/`0F 86` | 反汇编 `FastSkipTalkPattern` 命中函数找新的冷却比较/分支 |
| `UIEntryConfig*` 为 0 | 访问序列形状变化 | 反汇编 `SetupPaimonConfig` 前 0x600 字节，更新 `MatchesUIEntryConfigAccess` 的模式 |
| 所有功能都不生效 | `ProvideOffsets=TRUE` 且宿主给了 0 或旧偏移；或模块名不匹配 | 检查共享内存 `ProvideOffsets` 与 `Offsets`；DebugMode 控制台查看打印的偏移 |

## 8. 校验与工具

- `scripts/island-offsets.py resolve EXE [--json OUT]`：静态复刻运行时解析，输出 offsets/aux/patternHits（需要 `pefile`）。
- `scripts/island-offsets.py verify EXE --baseline docs/offsets/<ver>-<client>.json`：校验 EXE SHA-256、全部 offsets/aux 与基线一致、每条签名命中数与基线一致且唯一；退出码 0/1。
- `docs/offsets/7.3.0-cn.json`：7.3.0 国服基线（45 个 offsets、5 个 aux、44 条实际启用的签名；`YuanShen.exe` SHA-256 `b77b586ddc5d69ec7f1f70db3c44dcf18fe2a59842f7277427215a4c99f7645e`）。
- `scripts/il2cpp-review.py EXE DUMP {asm,class,xrefs} RVA`：需要 il2cpp `dump.cs` 与 `capstone`。
- 历史版本记录：`docs/game-7.2-signature-update.md`、`docs/game-7.3-signature-update.md`、`docs/catherine-redirect-version-guide.md`。

### 7.3.0 国服实测解析值（摘要）

| 字段 | RVA | 字段 | RVA |
|---|---|---|---|
| SetUid | 0xB305CE0 | SetFov | 0x1514310 |
| SetFog | 0x4EBE00 | GetFps | 0x4D24D0 |
| SetFps | 0x4EBD70 | OpenTeam | 0xF7E31C0 |
| OpenTeamAdvanced | 0xF7CA5B0 | CheckEnter | 0x100B16D0 |
| QuestBanner | 0x1013B0E0 | FindObject | 0x4CA590 |
| ObjectActive | 0x4C95C0 | IsObjectActive | 0x4D37A0 |
| CameraMove | 0xCD8EA80 | DamageText | 0xFDD2F40 |
| FindString | 0x497FD0 | CombineEntry | 0x8F9EFD0 |
| CombineEntryPartner | 0x9570D00 | SetupResinList | 0xD5C7510 |
| ResinList | 0x238 | GetName | 0x4CEF20 |
| PlayerPerspective | 0x9BBDE30 | GameUpdate | 0x14A71E10 |
| SetWaterMaskUID | 0xB626CD0 | SetupPlayerProfilePage | 0x80D6170 |
| FastSkipTalk | 0x8FA5219 | SetText | 0x151A6040 |
| AvatarPaimonAppear | 0xFD532E0 | AvatarPaimonDisappear | 0xFD53FC0 |
| GetComponent | 0x4CABC0 | PlayerDiveMosaic | 0x8F3EC52 |
| CheckCanOpenMap | 0x8F9CDE0 | ClosePage | 0x310 |
| InLevelClockPageOkButtonClicked | 0xD072370 | InLevelClockPageCloseButtonClicked | 0xD074060 |
| CatherineEntry | 0x82683B0 | CatherineOpenDialog | 0x9220C70 |
| CatherineDialogCtor | 0x92222B0 | ExplorationEntry | 0x956D810 |
| SetupPaimonConfig | 0x80D2E90 | UIEntryConfigStaticBlock | 0x56ED890 |
| UIEntryConfigStaticField | 0x31BC8 | UIEntryConfigEntryConfigs | 0x18 |
| Touch/KeyboardMouse/JoypadInput | 0xB3B0ED0 | ResinList 字段 | 0x238 |

aux：`InLevelClockPageClosePage`=0xD0723F0；`ActorManagerSite`=0x828E178；`ActorManagerGlobal`=0x56ED890；`ActorManagerOffset`=0x6970；`GetGlobalActor`=0xD16BF50。输入设备 `staticFields`=0x56ED890，`instanceOffset`=0x7170。

### 7.3 已知注意事项

- `PlayerDiveMosaic` 的补丁点是 `0x8F3EC52`（调用方 `0x8F3E350` 内最后一个指向 `0xC925880` 的 `E8`），不是早期原型误读 `.pdata` 节得到的值。运行时用 `RtlLookupFunctionEntry` 读 EXE 的 EXCEPTION 目录（`DataDirectory[3]`）。
- `ClosePage` 字段（0x310）由 `ClosePageCallerPattern`+0x23 读出，但当前代码没有功能使用它；时钟加速用的是 `Scanner::Scan(InLevelClockPageClosePagePattern)` 的绝对地址。
- `CLAUDE.md` 里提到的 `Cache.cpp` 实际不存在，resist 逻辑在 `BeyondResist.cpp`。

## 9. 局限

- 本手册与 `island-offsets.py` 只做静态验证：能证明签名唯一命中、解析值与上一版一致、结构与代码一致；不能证明游戏内行为正确。每版仍需实机注入验证关键功能。
- 游戏内 il2cpp 类型名会随版本变化（如 7.3 的 `GNMMNOFCNOF`），因此特征码必须用机器码而非符号名；函数身份需借助 `dump.cs` 或跨版本调用关系人工核对。
- 新版本发布需要同时更新宿主端的版本/仓库期望与 manifest 签名，二者缺一不可。