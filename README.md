# KNHV

### 🚧 <strong>Work in progress</strong>


![IDE](https://img.shields.io/badge/IDE-VS%20Code%20%2B%20CMake-blue)
![Platform](https://img.shields.io/badge/Platform-Windows%20x64-blue)
![Standard](https://img.shields.io/badge/Standard-C%2B%2B17-blue)
![Target](https://img.shields.io/badge/Target-Windows%2011%2025H2-green)

**KanoHypervisor** is a Windows x64 kernel driver for Intel VT-x research and bring-up.
It is intended for an isolated test installation with a kernel debugger.
Current status: research and bring-up; it is not a production hypervisor.

## Validation profile

The primary validation profile is an isolated reference target:

- Windows 11 25H2, x64
- Intel Core i7-14700KF
- a recovery snapshot and an attached kernel debugger
- no production, safety-critical, or personal-data workloads

Host-only contract tests can run on other supported Windows x64 systems. VMX,
service, and signature results must be collected on the isolated target.
The compile host is not a runtime validation target; building an artifact there
does not establish driver, HyperDbg, nested-VMX, passthrough, or performance
compatibility.

## Scope

- Intel VT-x late launch and VM-exit state handling
- fail-closed capability checks
- orderly multi-processor teardown with bounded retries
- quarantine when VMX ownership cannot be proven to be released
- versioned provider and session ABI for a future BootL0 interposer
- pure software VMCS12/nested-VMX, VMCS shadow, EPT policy, and TSC/QPC contract
  models
- a versioned VMX control-capability and per-processor consistency model for
  target-side validation
- an isolated `KNHV-NestedTest.sys` contract-test driver
- a read-only Windows Hypervisor Platform capability broker
- no physical BootL0 handoff, EPT/VMCS02 acceleration, device passthrough, or
  production support

## 🧩 嵌套硬化状态

本轮实施已修正管理类 VMX 的状态、错误码和 flags，将原生解码改为
使用 VM-exit metadata，并新增可携带 fault 的 guest 页表检查、EPT12
快照检查、精确 Q48 TSC 算术和唯一 CPU ACK 集合。基础模块的
host-only 测试不证明真实嵌套执行或第三方驱动兼容。

原生驱动在每颗处理器上检查专用 VMCS02 的选取、字段读回、清理和 VMCS01 恢复。
`KNHV_NativeVmxProbe.exe --status` 可逐核查询 KNHV 身份与这项硬件检查的结果。
L1 发起的入口仍处于 management-only 模式。物理 L2 执行与退出反射、原版
HyperDbg 共存及不超过 10% 的实机性能目标仍待验收。原生 VHD 的测试配置由
KNHV 担任 L0，启动时如另一个 HV 已运行，驱动会拒绝接管。历史记录位于
`.report/nested/11-execution-progress.md`。

## Repository layout

| Path | Responsibility |
| --- | --- |
| `src/core` | Driver entry, lifecycle facade, and shared runtime state |
| `src/vmx` | Feature gates, VMCS setup, launch, exits, diagnostics, stop paths, and CPU capability model |
| `src/include` | Public, private, and logging contracts |
| `src/asm` | VMX entry, instruction wrappers, launch, and restore routines |
| `src/nested` | VMCS12, VMCS shadow, VMX instruction, address, and exit models |
| `src/ept` | Pure EPTP, nested mapping, generation, and debug-lease policy model |
| `src/time` | Fixed-point TSC transform, calibration, and drift contract model |
| `src/iommu` | Device, DMA-domain, and quarantine contract model |
| `src/exit` | Fail-closed VM-exit policy and routing model |
| `src/interrupt` | Bounded injection and posted-interrupt contract model |
| `src/whp` | WHP partition, mapping, vCPU, and exit lifecycle model |
| `src/broker` | Read-only WHP capability probe executable |
| `src/provider` | Capability-gated provider selection |
| `src/validation` | Versioned target evidence, wire codec, and release-gate model |
| `src/control` | Shared secure WDM control-device implementation |
| `src/test_driver` | Independent nested contract-test driver entry point |
| `drivers` | Separate INF packages for the two control services |
| `tests` | Source, ABI, artifact, and opt-in runtime checks |
| `tools` | Build, signing, certificate, and TESTSIGNING helpers |

The C++ and MASM frame layouts share `src/asm/vmx_asm.inc` and are guarded by
static assertions and contract tests. Change both sides together when editing
an offset or calling convention.

## Requirements

- Windows 11 25H2 x64 for the primary validation profile
- Visual Studio x64 C++ tools and MASM
- a Windows SDK and a matching Windows Driver Kit (WDK)
- CMake 3.23 or newer and Ninja

`ntifs.h` is provided by the WDK, not by the Windows SDK alone. Open the
repository from a Visual Studio Developer PowerShell. If more than one WDK is
installed, pass its root with `-WdkRoot` or `-DWDK_CONTENT_ROOT`.

To record the target before a hardware test, use these read-only commands:

```powershell
Get-CimInstance Win32_OperatingSystem |
  Select-Object Caption, Version, BuildNumber
Get-CimInstance Win32_Processor |
  Select-Object -First 1 Name, NumberOfCores, NumberOfLogicalProcessors
```

## Configure and build

Run these commands from the repository root in a Developer PowerShell:

```powershell
$env:VSLANG = "1033"
cmake --preset vscode-debug
cmake --build --preset vscode-debug --parallel 4
```

For an optimized image:

```powershell
$env:VSLANG = "1033"
cmake --preset vscode-release
cmake --build --preset vscode-release --parallel 4
```

`VSLANG=1033` requests the MSVC message language where that resource is
installed; CMake also detects the compiler's `/showIncludes` prefix. It does
not change the language of the driver or the test binaries.

The output directory is `build/vscode/<Configuration>/`. Generated runtime
images are classified by kind, while linker PDB files stay in the
configuration root:

- `bin/KNHV_ContractTests.exe`
- `bin/KNHV_NestedProbe.exe`
- `bin/KNHV_NativeVmxProbe.exe`
- `bin/KNHV_NativeLikeBench.exe`
- `bin/KNHV_VmxExitBench.exe`
- `bin/KNHV_TscQpcBench.exe`
- `bin/KNHV_EptHookBench.exe`
- `bin/KNHV_DeviceIoBench.exe`
- `bin/KNHV_Preflight.exe`
- `bin/KNHV_CpuMatrix.exe`
- `bin/KNHV_WHPBroker.exe`
- `bin/KNHV_EvidenceTool.exe`
- `sys/KNHV.sys`
- `sys/KNHV-Control.sys`
- `sys/KNHV-NestedTest.sys`
- `KNHV*.pdb`

`CMakeFiles/` and `Testing/` remain CMake's internal build directories. The
native self-test source is `HV_PROBE_TESTER/native_vmx_probe.cpp`.

The two auxiliary SYS files expose only the versioned control contract. They do
not execute physical `VMXON`; the current `KNHV.sys` remains the native,
late-launch research baseline. A physical top-level KNHV L0 requires a
separately validated boot-time handoff and is outside the current release
profile.

`KNHV-NestedTest.sys` advertises a deliberately marked
`kFlagSyntheticSnapshot` so the host-only nested model can be exercised. That
flag is laboratory-only: it is not evidence of a BootL0 handoff, VMCS02/EPT
hardware, WHP integration, or transparent passthrough. The current control
contract keeps `VirtualizationReady=false` for that synthetic path while still
allowing the model IOCTLs to run. It also uses a bounded session table, a
generation key, and the creating file-object binding. It still does not verify
a production image manifest/signature or provide a production broker identity.
Do not deploy these auxiliary images as a production hypervisor or as a
security boundary.

The control device also exposes an additive ABI v2 capability and lease
contract. `IOCTL_KNHV_QUERY_CAPS_V2` is read-only; the acquire and release
lease calls require a versioned session key, a matching generation, and known
feature and policy bits. The declared request size must cover the full lease.
A hardware lease is returned only for a verified KNHV Boot L0 owner. The nested
test image can return a lease marked
`kLeaseFlagSynthetic`; that lease is a laboratory model and never authorizes
physical VMX, EPT, IOMMU, or DMA work. Unknown versions, truncated buffers,
stale generations, and unknown flags are rejected.
For a registered synthetic session, a revoked admission is reported as
`HvStatus::Quarantined` by the session query. A client can release any lease it
already holds, then release the session or close its handle.
Synthetic clients can set `kAcquireFlagUniqueSyntheticLease` in
`HvAcquireLeaseV2In.request.flags` to get an opaque `owner_id` for each issuance. The capability
generation still describes the provider. The client checks that the issued ID
differs from its session ID and passes the returned lease back when releasing it.

The CMake Tools integration exports `compile_commands.json` with the project
headers and WDK `km` include directory. After changing the WDK or toolchain,
run `CMake: Delete Cache and Reconfigure`. If IntelliSense still reports a
missing `ntifs.h`, reset the C/C++ IntelliSense database and reopen the source
file under `src/vmx`.

## Tests

The default suite is host-only. It does not execute VMX instructions, load a
driver, change TESTSIGNING, or start a service:

```powershell
.\build\vscode\Debug\bin\KNHV_ContractTests.exe --root .
ctest --test-dir build\vscode\Debug --output-on-failure
```

The host-only suite includes provider-selection, BootL0 ownership-state,
VMCS12/nested-instruction, EPT mapping/generation, debug-lease, and fixed-point
TSC/QPC model tests. It does not load either auxiliary driver, change
TESTSIGNING, or execute VMX instructions.

After the signed `KNHV-NestedTest.sys` test driver is running on an isolated
x64 Windows target, the dedicated probe can validate its public synthetic
nested-model device contract:

```powershell
.\build\vscode\Release\bin\KNHV_NestedProbe.exe --caps-only
.\build\vscode\Release\bin\KNHV_NestedProbe.exe
```

The full probe opens `\\.\KNHVNestedTest`, registers the known laboratory
provider, and exercises VMXON, VMCS12 setup, VMLAUNCH, reflected L2 exits,
VMRESUME, VMXOFF, and session release. Before entry it verifies page-end
operand readback, rejection of a cross-boundary write, and preservation of
the original bytes. It does not execute physical VMX
instructions or verify a physical BootL0/VMCS02/EPT02 implementation.

On an isolated target where `KNHV.sys` is already running, the native VMX
self-test is available as:

```powershell
.\build\vscode\Release\bin\KNHV_NativeVmxProbe.exe
.\build\vscode\Release\bin\KNHV_NativeVmxProbe.exe --status
```

The native probe must not be used as a nested or coexistence test. It checks
only the existing KNHV VM-exit path and is intentionally separate from the
synthetic nested-model probe.

`--status` pins the caller to each active logical processor and reports KNHV
discovery and local VMCS02 verification coverage, then restores its saved
thread group affinity.
It follows the [TLFS discovery convention](https://learn.microsoft.com/en-us/virtualization/hyper-v-on-windows/tlfs/feature-discovery):
CPUID.1:ECX[31] marks presence, leaf `0x40000000` reports vendor
`KNHVKNHVKNHV` and maximum leaf `0x40000002`, and leaf `0x40000001`:EAX
identifies the independent `KN#1` interface, not Microsoft's `Hv#1` interface.
Status leaf `0x40000002` returns version 1 in EAX, the logical processor index
in EBX, and a local VMCS02 selection/restoration verification bit in ECX[0];
all remaining status bits and EDX are zero. This bit does not certify L2 entry.
The current native guest clears CPUID.1:ECX[5] (VMX), since hardware nested
VMX entry is unavailable; physical capability sampling still occurs before
VMXON. Status discovery does not require that guest VMX bit.
The query stops on another hypervisor before reading KNHV-specific status and
always reports `hardware_l2=not-ready`. Exit code 0 means every active CPU
answered the KNHV interface, 1 means incomplete KNHV coverage, and 2 means
collection or affinity failed. Running without arguments retains the existing
private-leaf VM-exit smoke test and its output format.

The benchmark executables are host-only diagnostic tools. They use the common
`knhv-bench-1` JSON schema; a `.csv` output contains sample columns only. The
five tools cover native-like CPU and memory work, TSC/QPC clock sampling,
synthetic VM-exit accounting, synthetic EPT-hook accounting, and a virtual
device-I/O queue. They do not execute physical VMX instructions, access PCI
devices, or enable DMA.

For a local baseline, write results to a directory owned by the caller:

```powershell
.\build\vscode\Release\bin\KNHV_NativeLikeBench.exe `
  --mode baseline --workload cpu,mem --duration-ms 1000 --repeat 3 `
  --out results\native_like.json
```

`KNHV_NativeLikeBench` accepts comma-separated, lowercase `cpu` and `mem`
entries. Unknown or empty entries return exit code 11 without collecting
samples. Comparison mode also rejects recorded workload labels outside this
set, including matching labels produced by older builds.

Each benchmark build refreshes its Git commit and worktree state, including
incremental builds. Builds from exported sources or with unavailable Git
metadata report unknown provenance and are ineligible for comparison.

`tools/Run-Benchmarks.ps1` runs the host-only suite and records commands,
provenance, hashes, and result files in the output directory supplied by the
caller. The `native-l0` and `nested-l1` modes are capability-gated and fail
closed when a verified provider, owner, or nested capability is unavailable.
The device-I/O tool accepts only its explicit virtual profile; it never
detaches, resets, or transfers data to a physical device. Comparison mode
requires matching workload, scope, configuration, and host provenance before
reporting a result. It also requires complete sample counts and positive,
finite p50 throughput values. The percentage is a host diagnostic.

### 🧪 Isolated VHD probe evidence

单独复制验收脚本做离线核对时，把 `EvidenceJson.ps1` 与
`Test-NestedProbeEvidence.ps1`、`Test-NativeVmxSmokeEvidence.ps1` 或
`Compare-NestedPerformance.ps1` 放在同一目录。两类 `capture.json`
中的每个对象都须使用唯一字段名，忽略大小写并解码后同名也会阻止验收。
使用 `-ExpectedDriverBinary` 时，验收脚本同目录还须有 `DriverImageEvidence.ps1`。

Keep the original `caps.txt`, `nested-v1.txt`, `nested-v2.txt`, and
`service-stopped.txt` from one run of the candidate on the isolated VHD.
Save the last file with `sc.exe query <service-name>` after stopping the service.
Record the exact binary path from `sc.exe qc` and retain the WinDbg log for
review against the loaded module.

在目标 VHD 上，每条探针或服务命令结束后立即保存 `$LASTEXITCODE`。
将原始日志放在同一个目录，关闭 WinDbg 日志后再生成清单。

```powershell
$exitCodes = @{
    caps = $capsExit
    v1 = $v1Exit
    v2 = $v2Exit
    stop = $stopExit
    service = $queryExit
}
.\tools\New-NestedProbeCapture.ps1 -EvidenceDirectory .\capture `
    -DriverBinary $sys -ProbeBinary $probe -ServiceName $serviceName `
    -ExitCodes $exitCodes
```

脚本保留原始日志和非零退出码。缺少基础日志或退出码时，保留已采集的
原始文件。已有 `capture.json` 的目录需保留，下一轮使用新目录。
如果存在 `windbg.txt` 和 `service-config.txt`，脚本也会计算原始字节摘要。
清单的字段如下。

| Field | Value |
| --- | --- |
| `schema` | `knhv-isolated-probe-capture-1` |
| `service_name` | Service name used in the run |
| `driver_sha256`, `probe_sha256` | SHA-256 of the SYS at the configured binary path and the EXE that ran |
| `caps_exit`, `v1_exit`, `v2_exit` | The three integer exit codes saved immediately after each probe |
| `stop_exit`, `service_query_exit` | The integer exit codes from `sc.exe stop` and the final `sc.exe query` |
| `log_sha256` | SHA-256 values of the original logs under keys `caps`, `v1`, `v2`, `service` |

Validate the copied records against the independently obtained hashes for the
exact candidate binaries, including any test signature applied before running.

```powershell
.\tools\Test-NestedProbeEvidence.ps1 -EvidenceDirectory .\capture `
    -ExpectedDriverSha256 $driverHash -ExpectedProbeSha256 $probeHash `
    -ServiceName $serviceName
```

The result covers the isolated Windows IOCTL probe. Exit codes `0`, `1`,
and `2` indicate `pass`, `fail`, and `blocked`. Review the service binary
path and WinDbg record separately to establish which kernel module loaded.
The verifier reads the original UTF-8 or UTF-16LE logs without rewriting them.

For a candidate with the three paging self-tests, open a fresh Unicode WinDbg
log before starting the service. After the final stop, close the log and place
the original file beside the other artifacts as `windbg.txt` before generating
the capture. Add `-RequirePagingSelftests` to the verifier command.
The verifier expects one record each for EPT resident readback, guest paging,
and the combined walk. All three require status zero and page counts of 4/7,
4/3, and 4/3, respectively. This scope covers software paging self-tests.

For a candidate that emits `probe control observation`, use
`-RequireVmxCapabilityObservation` to require the resident and capability
records together. The verifier correlates the control and address records by
CPU index and publishes the capability sample, timer rate, and gap mask under
`vmx_capability_observation`. A passing result covers the selected prerequisites
on the sampled CPU. Physical VM entry, recovery, and third-party coexistence
require separate evidence.

使用支持会话生命周期记录的候选时，加入 `-RequireResidentSessionLifecycle`。
校验需要两份完整 R3 输出以及卸载后的 WinDbg 记录。V1 和 V2 各有一个主会话
和两轮各四个关闭回收会话。脚本按 `client/generation` 核对每个会话的准备与
实际池归还。主会话须显式释放，四槽检查中的会话须由文件关闭归还。
KD 中的准备记录须在卸载释放批次之前，释放汇总须在批次最后。
记录缺失、重复或溢出会阻止验收。该范围覆盖隔离软件会话的驻留页生命周期。
准备期间随句柄关闭而取消的注册会记录 `probe session cancelled`。验收器单独
核对其会话键和待释放状态。`prepared=1` 须有对应的 `source=4` 释放回执。
取消与回收数量分别报告为 `cancelled` 和 `discarded`，正式用例仍须完成
V1 和 V2 的 18 个已发布会话。

使用带 VMCS 专用页日志的候选（从 `732d9da` 起）时，可加入
`-RequireVmcsPagePreparation`。它同时核对驻留自检与会话生命周期，并要求
一条启动页准备记录及 18 条按 `client/generation` 对应的会话页准备记录。
启动页记录须早于各会话页记录。每条会话页记录须早于同一会话的后备登记，
不同会话可以交错出现。若同时校验加载路径，启动页记录还须早于设备就绪。
脚本在 `vmcs_page_preparation` 中报告各页的状态和版本。成功记录允许来自
不同 CPU 的版本号。记录缺失、不一致或报告能力不可用时返回 2，明确的准备
失败返回 1。保留同轮的服务配置、签名后 SYS 的哈希和 WinDbg 模块记录，
以便核对加载身份。物理 VM-entry 和退出仍需单独验证。

使用 `-ExpectedDriverImagePath $expectedImagePath` 可同时校验加载路径。
从候选部署记录取得目标机上 `KNHV-NestedTest.sys` 的带盘符绝对路径。
启动前将 `sc.exe qc $serviceName` 的输出保存为 `service-config.txt`，
生成清单时脚本会把它的 SHA256 写入 `capture.log_sha256.service_config`。
设备就绪后，在同一轮 WinDbg 记录中执行一次 `lmof m KNHV*`，然后运行
R3 探针。脚本在判定探针结果前核对服务名、驱动类型、配置路径和会话开始前的
已加载模块路径。身份记录不足或不一致时返回 2。
加载路径核验还会检查该轮日志的顺序。启动自检须早于设备就绪，会话准备和释放须晚于设备就绪。
位置不符或重复的记录会阻止验收。
该选项同时要求逐会话释放证据，可与 `-RequireVmcsPagePreparation` 一起使用。
它校验捕获记录中的路径一致性，候选二进制的哈希仍取自独立部署记录。
[WinDbg 模块命令](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/lm--list-loaded-modules-)

若需核对驻留 PE 头，同时传入 `-ExpectedDriverBinary $archivedDriverPath`，
其中路径指向独立归档的最终候选 SYS。设备就绪后，在同一份 WinDbg 日志中
先执行 `lmof m KNHV*`，再执行 `!lmi KNHV_NestedTest`，随后运行 R3 探针。
脚本核对归档的 SHA-256，再比较内存映像头的基址、时间戳、大小、校验和及
模块地址范围。驻留头缺失、来源无法确认或字段不匹配时返回 2。
[WinDbg `!lmi` 文档](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/-lmi)

验收隔离状态和句柄回收时，用 `KNHV_NestedProbe.exe --exit-v2 --verify-quarantine`
生成 `nested-v2.txt`，并为离线校验加上 `-RequireSyntheticQuarantine`。
探针在第一轮四槽中验证逐次租约标识、隔离状态、归还已有租约和拒绝新租约。
随后关闭句柄并完成下一轮四槽注册。校验器按会话键核对 WinDbg 中的关闭回收记录，
并在 `synthetic_quarantine_session` 中报告通过的键。逐次租约需使用支持
`kAcquireFlagUniqueSyntheticLease` 的配套隔离驱动和新版探针摘要。
[Windows 句柄清理](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/irp-mj-cleanup)

### 🧪 原生 VHD 两轮启停证据

在目标机按原生测试包步骤完成两轮启动、全核探针和停止。保留
`service-config.txt`、两份独立的 WinDbg 日志及各轮原始命令输出。
每轮全核启动成功后，在发起停止前把 `lmof m KNHV` 的输出写进该轮 KD。
每次查询须有一条已加载的 KNHV 记录，校验器将其完整路径与 SCM 的
`BINARY_PATH_NAME` 对照。多次查询须显示同一有效地址区间。
命令退出码取自各命令结束后的 `$LASTEXITCODE`。输出采用 UTF-8 或 UTF-16LE。

启动和停止步骤使用现有原生包。每次采集使用新的目录。每轮把启动、探针、
停止、查询和 WinDbg 原始记录保存为 `start-01.txt`、`probe-01.txt`、
`stop-01.txt`、`stopped-01.txt` 和 `windbg-01.txt`，第二轮用 `02`。
每轮开始前将 `$startExit`、`$probeExit`、`$stopExit`、`$queryExit`
置为 `$null`，每个实际命令结束时立即保存退出码。关闭并复制 KD 日志后，
保存首轮退出码。第二轮若有记录，用同样方式单独保存为 `$round02`。

```powershell
$round01 = @{
    start = $startExit
    probe = $probeExit
    stop = $stopExit
    service = $queryExit
}
```

完成采集或出现需要保留的失败后，运行清单生成器。
`$captureDir` 为日志目录，`$sys` 和 `$probe` 指向该次部署的文件，
`$svc` 为当轮使用的按需服务名。仅有 KD 时可传入 `@{}`。
只采集一轮时将 `$round02` 置为 `$null`。

```powershell
$captureArgs = @{
    EvidenceDirectory = $captureDir
    DriverBinary = $sys
    ProbeBinary = $probe
    ServiceName = $svc
    Round01ExitCodes = $round01
}
if ($null -ne $round02) { $captureArgs.Round02ExitCodes = $round02 }
.\tools\New-NativeVmxSmokeCapture.ps1 @captureArgs
```

生成器只记录所选轮次和实际输入，每个选中轮次至少须保留一份原始日志。
它保存已知的整数退出码，校验器仍要求对应原始输出才能确认失败。
已有 `capture.json` 会保留，重新采集时使用新的目录。

将整套原始记录放在审核目录。用独立留存的签名后 SYS、探针 EXE 摘要
和已知处理器数核对。本例使用 i7-14700KF 候选的 28 个逻辑处理器。

```powershell
.\tools\Test-NativeVmxSmokeEvidence.ps1 -EvidenceDirectory .\capture `
    -ExpectedDriverSha256 $expectedDriverHash -ExpectedProbeSha256 $expectedProbeHash `
    -ServiceName $svc -ExpectedProcessorCount 28
```

`pass`（0）要求两轮完整、全核通过和最终 `STOPPED`。每个逻辑处理器的
WinDbg 停止回调计数须至少达到同轮探针终值。同核重试的计数须保持或增加。
比较按原始 32 位无符号值进行，观测到回绕或回退时该轮证据为 `blocked`。
`fail`（1）报告已有原始记录支持的失败，`blocked`（2）报告缺失、
哈希不符或顺序和身份不一致。`executing_stop_grace_observed` 单独记录
是否在该轮观察到 `executing_on_timeout=1` 的停止确认。包和日志来源、
模块符号与签名后的制品身份仍由测试记录独立核对。

要同时核对驻留映像头，在各轮 `lmof m KNHV` 之后、卸载前执行一次
`!lmi KNHV`，并在离线核查时传入独立归档的最终 SYS。

```powershell
.\tools\Test-NativeVmxSmokeEvidence.ps1 -EvidenceDirectory .\capture `
    -ExpectedDriverSha256 $expectedDriverHash -ExpectedProbeSha256 $expectedProbeHash `
    -ServiceName $svc -ExpectedProcessorCount 28 `
    -ExpectedDriverBinary $archivedSys
```

此模式把报告范围标为 `native-vmx-smoke-with-loaded-pe-fields`。
通过时两轮均须有 `Image Type: MEMORY`，且核对基址、映像大小、
COFF 时间戳和 PE 校验和。严格模式也用同轮加载记录确认启动后的失败归属，
允许失败日志在正常卸载前结束。若记录了 `Stopped.`，WinDbg 的失败事件
必须出现在此记录之前。证据缺失或冲突时返回 `blocked`，并保留原始失败
原因。已绑定的启动失败可在映像未就绪时返回 `fail`。
SYS 的 SHA-256 来自归档文件，驻留证据覆盖上述头字段。
[WinDbg 内核输出示例](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/ndis-extensions--ndiskd-dll-)

严格模式的失败轮次可能包含 `rounds[].launch_failure`。该字段来自哈希已核对的
KD 日志，要求唯一的 `Driver Entry.` 与明确的启动失败记录之间存在一条完整的失败
CPU 记录。`line` 从原日志第 1 行起计数，`status`、`reject_arg0` 和 `reject_arg1`
保留为十六进制字符串。`reject=0` 表示驱动当时未记录具体拒绝原因。记录缺失、截断
或不唯一时，报告省略此字段并保留原有失败结论。

### 📊 Nested performance comparisons from target data

`Compare-NestedPerformance.ps1` evaluates N1 against the applicable B0 and B1
references from one frozen plan and one normalized target dataset.

```powershell
.\tools\Compare-NestedPerformance.ps1 -Plan .\plan.json -Samples .\runs.json
```

| File | Required fields |
| --- | --- |
| Plan (`knhv-nested-performance-plan-1`) | `schema`, `environment_sha256`, `candidate_sha256`, `l1_sha256`, `minimum_pairs` (at least 30), `minimum_boot_blocks` (at least 3), `bootstrap_seed`, and `metrics` |
| Each planned metric | `id`, `unit`, `direction` (`lower` or `higher` is better), `workload_sha256`, `references` (`B0`, `B1`, or both), and `pairs` (objects with `pair_id` and `block_id`) |
| Samples (`knhv-nested-performance-samples-1`) | `schema`, `plan_sha256`, and `observations` |
| Each observation | `metric`, `group`, `pair_id`, `block_id`, `boot_id`, `run_id`, `environment_sha256`, `workload_sha256`, `candidate_sha256`, `l1_sha256`, `raw_file`, `raw_sha256`, `clock_file`, `clock_sha256`, `status`, and `value` |

Record each run once per metric and group. The same N1 observation supplies
both applicable comparisons for its pair. Give each independently booted
experiment block a stable identifier. A boot ID can appear in only one
block. Include every planned pair in the dataset. Use empty build hashes
for components absent in a group. B0 has
neither component, B1 has only L1, and N1 has both. Store the raw result and
independent clock record beside the samples file and refer to them by
filename. Use `pass` with a positive numeric measurement or `fail` for a
functional failure. Record measurements in the planned unit.

A raw-result content digest and its `run_id` must have a one-to-one
association. Multiple metrics from the same run may share that raw result.
A clock-record content digest belongs to exactly one `boot_id`. Runs within
that boot may share a clock record or use separate clock records. These
associations follow content hashes across filenames. Keep raw-result and
clock-record content digests distinct. Archive the tool-generated records
unchanged, including their run or boot identifiers.

Use standard JSON for the plan, samples, and any structured evidence read
by the comparison tool. Each object must have unique property names, even
after decoding escapes and comparing names without case differences.

Use `-RequireRunEvidence` when the measurement tool writes a UTF-8
`knhv-nested-performance-run-1` JSON object for each run. Refer to that file
by `raw_file` and its exact byte digest by `raw_sha256`. Multiple metrics
from the same run can share this file.

```powershell
.\tools\Compare-NestedPerformance.ps1 -Plan .\plan.json -Samples .\runs.json `
    -RequireRunEvidence
```

| Raw run field | Value |
| --- | --- |
| `schema` | `knhv-nested-performance-run-1` |
| `group`, `pair_id`, `block_id`, `boot_id`, `run_id` | Exact identifiers from the observation |
| `environment_sha256`, `candidate_sha256`, `l1_sha256` | Matching environment and build identities |
| `status` | `pass` or `fail` for the whole run |
| `metrics` | Array with one entry per measured metric, each with `id`, `unit`, `workload_sha256` and a positive numeric `value` for a passing run |

A failed run may omit measurement values. Keep the metric ID, unit, and
workload identity for every metric reported for that run. The strict mode
checks measurement values and status against the raw record before comparing
the groups. A passing value must be positive and retain its parsed value in
the decimal representation used to compute loss. A mismatched or invalid
record blocks the numerical comparison.
A bound raw candidate failure remains a `fail` even when other observations
have invalid evidence. When two validated raw records with different digests
claim the same run ID, the comparison is blocked and neither record can
attest a failure for that run. A clock digest claimed by different boot IDs
also blocks the comparison and cannot attest a failure for either boot.
The report scope is `statistical-analysis-with-run-records`.

The statistical report includes per-comparison one-sided 95% bounds from 10,000
boot-block bootstrap resamples. Exit codes `0`, `1`, `2`, and `3` indicate
`pass`, `fail`, `blocked`, and `inconclusive`. To establish release evidence,
the analyst verifies the target origin, clock-record contents, and normalized
values against the archived records.

可用 `-RequireClockEvidence` 将原始运行记录与 QPC 和独立参考区间核对。
它同时启用 `-RequireRunEvidence`。采样前在冻结计划中写入
`clock_policy.reference_id` 和 `clock_policy.maximum_error_ppm`，分别为
独立参考时钟标识和整数误差上限。计划哈希覆盖这两项。

| 文件 | 新增或要求的字段 |
| --- | --- |
| 原始运行记录 | `qpc_frequency_hz`、`qpc_start`、`qpc_end` |
| `clock_file` 指向的 UTF-8 JSON | `schema=knhv-nested-performance-clock-1`、`boot_id`、`environment_sha256`、`reference_id`、`qpc_frequency_hz`、`qpc_start`、`qpc_end`、`reference_start_ns`、`reference_end_ns` |

时钟记录中的两组端点描述同一次校验区间，QPC 单位为刻度，参考时钟
单位为纳秒。各计数为非负整数，频率为正整数。同一启动的 QPC 频率须
一致，运行端点须在已配对的校验区间内。脚本以十进制计算两边的时长，
按独立参考时长计算误差，并允许误差正好等于冻结上限。
同一启动内，不同 `run_id` 的 QPC 区间须互不重叠。相邻运行可以共享一个
起止边界，同一次运行的多项指标可以共用完整区间。重叠会阻止数值裁决，
涉及的运行不能证明候选失败，其他有独立时段和有效证据的失败仍会保留。
该模式把结果标记为 `statistical-analysis-with-run-and-clock-records`。
独立参考的实际来源、工作负载配置及目标机运行条件仍需从实机采集确认。
[Microsoft QPC 文档](https://learn.microsoft.com/en-us/windows/win32/sysinfo/acquiring-high-resolution-time-stamps)

`KNHV_Preflight.exe` is the read-only gate for a future Native L0 target. It
reports CPUID, topology, firmware-table, Secure Boot, DeviceGuard, WHP, service,
and provider observations in `knhv-preflight-1` JSON. Unknown privileged state
is retained as `unknown` and blocks a `native-l0` profile; the tool never changes
boot policy, loads a driver, or executes VMX instructions.

The owner_observation and owner_gate fields record the selected action, reason,
owner, and generation. Only a complete, active KNHV Boot L0 handoff can
produce acquire-native; unknown or conflicting evidence remains blocked.

`KNHV_CpuMatrix.exe` is a separate read-only target-machine probe. It temporarily
binds one user-mode thread to each active logical processor, records the
observable CPUID feature set, restores the original affinity, and emits a
`knhv-cpu-matrix-1` JSON file. A `pass` requires a complete uniform matrix with
VMX and Invariant TSC. The probe derives processor numbers from the Windows
active masks and checks them against the system-wide active count. It compares
processor lists before and after sampling. Failed queries, inconsistent counts,
or changed lists are reported as `blocked` with a `topology_error` value.
A blocked result is also expected
if affinity cannot be restored or processors expose different features. VMX
control MSRs, EPT/VPID, and IOMMU are reported as `unknown` because they need
privileged target-side validation.

`KNHV_EvidenceTool.exe` is a host-only encoder and gate reader for the target
evidence contract. `--emit-synthetic` creates a clearly marked laboratory
package, `--validate` checks its fixed wire header and SHA-256 envelope digest,
and `--gate` evaluates profile, stage, generation, and required flags. The
tool never turns a synthetic package into hardware evidence. `--verify-signature`
uses Windows `WinVerifyTrust` with revocation checks disabled and cache-only URL
retrieval. It reports `trusted`, `not-signed`, `untrusted`, or
`private-test-root` without changing the certificate store or setting
`SignatureVerified` in a manifest. A private test root is accepted only with
the explicit `--allow-test-root` option and remains unsuitable as a production
signing result.

Example offline flow:

```powershell
.\build\vscode\Release\bin\KNHV_EvidenceTool.exe `
  --emit-synthetic evidence.bin --out evidence-emit.json
.\build\vscode\Release\bin\KNHV_EvidenceTool.exe `
  --validate evidence.bin --out evidence-validate.json
.\build\vscode\Release\bin\KNHV_EvidenceTool.exe `
  --gate evidence.bin --profile synthetic-lab --stage release
.\build\vscode\Release\bin\KNHV_EvidenceTool.exe `
  --verify-signature .\build\vscode\Release\sys\KNHV.sys `
  --out driver-signature.json
```

The pure `knhv_vmx_capability` contract is the next validation boundary for a
privileged target collector. It normalizes VMX control MSR masks, checks the
primary/secondary/tertiary dependency rules, and rejects a mixed per-CPU EPT,
VPID, or feature-control profile. The model contains no MSR or VMX instruction;
the target collector must provide the raw snapshots and retain the per-CPU
evidence.

The `knhv_owner_observation` contract provides an owner observation gate and
applies the same fail-closed rule to
ownership evidence. It combines CPUID hypervisor state, Windows hypervisor and
VBS/HVCI observations, provider state, boot-handoff evidence, and a generation
counter. Only an active KNHV Boot L0 with complete handoff evidence can return
`acquire-native`; an external owner, WHP owner, synthetic owner, or unknown
state receives an explicit action and reason. The model does not claim that
HyperDbg or another hypervisor can share physical VMX ownership, and it never
executes VMX or MSR instructions.

The `knhv_target_evidence` contract defines a versioned target evidence manifest
for future hardware collection and release gates. It binds the chosen profile,
stage, owner state, CPU coverage, artifact and PDB hashes, generation, signature
state, time/telemetry status, recovery readiness, and device or performance proof.
A gate accepts a manifest only when its requested profile, stage, generation,
verdict, and required evidence flags all match. Caller-supplied flags add to
the profile and stage requirements. A non-synthetic release pass requires
`--expected-generation` from an independent capture record. The current model
validates supplied evidence only; it does not collect privileged state or claim
that a Native L0 hardware validation has completed.

The manifest writer is the host-only boundary that turns an already collected
snapshot into the fixed manifest. It checks the snapshot's version, profile,
stage, owner generation, source-clean observation, and signature result before
writing it. Synthetic snapshots require an explicit laboratory flag and cannot
carry hardware evidence. Native Intel capability and release profiles require
target hardware evidence and a trusted signature; the writer never reads VMX,
VT-d, DMA, device, or certificate-store state itself.

The target snapshot adapter is the boundary before the writer. It accepts a
versioned snapshot plus raw per-processor CPU and VMX samples, recomputes both
matrices and the owner decision from raw evidence, and checks the evidence
generation before forwarding a candidate to the writer. Complete native Intel
capabilities require the `GenuineIntel` vendor, CPUID VMX support and
`IA32_FEATURE_CONTROL` locked with VMX enabled outside SMX on every processor.
The native driver requires `IA32_VMX_BASIC` to report a region size of 1 to 4096
bytes and the write-back memory type. The CPU and VMX matrices must cover
`[0, processor_count)` and agree on processor groups and group-local
numbers. Blocked snapshots retain unsupported firmware or region values for
diagnosis. The adapter runs on the host. Privileged collection and hardware
execution run on the target.

A native owner claim requires agreement with the attached CPU evidence. A
hypervisor presence bit in a collected processor sample or a positive matrix
summary prevents the snapshot from verifying native ownership. Diagnostic
snapshots can retain the conflicting records. Stages that require verified
ownership reject the conflict.

The collector binding contract is the provenance boundary after package
verification. A target-side collector supplies its identity, capture id,
generation, timestamp window, sample counts, package digest, artifact hash, and
signature result. The host validator compares those fields with the decoded
snapshot and fails closed on stale, mixed, or incomplete evidence. It does not
make an unsigned record trusted and does not collect privileged state itself.
`GetTargetEvidenceSnapshotPackageDigest` exposes the digest only after the wire
header and stored SHA-256 have both been verified, so callers do not need to
reimplement package offsets.

For offline transport, `KNHV_EvidenceTool.exe` can encode the approved snapshot
and its raw samples into a bounded, SHA-256 protected package, then decode and
re-run the same validation before materializing a manifest:

```powershell
.\build\vscode\Release\bin\KNHV_EvidenceTool.exe `
  --emit-synthetic-snapshot snapshot.bin --out snapshot-emit.json
.\build\vscode\Release\bin\KNHV_EvidenceTool.exe `
  --validate-snapshot snapshot.bin --out snapshot-validate.json
```

After validation, the same executable can apply the profile, stage, and
generation gate to the decoded snapshot in one operation:

```powershell
.\build\vscode\Release\bin\KNHV_EvidenceTool.exe `
  --gate-snapshot snapshot.bin --profile synthetic-lab --stage release `
  --expected-generation 1 --out snapshot-gate.json
```

A blocked or malformed package returns a nonzero exit code and never becomes
a release manifest. This command evaluates supplied evidence only; it does
not acquire VMX ownership, start a driver, or touch devices.

For a non-synthetic `release` gate, supply `--expected-artifact-sha256`
alongside `--expected-generation`. Both `--gate` and `--gate-snapshot` accept
one nonzero, 64-character hexadecimal digest from the independent deployment
record. Use the same artifact or bundle digest convention as the collector.
An omitted digest for non-synthetic release is a usage error. A different
digest or missing verified-artifact evidence blocks an otherwise passing gate.

Non-synthetic release also requires `--expected-package-sha256`. Supply the
SHA-256 of the complete evidence file from an independently trusted capture
record. Its bytes include the envelope trailer, as read by `Get-FileHash
-Algorithm SHA256`. A different file returns `package-digest-mismatch` even
when the artifact digest and generation match. The envelope must still pass
the codec's integrity checks.
Boot identity and the collector's authenticity require their own evidence.

The synthetic command is a laboratory fixture only. A target collector must
provide the real per-processor samples and a matching generation; malformed,
truncated, or tampered packages are rejected before a manifest is written.

Run it once on the isolated validation target after copying the matching build:

```powershell
.\build\vscode\Release\bin\KNHV_CpuMatrix.exe `
  --out results\cpu_matrix.json
```

`KNHV_WHPBroker.exe` dynamically loads the system `WinHvPlatform.dll` and
queries `WHvGetCapability` to emit a `knhv-whp-probe-1` JSON snapshot. It does
not create a partition, map guest memory, create a vCPU, or execute a vCPU.
`--run` is intentionally blocked until a separately validated runner exists:

```powershell
.\build\vscode\Release\bin\KNHV_WHPBroker.exe --caps-only `
  --out results\whp_capabilities.json
```

To validate a built SYS and its matching PDB:

```powershell
.\build\vscode\Debug\bin\KNHV_ContractTests.exe `
  --root . `
  --driver .\build\vscode\Debug\sys\KNHV.sys
```

The following checks are explicit opt-ins and belong only on the isolated
Windows 11 25H2 / i7-14700KF target:

```powershell
.\build\vscode\Debug\bin\KNHV_ContractTests.exe --root . --hardware

.\build\vscode\Debug\bin\KNHV_ContractTests.exe `
  --root . `
  --driver .\build\vscode\Debug\sys\KNHV.sys `
  --signature `
  --allow-test-root

.\build\vscode\Debug\bin\KNHV_ContractTests.exe `
  --root . `
  --driver .\build\vscode\Debug\sys\KNHV.sys `
  --runtime --start --stop
```

`--signature` expects a test-signed image. `--runtime` requires a prepared
service, a kernel debugger, and a recovery path. The test only stops a service
that it started itself.

## Deterministic fault injection

Fault injection is disabled in normal builds. Use a separate build directory
to validate a launch-rollback configuration:

```powershell
$env:VSLANG = "1033"
cmake -S . -B build\vscode\FaultDebug -G Ninja `
  -DCMAKE_BUILD_TYPE=Debug `
  -DCMAKE_EXPORT_COMPILE_COMMANDS=ON `
  -DWDK_WINVER=0x0A00 `
  -DKNHV_BUILD_TESTS=ON `
  -DKNHV_FAULT_INJECTION=ON `
  -DKNHV_TEST_FAIL_CPU=0 `
  -DKNHV_TEST_FAIL_STAGE=8 `
  -DKNHV_ARTIFACT_ROOT=build\vscode\FaultDebug
cmake --build build\vscode\FaultDebug --parallel 4
.\build\vscode\FaultDebug\bin\KNHV_ContractTests.exe `
  --root . `
  --driver .\build\vscode\FaultDebug\sys\KNHV.sys
```

This command validates the fault-injection build and its artifact contract; it
does not load the driver or trigger a VMX launch.

`KNHV_TEST_FAIL_CPU` selects the logical processor and
`KNHV_TEST_FAIL_STAGE` selects a bounded stage. These hooks request a
controlled rollback; they do not emulate arbitrary hardware failures. To
exercise one, sign and register this separate SYS only on the isolated target,
attach KD, and retain the rollback log. The normal `--runtime --start --stop`
check expects a successful launch, so it is not the expected-result check for
an intentionally injected launch failure.

## Tool scripts

All scripts are intended to be run from the repository root. They use the
installed Visual Studio and WDK rather than hard-coded compiler paths.

| Script | Purpose | State changes |
| --- | --- | --- |
| `tools/Build-Driver.ps1` | Discover VS/WDK, configure, and build unsigned SYS/EXE/PDB artifacts | Writes only the selected build directory using `sys/`, `bin/`, and the root for linker PDBs |
| `tools/Build-And-Sign-Driver.ps1` | Build, create or reuse a local test certificate, then sign the SYS | Writes `certs/`, may install test certificates, and changes the SYS |
| `tools/Generate-Test-Certificate.ps1` | Create a private Root CA and kernel-code-signing leaf certificate | Writes `certs/` and may update certificate stores |
| `tools/Sign-Driver.ps1` | Sign an existing SYS and verify Authenticode plus kernel policy | Changes the specified SYS; requires `signtool.exe` and a certificate |
| `tools/Set-TestSigning.ps1` | Read or change Windows TESTSIGNING state | `-Status` is read-only; `-Enable` and `-Disable` change BCD and require a reboot |
| `tools/Run-Benchmarks.ps1` | Run the host-only benchmark suite and write a reproducibility manifest | Writes only the caller-selected output directory |

### Build helper

```powershell
.\tools\Build-Driver.ps1 -Configuration Debug
.\tools\Build-Driver.ps1 -Configuration Release
.\tools\Build-Driver.ps1 -Configuration Debug -ConfigureOnly
```

Use `-WdkRoot 'C:\Program Files (x86)\Windows Kits\10'` when automatic WDK
selection is not appropriate.

The legacy standalone probe entry point remains available from an x64 Native
Tools Command Prompt:

```bat
cd HV_PROBE_TESTER
build_msvc.bat
```

It writes `build\standalone\bin\KNHV_NativeVmxProbe.exe` and its PDB instead
of placing a binary beside the source file.

### Test certificate and signing

Signing is never enabled by the CMake presets. For an isolated test target:

```powershell
.\tools\Build-And-Sign-Driver.ps1 -Configuration Debug
```

The generated private key and password stay under the ignored `certs/`
directory. Do not commit them. `-Recreate` on
`Generate-Test-Certificate.ps1` replaces the local test chain and should only
be used when the existing chain is intentionally being retired.

For an existing certificate and SYS, the lower-level command is:

```powershell
.\tools\Sign-Driver.ps1 `
  -DriverPath .\build\vscode\Debug\sys\KNHV.sys `
  -Certificate .\certs\KNHV_test.pfx `
  -Password '<test-password>' `
  -AllowUntrustedTestCertificate
```

Do not put a real password in source control or shell history. A production
release needs the platform's approved kernel-code-signing process; a private
test root is not production trust.

### TESTSIGNING

```powershell
.\tools\Set-TestSigning.ps1 -Status
```

Only on the isolated test installation, from an elevated PowerShell:

```powershell
.\tools\Set-TestSigning.ps1 -Enable
# reboot before loading a test-signed driver
.\tools\Set-TestSigning.ps1 -Disable
# reboot again after disabling test mode
```

Secure Boot, enterprise policy, or firmware settings may reject TESTSIGNING.
Do not change it on a production machine.


## Acknowledgements

The implementation was informed by the Intel Software Developer's Manual and
public research projects such as [HyperDbg](https://github.com/HyperDbg/HyperDbg).

## License

MIT License. See [LICENSE](LICENSE).
