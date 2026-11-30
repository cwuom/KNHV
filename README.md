# KNHV

KanoHypervisor is an experimental Intel VT-x hypervisor for Windows x64.

Hardware nested VMX is under development. General L1 execution remains
disabled. Compatibility with unmodified VMX drivers, clock behavior, and
hardware performance have not been validated.

## Requirements

- Windows x64
- Intel processor with VMX and EPT enabled in firmware
- Visual Studio C++ build tools and MASM
- Windows SDK and matching Windows Driver Kit
- CMake and Ninja

Use an isolated Windows installation with a kernel debugger and a recovery
image for driver testing. KNHV refuses native ownership when another
hypervisor is already active.

## Build

Run from the repository root:

```powershell
.\tools\Build-Driver.ps1 -Configuration Debug
.\tools\Build-Driver.ps1 -Configuration Release
```

Artifacts are written to `build/vscode/<Configuration>/`:

- `sys/KNHV.sys`: native hypervisor driver
- `bin/KNHV_ContractTests.exe`: host-side regression tests
- `bin/KNHV_NativeVmxProbe.exe`: native VMX status tool
- `KNHV*.pdb`: debug symbols

Builds are unsigned by default. Signing and loading are separate steps.

## Tests

```powershell
.\build\vscode\Debug\bin\KNHV_ContractTests.exe --root .
ctest --test-dir build/vscode/Debug --output-on-failure
```

Host-side tests cover control logic and shared assembly contracts. Hardware
execution requires separate validation on the isolated target.

## Hardware options

Both options default to `OFF`:

| CMake option | Purpose |
| --- | --- |
| `KNHV_NATIVE_HOST_MEMORY` | Owned host page tables and per-CPU physical windows |
| `KNHV_RUN_NATIVE_L2_PROBE` | Fixed hardware L2 probe using VMLAUNCH and VMRESUME |

Query the loaded driver on the test target:

```powershell
.\build\vscode\Debug\bin\KNHV_NativeVmxProbe.exe --status
```

## Source layout

| Path | Contents |
| --- | --- |
| `src/core` | Driver entry and lifecycle |
| `src/vmx` | Native VMX, exits, memory, and teardown |
| `src/nested` | VMCS12, VMCS02, VMX instruction handling, and entry coordination |
| `src/asm` | Hardware entry, exit, and state restoration |
| `tests` | Regression tests |
| `tools` | Build and target-validation scripts |

## License

[MIT](LICENSE).
