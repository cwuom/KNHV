# Validation tools and evidence

Host checks validate contracts and supplied records. They do not establish
hardware execution, compatibility, timing accuracy, or production readiness.
General L1 execution remains disabled. Run privileged checks only on an
isolated Windows target with a kernel debugger and a recovery image.

## Read-only tools

| Executable | Purpose |
| --- | --- |
| KNHV_Preflight.exe | Inspect ownership, firmware, and host policy; unknown prerequisites block native admission |
| KNHV_CpuMatrix.exe | Sample CPUID on each active logical processor and verify topology and restored affinity |
| KNHV_WHPBroker.exe | Query WHP capabilities; partition creation and execution remain disabled |
| KNHV_NativeVmxProbe.exe | Query the native driver's status and private probe evidence |

The owner observation gate requires consistent ownership and generation.
An external hypervisor or incomplete evidence cannot authorize native VMX.
Native provider capability transport is unavailable; preflight and candidate
benchmarks remain blocked rather than deriving readiness from host observations.

## Host benchmarks

| Executable | Measurement scope |
| --- | --- |
| KNHV_NativeLikeBench.exe | Host arithmetic and memory baseline |
| KNHV_VmxExitBench.exe | Host branch loop; no measured VM exits |
| KNHV_TscQpcBench.exe | Host clock observations |
| KNHV_EptHookBench.exe | Host page-selection loop; no hardware hooks |
| KNHV_DeviceIoBench.exe | Gated host loop; no physical device I/O |

These results are not hardware nested-VMX performance evidence. Candidate
runs require a verified native owner and stay blocked without that evidence.

## Evidence packages

KNHV_EvidenceTool.exe validates a versioned target evidence manifest and
bounded snapshot packages. Use --verify-signature for the offline
WinVerifyTrust policy, --validate-snapshot to inspect a package, and
--gate-snapshot to apply profile, stage, generation, and release requirements.

For native release, the manifest writer rejects missing hardware evidence,
untrusted signatures, and dirty sources. The snapshot adapter recomputes CPU and VMX
summaries from supplied samples. The collector binding checks capture identity,
generation, timestamp, package digest, artifact identity, and signature result.

Supply independently retained generation, artifact SHA-256, and complete
package SHA-256 values for a native release gate. Package integrity alone does
not authenticate a collector or prove execution on the claimed target.
Synthetic package commands produce labeled test fixtures; they do not execute
a guest and cannot satisfy native hardware evidence requirements.

## Hardware validation

Build options KNHV_NATIVE_HOST_MEMORY and KNHV_RUN_NATIVE_L2_PROBE default to
OFF. Capability observation alone leaves the general nested engine unavailable.
Native status and smoke-capture tools check the loaded driver identity and
processor coverage using retained target logs. Keep matching debug symbols
for review.
A private fixed-payload probe is separate from general L1 support.
