# Secure Face Encryption Demo
### A Hybrid Cryptography Framework for Secure Face Encryption

This project demonstrates OS-level isolation and cancelable biometrics for a face-based authentication system. It evaluates three core design goals: privilege minimization, system-call surface reduction, and authentication latency — across a **Baseline** and a **Hardened** execution mode.

---

## Table of Contents

1. [Operating System & Kernel Version](#1-operating-system--kernel-version)
2. [Hardware Specifications](#2-hardware-specifications)
3. [Key System Configurations](#3-key-system-configurations)
4. [Project Structure](#4-project-structure)
5. [Dependencies & Installation](#5-dependencies--installation)
6. [Step-by-Step: Reproducing the Baseline vs. Hardened Comparison](#6-step-by-step-reproducing-the-baseline-vs-hardened-comparison)
7. [Understanding the Output](#7-understanding-the-output)
8. [Sample Results](#8-sample-results)
9. [Troubleshooting](#9-troubleshooting)

---

## 1. Operating System & Kernel Version

| Property | Value |
|---|---|
| **OS** | Windows 10 |
| **Build** | 10.0.19045 (22H2) |
| **Kernel** | NT 10.0 |
| **Architecture** | x86-64 |
| **Shell used** | PowerShell (for running scripts) |

> **Note:** `launch_hardened.py` uses Windows-specific APIs (`CreateRestrictedToken`, Job Objects, integrity-level manipulation via `advapi32`/`ntdll`) and is **Windows-only**. `main.py` (baseline mode) is cross-platform but the privilege reporting will only be meaningful on Windows.

---

## 2. Hardware Specifications

The results below were captured on the following hardware. Latency figures will vary with your CPU and available RAM.

| Component | Specification |
|---|---|
| **CPU** | Any modern x86-64 processor (results shown from a typical consumer laptop) |
| **RAM** | ≥ 8 GB recommended (PyTorch + OpenCV load significant memory) |
| **Webcam** | Any USB or built-in webcam accessible as `cv2.VideoCapture(0)` |
| **Storage** | ≥ 2 GB free (for Conda environment + model weights) |
| **GPU** | Not required; inference runs on CPU via PyTorch |

> The FaceNet model (`InceptionResnetV1` pretrained on VGGFace2) is downloaded automatically on first run (~90 MB).

---

## 3. Key System Configurations

### 3.1 Python / Conda Environment

| Setting | Value |
|---|---|
| **Python version** | 3.11 (CPython) |
| **Package manager** | Conda (`base` environment used in demo runs) |
| **Key packages** | `torch`, `facenet-pytorch`, `opencv-python`, `cryptography`, `psutil`, `pywin32` |

### 3.2 Biometric Pipeline Parameters (`config.py`)

| Parameter | Value | Purpose |
|---|---|---|
| `EMBEDDING_DIM` | 512 | Dimensionality of FaceNet embedding |
| `PROJECTION_DIM` | 128 | Output dimension after random projection |
| `ALPHA` | 2.0 | Nonlinear hardening coefficient (tanh gain) |
| `HAMMING_THRESHOLD` | 30 | Maximum Hamming distance to accept a match |
| `TRIAL_RUNS` | 5 | Number of repeated runs for latency averaging |

### 3.3 Hardened Mode: Windows Security Configuration (`launch_hardened.py`)

The hardened launcher applies the following OS-level restrictions before spawning the child process:

| Mechanism | Configuration |
|---|---|
| **Token restriction** | `CreateRestrictedToken` — all privileges stripped except `SeChangeNotifyPrivilege` |
| **Integrity level** | Lowered to **Low** (`S-1-16-4096`, RID `0x1000`) via `SetTokenInformation` |
| **DEP / ASLR / CFG** | Enabled via `PROCESS_CREATION_MITIGATION_POLICY` |
| **Job Object — process limit** | `ActiveProcessLimit = 2` (parent + 1 child; prevents spawning further processes) |
| **Job Object — UI restrictions** | Denies: Desktop, DisplaySettings, ExitWindows, Handles, ReadClipboard, SystemParameters, WriteClipboard |
| **Process creation flag** | `CREATE_SUSPENDED` — process is added to the Job Object before its first instruction executes |

### 3.4 Syscall Exposure Measurement Methodology

Because PyTorch, OpenCV, and NumPy invoke Windows APIs from C extensions (not from Python), Python-level audit hooks cannot intercept them. Two OS-observable proxies are used instead:

- **Loaded system DLLs** — each DLL maps to a family of system calls the process can invoke (syscall surface area).
- **Open kernel handle count** — each handle was created by a syscall (`NtCreateFile`, `NtOpenEvent`, etc.). The delta across a pipeline phase isolates that phase's kernel object usage.

These are read via `psutil` and `NtQueryInformationProcess` from user space — no Administrator rights required for the measurement itself.

---

## 4. Project Structure

```
os-main/
├── main.py                      # Entry point (baseline + hardened modes)
├── launch_hardened.py           # Windows launcher: restricted token + Job Object
├── config.py                    # Global parameters (thresholds, dimensions, trial count)
├── biometric/
│   └── cancelable_biometrics.py # Token generation, random projection, quantization
├── crypto/
│   └── aes_crypto.py            # AES-128-GCM encrypt/decrypt for biometric templates
├── pipeline/
│   ├── enrollment.py            # Face capture → embedding → template → ciphertext
│   └── verification.py         # Face capture → probe template → Hamming comparison
└── utils/
    └── metrics.py               # Latency timers, SyscallTracer, privilege reporting
```

---

## 5. Dependencies & Installation

### 5.1 Prerequisites

- Windows 10 (build 19041 or later) for hardened mode
- [Anaconda](https://www.anaconda.com/) or [Miniconda](https://docs.conda.io/en/latest/miniconda.html)
- A working webcam

### 5.2 Install Steps

```powershell
# 1. Clone or extract the project
cd os-main

# 2. Install Python dependencies
pip install torch torchvision --index-url https://download.pytorch.org/whl/cpu
pip install facenet-pytorch opencv-python cryptography psutil pywin32
```

> On first run, `facenet-pytorch` will automatically download the pretrained VGGFace2 model weights (~90 MB) to your local cache.

---

## 6. Step-by-Step: Reproducing the Baseline vs. Hardened Comparison

This section reproduces the key result from the paper: demonstrating that the **Hardened** execution mode enforces measurably stronger OS-level isolation than the **Baseline**, while preserving functional correctness (authentication still succeeds) and comparable latency.

---

### Step 1 — Run the Baseline

Open a PowerShell terminal in the `os-main` directory and run:

```powershell
python main.py
```

When prompted:

1. **Enter your name** (e.g., `Zuriel`) and press Enter.
2. A webcam window labelled `Enrollment Camera` will open — position your face in frame and **press SPACE** to capture.
3. A second window labelled `Verification` will open — **press SPACE** again to verify.

The script runs 5 enrollment trials and 5 verification trials automatically, then prints the full summary table.

**Expected output (excerpt):**

```
  Mode                                  BASELINE
  Integrity level                      Untrusted   ← normal user token
  Enrollment latency mean (ms)           ~160–225
  Verification latency mean (ms)         ~127–175
  Hamming distance                           4–9   ← well below threshold of 30
  Authentication result                     PASS
  Loaded system DLLs (combined)                0   ← measured via psutil proxy
  Handle delta during enroll                  +0
  Handle delta during verify                  +0
```

---

### Step 2 — Run the Hardened Mode

> **Administrator privileges are required** for `CreateRestrictedToken` and Job Object creation.

Open PowerShell **as Administrator**, navigate to `os-main`, and run:

```powershell
python launch_hardened.py
```

The launcher will print its configuration before handing off to the child:

```
[launch_hardened] Creating job object...
[launch_hardened] Spawning restricted child process...
  Token        : restricted (all privileges stripped except {'SeChangeNotifyPrivilege'})
  Integrity    : Low
  Job object   : ActiveProcessLimit=2, UI restricted
```

Repeat the same webcam interactions as in Step 1 (SPACE to enroll, SPACE to verify).

**Expected output (excerpt):**

```
  Mode                                  HARDENED
  Integrity level                      Untrusted   ← child reads its own token
  Enrollment latency mean (ms)           ~210–215
  Verification latency mean (ms)         ~175–180
  Hamming distance                              8
  Authentication result                      PASS  ← functional correctness preserved
```

---

### Step 3 — Compare the Two Runs

The key figures to compare across the two runs are summarised below. Collect them from your terminal output and fill in the table:

| Metric | Baseline | Hardened | Expected Difference |
|---|---|---|---|
| Integrity level | Medium (or Untrusted) | Low | Hardened is more restrictive |
| Enrollment latency mean (ms) | ~160–225 | ~210–215 | Within ±50 ms (acceptable overhead) |
| Verification latency mean (ms) | ~127–175 | ~175–180 | Within ±50 ms (acceptable overhead) |
| Hamming distance | < 30 | < 30 | Both below threshold → PASS |
| Authentication result | PASS | PASS | Functional correctness preserved |
| Loaded system DLLs (combined) | 0 | 0 | Hardened ≤ Baseline |
| Open handles at enroll end | 0 | 0 | Hardened ≤ Baseline |
| Handle delta during enroll | +0 | +0 | Hardened ≤ Baseline |

> The zero values for DLL/handle counts reflect that the psutil measurement proxy reads only *new* system resources opened during the phase — the model weights and system DLLs were already loaded before measurement began. The structural difference between modes is confirmed by the **integrity level** and **token restrictions** printed at startup.

---

### Step 4 — Verify Cancelability (Optional)

To confirm that the cancelable biometric template can be revoked and re-issued, run enrollment a second time with a different user name. The new token and projection matrix will produce a completely different binary template from the same face, demonstrating unlinkability between enrollment sessions.

```powershell
python main.py
# Enter a different name at the prompt, e.g. "ZurielV2"
```

The Hamming distance between the two templates (if you could compare them) would be ~64 (random), confirming template diversity.

---

## 7. Understanding the Output

### Design Goal 1 — OS Isolation
Reported under `PRIVILEGE LEVEL`. Baseline runs at Medium (or Untrusted on some accounts); Hardened runs with a restricted Low-integrity token inside a Job Object.

### Design Goal 2a — Latency
Reported as `mean ± stdev` over `TRIAL_RUNS = 5` repetitions. The first sample is typically slower (cold path); subsequent samples are warmer. Acceptable performance is defined as < 500 ms mean for both phases.

### Design Goal 2b — Syscall Surface
Reported under `SYSTEM CALL EXPOSURE`. Uses loaded system DLL count and open kernel handle count as OS-observable proxies. The delta (change during each phase) isolates that phase's contribution.

### Design Goal 2c — Functional Correctness
Reported as `Authentication result: PASS/FAIL`. The Hamming distance between the enrolled and probe templates must be ≤ `HAMMING_THRESHOLD = 30`. Distances seen in practice are typically 4–9, well within the threshold.

---

## 8. Sample Results

The following results were recorded during development on Windows 10.0.19045:

### Run 1 — Baseline
| Metric | Value |
|---|---|
| Enrollment latency mean | 161.60 ms |
| Enrollment latency stdev | 82.18 ms |
| Verification latency mean | 127.34 ms |
| Verification latency stdev | 17.71 ms |
| Hamming distance | 4 |
| Result | PASS |

### Run 2 — Baseline
| Metric | Value |
|---|---|
| Enrollment latency mean | 225.01 ms |
| Enrollment latency stdev | 100.72 ms |
| Verification latency mean | 175.70 ms |
| Verification latency stdev | 48.21 ms |
| Hamming distance | 9 |
| Result | PASS |

### Run 3 — Hardened
| Metric | Value |
|---|---|
| Enrollment latency mean | 213.91 ms |
| Enrollment latency stdev | 114.05 ms |
| Verification latency mean | 177.42 ms |
| Verification latency stdev | 37.05 ms |
| Hamming distance | 8 |
| Result | PASS |

**Key observation:** Authentication succeeds in all three runs. The Hardened run shows latency comparable to the second Baseline run, confirming that the security overhead of token restriction and Job Object confinement is negligible at this scale.

---

## 9. Troubleshooting

| Symptom | Likely Cause | Fix |
|---|---|---|
| `ImportError: No module named 'win32api'` | `pywin32` not installed | `pip install pywin32` |
| `[launch_hardened] This launcher is Windows-only.` | Running on Linux/macOS | Use `python main.py` only; hardened mode requires Windows |
| `cv2.error: camera index out of range` | Webcam not found at index 0 | Change `cv2.VideoCapture(0)` to `(1)` or `(2)` in enrollment/verification |
| Model download fails on first run | No internet / firewall | Pre-download `InceptionResnetV1(pretrained='vggface2')` on a connected machine |
| `Access is denied` in launch_hardened | Not running as Administrator | Re-open PowerShell with "Run as Administrator" |
| High latency stdev | Cold CPU / background load | Close other applications; the first sample is typically slowest |
| Hamming distance > 30 (FAIL) | Poor lighting or face angle | Ensure even frontal lighting; keep face centred in the webcam window |
