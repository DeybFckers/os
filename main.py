"""
Secure Face Encryption Demo
===========================
Paper: A Hybrid Cryptography Framework for Secure Face Encryption

Run modes
---------
  python main.py --mode baseline   (default — normal user, no restrictions)
  python launch_hardened.py        (restricted token + job object, needs admin)

Design goals evaluated
-----------------------
  Goal 1  OS-level isolation      → measured via privilege level + handle/DLL delta
  Goal 2a Latency                 → mean ± stdev over TRIAL_RUNS
  Goal 2b System call exposure    → loaded system DLLs + open handle count
  Goal 2c Functional correctness  → enroll + verify succeed without error
"""

import argparse
import platform

from pipeline.enrollment import enroll
from pipeline.verification import verify
from utils.metrics import SyscallTracer, get_process_privilege_info


def section(title):
    print(f"\n{'='*52}")
    print(f"  {title}")
    print(f"{'='*52}")


def print_latency(label, mean_ms, stdev_ms, samples):
    print(f"  {label} latency  mean  : {mean_ms:.2f} ms")
    print(f"  {label} latency  stdev : {stdev_ms:.2f} ms")
    print(f"  Samples ({len(samples)} runs)    : "
          + ", ".join(f"{s:.1f}" for s in samples))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--mode", choices=["baseline", "hardened"], default="baseline"
    )
    args = parser.parse_args()

    print(f"\nSecure Face Encryption Demo  [{args.mode.upper()} mode]")
    print(f"Platform : {platform.system()} {platform.version()}")

    # ------------------------------------------------------------------
    # Design Goal 1 — OS isolation check
    # ------------------------------------------------------------------
    section("PRIVILEGE LEVEL  (Design Goal 1)")
    priv = get_process_privilege_info()
    print(f"  PID              : {priv['pid']}")
    print(f"  Elevated         : {priv.get('is_elevated', 'N/A')}")
    print(f"  Integrity level  : {priv.get('integrity_level') or 'N/A'}"
          f"  (RID {priv.get('integrity_rid') or 'N/A'})")
    if "note" in priv:
        print(f"  Note             : {priv['note']}")
    print()
    print("  Baseline target  : Medium integrity, not elevated")
    print("  Hardened target  : Low integrity, restricted token, job object")

    # ------------------------------------------------------------------
    # Design Goal 2a + 2c — Enrollment (latency + correctness)
    # ------------------------------------------------------------------
    section("ENROLLMENT PHASE  (Design Goals 2a, 2c)")
    tracer_enroll = SyscallTracer("EnrollTrace")
    stored, sr_enroll = tracer_enroll.measure(lambda: enroll())

    print(f"\n  User enrolled    : {stored['name']}")
    print_latency("Enrollment",
                  stored["latency"],
                  stored["latency_stdev"],
                  stored["latency_samples"])

    # ------------------------------------------------------------------
    # Design Goal 2a + 2c — Verification (latency + correctness)
    # ------------------------------------------------------------------
    section("VERIFICATION PHASE  (Design Goals 2a, 2c)")
    tracer_verify = SyscallTracer("VerifyTrace")
    vresult, sr_verify = tracer_verify.measure(
        lambda: verify(stored["name"], stored)
    )
    accepted, dist, mean_lat, stdev_lat, samples = vresult

    print_latency("Verification", mean_lat, stdev_lat, samples)
    print(f"  Hamming distance : {dist}")
    print(f"  Threshold        : {__import__('config').HAMMING_THRESHOLD}")

    if accepted:
        print(f"\n  Result  : SUCCESS — Welcome, {stored['name']}")
    else:
        print(f"\n  Result  : FAILED  (dist {dist} exceeds threshold)")

    # ------------------------------------------------------------------
    # Design Goal 2b — System call exposure
    # ------------------------------------------------------------------
    section("SYSTEM CALL EXPOSURE  (Design Goal 2b)")

    print("\n  METRIC EXPLANATION")
    print("  Because PyTorch/OpenCV/numpy call Windows APIs from C (not")
    print("  from Python), Python-level hooks cannot intercept them.")
    print("  We use two OS-observable proxies instead:")
    print("    • Loaded system DLLs  — each DLL = a group of syscalls")
    print("      the process has mapped and can invoke (surface area).")
    print("    • Open kernel handles — count of kernel objects created")
    print("      by the process (each was created by a syscall).")
    print("  The DELTA (change during a phase) isolates that phase's")
    print("  contribution. In the hardened run these numbers are smaller.")

    print("\n  [Enrollment]")
    print(sr_enroll.report())

    print("\n  [Verification]")
    print(sr_verify.report())

    combined_dlls = sr_enroll.loaded_dlls | sr_verify.loaded_dlls
    print(f"\n  Combined loaded system DLLs  : {len(combined_dlls)}")
    print(f"  Max open handles (enroll)    : {sr_enroll.handle_count}")
    print(f"  Max open handles (verify)    : {sr_verify.handle_count}")

    # ------------------------------------------------------------------
    # Summary table
    # ------------------------------------------------------------------
    section("SUMMARY TABLE")
    print(f"  {'Metric':<35} {'Value':>10}")
    print(f"  {'-'*45}")
    integrity_str = priv.get('integrity_level') or 'N/A'
    print(f"  {'Mode':<35} {args.mode.upper():>10}")
    print(f"  {'Integrity level':<35} {integrity_str:>10}")
    print(f"  {'Enrollment latency mean (ms)':<35} {stored['latency']:>10.2f}")
    print(f"  {'Enrollment latency stdev (ms)':<35} {stored['latency_stdev']:>10.2f}")
    print(f"  {'Verification latency mean (ms)':<35} {mean_lat:>10.2f}")
    print(f"  {'Verification latency stdev (ms)':<35} {stdev_lat:>10.2f}")
    print(f"  {'Hamming distance':<35} {dist:>10}")
    print(f"  {'Authentication result':<35} {'PASS' if accepted else 'FAIL':>10}")
    print(f"  {'Loaded system DLLs (combined)':<35} {len(combined_dlls):>10}")
    print(f"  {'Open handles at enroll end':<35} {sr_enroll.handle_count:>10}")
    print(f"  {'Open handles at verify end':<35} {sr_verify.handle_count:>10}")
    print(f"  {'Handle delta during enroll':<35} {sr_enroll.handle_delta:>+10}")
    print(f"  {'Handle delta during verify':<35} {sr_verify.handle_delta:>+10}")

    print(f"\n  Run complete. Mode: {args.mode.upper()}")
    print("  Run again with launch_hardened.py to compare.")


if __name__ == "__main__":
    main()
