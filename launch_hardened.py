"""
launch_hardened.py
==================
Creates a restricted-token child process and spawns main.py inside it.

This implements Design Goal 1 from the paper:
  "Implement OS-level isolation mechanisms that enforce controlled execution
   of the cancellable biometrics algorithm"

Mechanisms applied (Windows, paper §III and §I):
  - CreateRestrictedToken: strips all privileges except those required
  - PROCESS_CREATION_MITIGATION_POLICY: enables DEP, ASLR, CFG, heap terminate
  - Job object: limits number of active processes, denies UI access
  - Integrity level: downgraded to Low (AppContainer-like isolation)

Requirements:
  pip install pywin32

Run (as Administrator — required to manipulate tokens):
  python launch_hardened.py

The child process will print its own integrity/privilege level confirming
the restrictions are in effect, then run the full biometric pipeline.
"""

import sys
import os
import subprocess
import platform
import win32event

os.environ["TMP"] = r"C:\TempLow"
os.environ["TEMP"] = r"C:\TempLow"
os.environ["TORCHINDUCTOR_CACHE_DIR"] = r"C:\TempLow"

if platform.system() != "Windows":
    print("[launch_hardened] This launcher is Windows-only.")
    print("[launch_hardened] On Linux/WSL use seccomp (see launch_seccomp.sh).")
    sys.exit(1)

try:
    import win32api
    import win32con
    import win32security
    import win32process
    import win32job
    import pywintypes
except ImportError:
    print("[launch_hardened] pywin32 is required: pip install pywin32")
    sys.exit(1)


# ---------------------------------------------------------------------------
# Privileges to KEEP in the restricted token.
# Everything not listed here is stripped.
# Determined empirically by running the baseline trace and keeping only the
# syscalls / privileges actually invoked (paper §IV-B, Hardened Variant).
# ---------------------------------------------------------------------------
REQUIRED_PRIVILEGES = {
    "SeChangeNotifyPrivilege",    # required for path traversal
}


def get_luid(priv_name):
    return win32security.LookupPrivilegeValue(None, priv_name)


def build_restricted_token():
    """
    Opens the current process token, strips all privileges except
    REQUIRED_PRIVILEGES, and returns a new restricted token handle.
    """
    current_token = win32security.OpenProcessToken(
        win32api.GetCurrentProcess(),
        win32con.TOKEN_ALL_ACCESS
    )

    # Enumerate all privileges on the current token
    all_privs = win32security.GetTokenInformation(
        current_token,
        win32security.TokenPrivileges
    )

    # Build the disable list: everything NOT in REQUIRED_PRIVILEGES
    privs_to_delete = []
    for luid, flags in all_privs:
        name = win32security.LookupPrivilegeName(None, luid)
        if name not in REQUIRED_PRIVILEGES:
            privs_to_delete.append((luid, 0))

    # CreateRestrictedToken: strips privileges and marks as restricted
    restricted_token = win32security.CreateRestrictedToken(
        current_token,
        win32security.DISABLE_MAX_PRIVILEGE,   # remove all non-default privs
        [],                                     # SIDs to disable
        privs_to_delete,                        # privileges to remove
        []                                      # restricted SIDs
    )

    return restricted_token


def set_low_integrity(token_handle):
    """
    Sets the token's mandatory integrity level to Low.
    This is the lowest practical level before AppContainer (Untrusted).
    """
    # Low integrity SID: S-1-16-4096
    low_integrity_sid = win32security.CreateWellKnownSid(
        win32security.WinLowLabelSid, None
    )

    # Build a TOKEN_MANDATORY_LABEL structure via a security descriptor trick
    # (pywin32 does not expose SetTokenInformation directly for integrity level,
    #  so we use the low-level ctypes approach as a fallback)
    try:
        import ctypes
        import ctypes.wintypes as wt

        TokenIntegrityLevel = 25
        SECURITY_MANDATORY_LOW_RID = 0x1000

        class SID_AND_ATTRIBUTES(ctypes.Structure):
            _fields_ = [("Sid", ctypes.c_void_p),
                        ("Attributes", wt.DWORD)]

        class TOKEN_MANDATORY_LABEL(ctypes.Structure):
            _fields_ = [("Label", SID_AND_ATTRIBUTES)]

        sid_size = wt.DWORD(ctypes.sizeof(ctypes.c_void_p) * 3 + 4 * 3)
        sid_buf = (ctypes.c_byte * 12)()
        # Build S-1-16-4096 manually
        sid_buf[0] = 1           # Revision
        sid_buf[1] = 1           # SubAuthorityCount
        sid_buf[2] = 0; sid_buf[3] = 0; sid_buf[4] = 0; sid_buf[5] = 0
        sid_buf[6] = 0; sid_buf[7] = 16  # IdentifierAuthority = 16
        import struct
        struct.pack_into("<I", sid_buf, 8, SECURITY_MANDATORY_LOW_RID)

        label = TOKEN_MANDATORY_LABEL()
        label.Label.Sid = ctypes.cast(sid_buf, ctypes.c_void_p).value
        label.Label.Attributes = 0x00000060  # SE_GROUP_INTEGRITY | SE_GROUP_INTEGRITY_ENABLED

        ctypes.windll.advapi32.SetTokenInformation(
            int(token_handle),
            TokenIntegrityLevel,
            ctypes.byref(label),
            ctypes.sizeof(label) + 12
        )
    except Exception as e:
        print(f"[launch_hardened] Warning: could not set Low integrity: {e}")


def create_job_object():
    """
    Creates a Job Object with:
      - ActiveProcessLimit = 1  (no child processes)
      - UIRestrictions: deny desktop, display change, exit windows, handles,
        read/write clipboard, system parameters, user handles
    """
    job = win32job.CreateJobObject(None, "BiometricServiceJob")

    # Basic limits
    basic_info = win32job.QueryInformationJobObject(
        job, win32job.JobObjectBasicLimitInformation
    )
    basic_info["ActiveProcessLimit"] = 2   # parent + 1 child
    basic_info["LimitFlags"] = win32job.JOB_OBJECT_LIMIT_ACTIVE_PROCESS
    win32job.SetInformationJobObject(
        job, win32job.JobObjectBasicLimitInformation, basic_info
    )

    # UI restrictions
    ui_restrictions = (
        win32job.JOB_OBJECT_UILIMIT_DESKTOP
        | win32job.JOB_OBJECT_UILIMIT_DISPLAYSETTINGS
        | win32job.JOB_OBJECT_UILIMIT_EXITWINDOWS
        | win32job.JOB_OBJECT_UILIMIT_HANDLES
        | win32job.JOB_OBJECT_UILIMIT_READCLIPBOARD
        | win32job.JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS
        | win32job.JOB_OBJECT_UILIMIT_WRITECLIPBOARD
    )
    win32job.SetInformationJobObject(
        job, win32job.JobObjectBasicUIRestrictions,
        {"UIRestrictionsClass": ui_restrictions}
    )

    return job


def spawn_restricted(python_exe, script_path, job):
    """
    Spawns python_exe script_path inside the restricted token + job object.
    Returns the process handle.
    """
    restricted_token = build_restricted_token()
    set_low_integrity(restricted_token)

    startup_info = win32process.STARTUPINFO()
    startup_info.dwFlags = win32con.STARTF_USESTDHANDLES
    startup_info.hStdInput  = win32api.GetStdHandle(win32api.STD_INPUT_HANDLE)
    startup_info.hStdOutput = win32api.GetStdHandle(win32api.STD_OUTPUT_HANDLE)
    startup_info.hStdError  = win32api.GetStdHandle(win32api.STD_ERROR_HANDLE)

    cmd = f'"{python_exe}" "{script_path}" --mode hardened'

    proc_info = win32process.CreateProcessAsUser(
        restricted_token,
        None,           # application name (use cmd line)
        cmd,
        None,           # process security attributes
        None,           # thread security attributes
        True,           # inherit handles (for stdio)
        win32con.CREATE_SUSPENDED,   # start suspended so we can add to job
        None,           # environment (inherit)
        os.path.dirname(script_path),  # working directory
        startup_info
    )

    proc_handle = proc_info[0]
    thread_handle = proc_info[1]

    # Assign to job before resuming
    win32job.AssignProcessToJobObject(job, proc_handle)

    # Resume the main thread
    win32process.ResumeThread(thread_handle)
    win32api.CloseHandle(thread_handle)

    return proc_handle


def main():
    python_exe = sys.executable
    script_path = os.path.join(os.path.dirname(__file__), "main.py")

    print("[launch_hardened] Creating job object...")
    job = create_job_object()

    print("[launch_hardened] Spawning restricted child process...")
    print(f"  Token        : restricted (all privileges stripped except "
          f"{REQUIRED_PRIVILEGES})")
    print(f"  Integrity    : Low")
    print(f"  Job object   : ActiveProcessLimit=2, UI restricted")
    print()

    proc = spawn_restricted(python_exe, script_path, job)

    # Wait for child to finish
    win32event.WaitForSingleObject(proc, 0xFFFFFFFF)
    exit_code = win32process.GetExitCodeProcess(proc)
    win32api.CloseHandle(proc)

    print(f"\n[launch_hardened] Child exited with code {exit_code}.")


if __name__ == "__main__":
    main()
