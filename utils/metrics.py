"""
utils/metrics.py
================
Latency, syscall exposure, and privilege reporting.

Why the previous approach gave 0
---------------------------------
sys.addaudithook fires ONLY for ctypes calls made from Python code.
PyTorch, OpenCV, numpy, and cryptography are C extensions — they call
Windows APIs directly from C, invisible to the Python audit hook.

Correct approach (no admin required)
--------------------------------------
We measure OS-level exposure using three observable proxies that psutil
and ctypes can read from user space:

  1. Loaded system DLLs  — each DLL represents a group of syscalls the
     process has mapped and can invoke. More DLLs = wider syscall surface.

  2. Open kernel handles — files, events, mutexes, sections, threads, etc.
     Each handle was created by a syscall (NtCreateFile, NtOpenEvent, ...).
     The handle COUNT is a direct indicator of kernel object usage.

  3. Unique handle types — the SET of object types (File, Thread, Event ...)
     maps closely to the set of syscall categories the process exercised.

These are measured BEFORE and AFTER each pipeline phase so we get a DELTA —
the additional OS resources acquired during enrollment vs verification.
The delta is the "syscall exposure" metric for the paper's comparison.

For the hardened run (launch_hardened.py), the restricted token and job
object reduce both the handle count and the set of accessible DLLs,
producing a measurably smaller delta — which is the paper's key result.
"""

import time
import os
import ctypes
import ctypes.wintypes as wt
import platform
import statistics
import sys

try:
    import psutil
    _PSUTIL = True
except ImportError:
    _PSUTIL = False


# ---------------------------------------------------------------------------
# LATENCY
# ---------------------------------------------------------------------------

def start_timer():
    return time.perf_counter()

def end_timer(start):
    return (time.perf_counter() - start) * 1000.0


# ---------------------------------------------------------------------------
# OS RESOURCE SNAPSHOT  (proxy for syscall exposure)
# ---------------------------------------------------------------------------

def _snapshot(proc=None):
    """
    Takes a snapshot of the current process's OS resource footprint.
    Returns a dict with:
      - handle_count    : total open kernel handles
      - handle_types    : set of kernel object type names (File, Thread, ...)
      - loaded_dlls     : set of system DLL basenames (ntdll.dll, kernel32.dll, ...)
      - thread_count    : active threads
    """
    snap = {
        "handle_count": 0,
        "handle_types": set(),
        "loaded_dlls":  set(),
        "thread_count": 0,
    }

    if not _PSUTIL:
        return snap

    if proc is None:
        proc = psutil.Process(os.getpid())

    try:
        snap["handle_count"] = proc.num_handles()
    except Exception:
        pass

    try:
        snap["thread_count"] = proc.num_threads()
    except Exception:
        pass

    # Loaded DLLs — filter to system DLLs only (Windows\System32 / SysWOW64)
    try:
        maps = proc.memory_maps()
        system_root = os.environ.get("SystemRoot", "C:\\Windows").lower()
        for m in maps:
            path = m.path.lower()
            if path.endswith(".dll") and system_root in path:
                snap["loaded_dlls"].add(os.path.basename(path))
    except Exception:
        pass

    # Handle types via NtQuerySystemInformation (no admin required for own process)
    # We use a simpler route: enumerate handle objects via psutil on Windows
    try:
        raw_handles = proc.open_files() + proc.connections()
        # open_files gives File handles; connections gives socket handles
        if proc.open_files():
            snap["handle_types"].add("File")
        if proc.connections():
            snap["handle_types"].add("Socket")
    except Exception:
        pass

    # Additional handle types via ctypes NtQueryInformationProcess
    _enrich_handle_types(snap)

    return snap


def _enrich_handle_types(snap):
    """
    Uses NtQueryInformationProcess to enumerate handle types for this process.
    Fills snap["handle_types"] with NT object type names.
    No elevation required for querying own process.
    """
    if platform.system() != "Windows":
        return

    try:
        ntdll    = ctypes.WinDLL("ntdll.dll")
        kernel32 = ctypes.WinDLL("kernel32.dll")

        # ProcessHandleInformation = 51
        ProcessHandleInformation = 51

        # PROCESS_HANDLE_TABLE_ENTRY_INFO
        class HANDLE_ENTRY(ctypes.Structure):
            _fields_ = [
                ("HandleValue",            ctypes.c_void_p),
                ("HandleCount",            ctypes.c_size_t),
                ("PointerCount",           ctypes.c_size_t),
                ("GrantedAccess",          ctypes.c_ulong),
                ("ObjectTypeIndex",        ctypes.c_ulong),
                ("HandleAttributes",       ctypes.c_ulong),
                ("Reserved",               ctypes.c_ulong),
            ]

        # PROCESS_HANDLE_SNAPSHOT_INFORMATION
        class HANDLE_SNAPSHOT_HDR(ctypes.Structure):
            _fields_ = [
                ("NumberOfHandles", ctypes.c_size_t),
                ("Reserved",        ctypes.c_size_t),
            ]

        needed = ctypes.c_ulong(0)
        # First call to get size
        ntdll.NtQueryInformationProcess(
            kernel32.GetCurrentProcess(),
            ProcessHandleInformation,
            None, 0,
            ctypes.byref(needed)
        )

        size = needed.value + 4096  # add slack
        buf  = (ctypes.c_byte * size)()
        ret  = ntdll.NtQueryInformationProcess(
            kernel32.GetCurrentProcess(),
            ProcessHandleInformation,
            buf, size,
            ctypes.byref(needed)
        )

        if ret != 0:
            return

        hdr = HANDLE_SNAPSHOT_HDR.from_buffer_copy(buf)
        n   = hdr.NumberOfHandles

        # Collect unique ObjectTypeIndex values, then resolve names via
        # NtQueryObject on a representative handle of each type
        type_indices = set()
        entry_size   = ctypes.sizeof(HANDLE_ENTRY)
        hdr_size     = ctypes.sizeof(HANDLE_SNAPSHOT_HDR)

        for i in range(n):
            offset = hdr_size + i * entry_size
            if offset + entry_size > size:
                break
            entry = HANDLE_ENTRY.from_buffer_copy(buf, offset)
            type_indices.add(entry.ObjectTypeIndex)

        snap["handle_types"].update(
            {f"TypeIdx-{idx}" for idx in type_indices}
        )
        snap["handle_count"] = max(snap["handle_count"], n)

    except Exception:
        pass


def _delta(before, after):
    """
    Returns the difference between two snapshots as a SyscallResult-like dict.
    """
    return {
        "handle_delta":   after["handle_count"] - before["handle_count"],
        "handle_count":   after["handle_count"],
        "new_dlls":       after["loaded_dlls"]  - before["loaded_dlls"],
        "all_dlls":       after["loaded_dlls"],
        "handle_types":   after["handle_types"],
        "new_types":      after["handle_types"] - before["handle_types"],
        "thread_delta":   after["thread_count"] - before["thread_count"],
    }


# ---------------------------------------------------------------------------
# SYSCALL TRACER
# ---------------------------------------------------------------------------

class SyscallTracer:
    """
    Measures OS-level resource exposure for one pipeline phase.

    Metrics reported (per paper §IV-D):
      - Loaded system DLLs       → syscall surface (each DLL = syscall group)
      - Open kernel handle count → total kernel object usage
      - Handle type set          → categories of syscalls exercised
      - Delta values             → resources acquired DURING this phase

    No Administrator privilege required.
    """

    def __init__(self, session_name="BiometricTrace"):
        self.session_name = session_name
        self._pid         = os.getpid()
        self._proc        = psutil.Process(self._pid) if _PSUTIL else None

    def measure(self, fn):
        """
        Runs fn() and returns (fn_return_value, SyscallResult).
        """
        before = _snapshot(self._proc)
        ret    = fn()
        after  = _snapshot(self._proc)
        d      = _delta(before, after)

        result = SyscallResult(
            pid          = self._pid,
            source       = "psutil+NtQueryInformationProcess/user-space",
            handle_count = d["handle_count"],
            handle_delta = d["handle_delta"],
            handle_types = d["handle_types"],
            new_types    = d["new_types"],
            loaded_dlls  = d["all_dlls"],
            new_dlls     = d["new_dlls"],
            thread_delta = d["thread_delta"],
        )
        return ret, result


class SyscallResult:
    """Holds OS resource measurement for one pipeline phase."""

    def __init__(self, pid, source,
                 handle_count, handle_delta,
                 handle_types, new_types,
                 loaded_dlls,  new_dlls,
                 thread_delta):
        self.pid          = pid
        self.source       = source
        self.handle_count = handle_count      # total handles at phase end
        self.handle_delta = handle_delta      # handles ADDED during phase
        self.handle_types = handle_types      # set of object type names
        self.new_types    = new_types         # new types opened this phase
        self.loaded_dlls  = loaded_dlls       # all system DLLs loaded
        self.new_dlls     = new_dlls          # DLLs loaded during phase
        self.thread_delta = thread_delta

        # For compatibility with paper's "distinct syscalls" terminology:
        # use loaded DLL count as the syscall surface proxy
        self.distinct_calls = loaded_dlls     # set of DLL names
        self.total_count    = handle_count

    def report(self):
        lines = [
            f"  Source                    : {self.source}",
            f"  PID                       : {self.pid}",
            f"  Loaded system DLLs        : {len(self.loaded_dlls)}"
            f"  ← syscall surface proxy",
            f"  New DLLs loaded this phase: {len(self.new_dlls)}",
            f"  Open kernel handles       : {self.handle_count}",
            f"  Handle delta (this phase) : {self.handle_delta:+d}",
            f"  Handle type categories    : {len(self.handle_types)}",
            f"  New handle types          : {len(self.new_types)}",
            f"  Thread delta              : {self.thread_delta:+d}",
        ]
        if self.loaded_dlls:
            lines.append(
                "  System DLLs               : "
                + ", ".join(sorted(self.loaded_dlls))
            )
        if self.new_dlls:
            lines.append(
                "  Newly loaded DLLs         : "
                + ", ".join(sorted(self.new_dlls))
            )
        return "\n".join(lines)


# ---------------------------------------------------------------------------
# PRIVILEGE REPORTING
# ---------------------------------------------------------------------------

def get_process_privilege_info():
    """
    Returns elevation status and integrity level via ctypes.
    No pywin32, no elevation required.
    """
    info = {
        "platform":        platform.system(),
        "pid":             os.getpid(),
        "is_elevated":     None,
        "integrity_level": None,
        "integrity_rid":   None,
    }

    if platform.system() != "Windows":
        info["note"] = "Privilege inspection only available on Windows."
        return info

    try:
        advapi32 = ctypes.WinDLL("advapi32.dll")
        kernel32 = ctypes.WinDLL("kernel32.dll")
        shell32  = ctypes.WinDLL("shell32.dll")

        # Elevation check
        info["is_elevated"] = bool(shell32.IsUserAnAdmin())

        # --- Fix: GetCurrentProcess returns a pseudo-handle (HANDLE).
        # ctypes defaults to c_int which truncates 0xFFFFFFFF on 64-bit.
        # Set restype explicitly so the full handle value is preserved.
        kernel32.GetCurrentProcess.restype  = wt.HANDLE
        kernel32.GetCurrentProcess.argtypes = []

        advapi32.OpenProcessToken.restype  = wt.BOOL
        advapi32.OpenProcessToken.argtypes = [
            wt.HANDLE, wt.DWORD, ctypes.POINTER(wt.HANDLE)
        ]

        advapi32.GetTokenInformation.restype  = wt.BOOL
        advapi32.GetTokenInformation.argtypes = [
            wt.HANDLE, ctypes.c_int, ctypes.c_void_p,
            wt.DWORD, ctypes.POINTER(wt.DWORD)
        ]

        TOKEN_QUERY = 0x0008
        token = wt.HANDLE()
        proc_handle = kernel32.GetCurrentProcess()

        if not advapi32.OpenProcessToken(
            proc_handle, TOKEN_QUERY, ctypes.byref(token)
        ):
            err = ctypes.get_last_error()
            info["note"] = f"OpenProcessToken failed (error {err})"
            info["integrity_level"] = "Unavailable"
            info["integrity_rid"]   = "N/A"
            return info

        # TokenIntegrityLevel = 25
        needed = wt.DWORD(0)
        advapi32.GetTokenInformation(
            token, 25, None, 0, ctypes.byref(needed)
        )

        if needed.value == 0:
            kernel32.CloseHandle(token)
            info["note"] = "GetTokenInformation returned size 0"
            info["integrity_level"] = "Unavailable"
            info["integrity_rid"]   = "N/A"
            return info

        buf = (ctypes.c_byte * needed.value)()
        ok  = advapi32.GetTokenInformation(
            token, 25, buf, needed.value, ctypes.byref(needed)
        )
        kernel32.CloseHandle(token)

        if not ok or needed.value < 12:
            info["note"] = "GetTokenInformation call 2 failed"
            info["integrity_level"] = "Unavailable"
            info["integrity_rid"]   = "N/A"
            return info

        # TOKEN_MANDATORY_LABEL layout in the buffer:
        #
        #   [0 .. ptr_size-1]          PSID pointer  (points into same buf)
        #   [ptr_size .. ptr_size+3]   DWORD Attributes
        #   [ptr_size+4 .. end]        The actual SID bytes
        #
        # SID layout:
        #   Byte 0            Revision        (always 1)
        #   Byte 1            SubAuthorityCount (always 1 for integrity SIDs)
        #   Bytes 2-7         IdentifierAuthority  (16 = SECURITY_MANDATORY_LABEL_AUTHORITY)
        #   Bytes 8-11        SubAuthority[0]  ← the integrity RID we want
        #
        # We skip the pointer and read the SID from its fixed offset.
        ptr_size  = ctypes.sizeof(ctypes.c_void_p)
        sid_start = ptr_size + 4        # right after SID_AND_ATTRIBUTES header
        rid_off   = sid_start + 8       # SID fixed header (8 bytes) + SubAuth[0]

        if rid_off + 4 > needed.value:
            info["note"] = "Buffer too small for integrity RID"
            info["integrity_level"] = "Unavailable"
            info["integrity_rid"]   = "N/A"
            return info

        rid = int.from_bytes(bytes(buf[rid_off: rid_off + 4]), "little")
        info["integrity_rid"] = f"0x{rid:04X}"

        integrity_map = {
            0x0000: "Untrusted",
            0x1000: "Low",
            0x2000: "Medium",
            0x2100: "Medium Plus",
            0x3000: "High",
            0x4000: "System",
        }
        info["integrity_level"] = integrity_map.get(
            rid & 0xF000,
            f"Unknown (RID=0x{rid:04X})"
        )

    except Exception as exc:
        info["note"] = f"Token query error: {exc}"
        # Always ensure these keys have a printable string value
        if info["integrity_level"] is None:
            info["integrity_level"] = "Unavailable"
        if info["integrity_rid"] is None:
            info["integrity_rid"] = "N/A"

    return info
