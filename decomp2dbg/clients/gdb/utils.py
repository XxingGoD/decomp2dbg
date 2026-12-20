import pathlib
from typing import Dict, Optional, Sequence, Union, Any, List, Callable
import subprocess
import os
from functools import lru_cache
import functools
import collections
import re
import tempfile
import hashlib
from pathlib import Path

from elftools.elf.elffile import ELFFile

from ...utils import gef_pystring, warn

import gdb

_remote_dir = None


def clear_runtime_caches():
    """Forget target-dependent observations and downloads, even if a PID is reused."""
    global _remote_dir
    for func in (identify_arch, is_remote_debug, get_filepath, checksec):
        func.cache_clear()
    if _remote_dir is not None:
        _remote_dir.cleanup()
        _remote_dir = None


@lru_cache()
def identify_arch():
    with open(get_filepath(), "rb") as fp:
        return ELFFile(fp).get_machine_arch()


def get_arch_func_args():
    # args taken from GEF
    arch_args = {
        "x64": ["$rdi", "$rsi", "$rdx", "$rcx", "$r8", "$r9"],
        "x86": [f'$esp+{x}' for x in range(0, 28, 4)],
        "ARM": ["$r0", "$r1", "$r2", "$r3"],
        "SPARC": ["$o0 ", "$o1 ", "$o2 ", "$o3 ", "$o4 ", "$o5 ", "$o7 "],
        "MIPS": ["$a0", "$a1", "$a2", "$a3"],
        "RISC-V": ["$a0", "$a1", "$a2", "$a3", "$a4", "$a5", "$a6", "$a7"]
    }

    arch = identify_arch()
    try:
        args = arch_args[arch]
    except KeyError:
        args = []

    return args


def vmmap_base_addrs():
    addr_maps = {}
    for mapping in gdb.execute("info proc mappings", to_string=True).splitlines():
        match = re.match(r"\s*(0x[0-9a-fA-F]+)\s+.*?(/.*)", mapping)
        if match:
            addr = int(match[1], 16)
            path = match[2].strip().removesuffix(" (deleted)")
            addr_maps[path] = min(addr, addr_maps.get(path, addr))
    return addr_maps


def _digest(filename):
    digest = hashlib.sha256()
    with open(filename, "rb") as fp:
        while chunk := fp.read(1024 * 1024):
            digest.update(chunk)
    return digest.digest()


def find_text_segment_base_addr(is_remote=False):
    mappings = vmmap_base_addrs()
    filename = gdb.current_progspace().filename
    if is_remote and filename and filename.startswith(("target:", ".gnu_debugdata for target:")):
        remote_path = filename.split("target:", 1)[1]
        if remote_path in mappings:
            return mappings[remote_path]

    filepath = get_filepath()
    if filepath in mappings:
        return mappings[filepath]
    if is_remote and filepath:
        # A local symbol file need not have the target's pathname.
        binary_hash = _digest(filepath)
        for path, addr in mappings.items():
            try:
                if _digest(download_file(path, use_cache=True)) == binary_hash:
                    return addr
            except gdb.error:
                continue
    raise RuntimeError(f"Unable to find the mapping for {filename or filepath}")


def is_32bit():
    return gdb.lookup_type("void").pointer().sizeof == 4


def pc():
    try:
        return gdb.selected_frame().pc()
    except gdb.error:
        return None


#
# GEF Clone
#

@lru_cache()
def which(program: str) -> Optional[pathlib.Path]:
    """Locate a command on the filesystem."""
    for path in os.environ["PATH"].split(os.pathsep):
        dirname = pathlib.Path(path)
        fpath = dirname / program
        if os.access(fpath, os.X_OK):
            return fpath

    raise FileNotFoundError(f"Missing file `{program}`")

def exec_external(command: Sequence[str], as_list: bool = False, **kwargs: Any) -> Union[str, List[str]]:
    """Execute an external command and return the result."""
    res = subprocess.check_output(command, stderr=subprocess.STDOUT, shell=kwargs.get("shell", False))
    return [gef_pystring(_) for _ in res.splitlines()] if as_list else gef_pystring(res)

@lru_cache(32)
def checksec(filename: str) -> Dict[str, bool]:
    """Check the security property of the ELF binary. The following properties are:
    - Canary
    - NX
    - PIE
    - Fortify
    - Partial/Full RelRO.
    Return a dict() with the different keys mentioned above, and the boolean
    associated whether the protection was found."""
    readelf = which("readelf")

    def __check_security_property(opt: str, filename: str, pattern: str) -> bool:
        cmd   = [readelf,]
        cmd  += opt.split()
        cmd  += [filename,]
        lines = exec_external(cmd, as_list=True)
        for line in lines:
            if re.search(pattern, line):
                return True
        return False

    results = collections.OrderedDict()
    results["Canary"] = __check_security_property("-rs", filename, r"__stack_chk_fail") is True
    has_gnu_stack = __check_security_property("-W -l", filename, r"GNU_STACK") is True
    if has_gnu_stack:
        results["NX"] = __check_security_property("-W -l", filename, r"GNU_STACK.*RWE") is False
    else:
        results["NX"] = False
    results["PIE"] = __check_security_property("-h", filename, r":.*EXEC") is False
    results["Fortify"] = __check_security_property("-s", filename, r"_chk@GLIBC") is True
    results["Partial RelRO"] = __check_security_property("-l", filename, r"GNU_RELRO") is True
    results["Full RelRO"] = results["Partial RelRO"] and __check_security_property("-d", filename, r"BIND_NOW") is True
    return results



@lru_cache()
def is_remote_debug() -> bool:
    """Return whether this inferior is on a GDB remote connection."""
    connection = getattr(gdb.selected_inferior(), "connection", None)
    if connection is not None:
        return connection.type in ("remote", "extended-remote")
    return "remote" in gdb.execute("maintenance print target-stack", to_string=True)


def pid() -> int:
    """Return the PID of the target process."""
    pid_ = gdb.selected_inferior().pid
    if not pid_:
        pid_ = gdb.selected_thread().ptid[1]
        if not pid_:
            raise RuntimeError("cannot retrieve PID for target process")

    return pid_



@lru_cache()
def get_filepath() -> Optional[str]:
    """Return the local absolute path of the file currently debugged."""
    filename = gdb.current_progspace().filename
    if is_remote_debug():
        if filename is None:
            return download_file(f"/proc/{pid()}/exe", use_cache=True)
        if filename.startswith(("target:", ".gnu_debugdata for target:")):
            return download_file(filename.split("target:", 1)[1], use_cache=True)
    elif filename is None:
        filename = get_path_from_info_proc()
    return str(Path(filename).resolve()) if filename else None


def get_path_from_info_proc() -> Optional[str]:
    for x in gdb.execute("info proc", to_string=True).splitlines():
        if x.startswith("exe = "):
            return x.split(" = ")[1].replace("'", "")
    return None


def download_file(remote_path: str, use_cache: bool = False, local_name: Optional[str] = None) -> Optional[str]:
    """Keep a private mirror for the lifetime of the current target only."""
    global _remote_dir
    if _remote_dir is None:
        _remote_dir = tempfile.TemporaryDirectory(prefix="d2d-")
    key = hashlib.sha256(os.fsencode(local_name or remote_path)).hexdigest()
    local_path = Path(_remote_dir.name) / key
    if not use_cache or not local_path.exists():
        try:
            gdb.execute(f"remote get {remote_path} {local_path}", to_string=True)
        except gdb.error:
            local_path.unlink(missing_ok=True)
            raise
    return str(local_path)


def is_alive() -> bool:
    """Check if GDB is running."""
    try:
        return gdb.selected_inferior().pid > 0
    except Exception:
        return False


def only_if_gdb_running(f: Callable) -> Callable:
    """Decorator wrapper to check if GDB is running."""

    @functools.wraps(f)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        if is_alive():
            return f(*args, **kwargs)
        else:
            warn("No debugging session active")

    return wrapper

