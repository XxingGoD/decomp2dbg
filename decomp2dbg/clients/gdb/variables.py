"""Publish the selected frame's decompiler variables as GDB convenience values."""

import re

import gdb


_X64 = ("rdi", "rsi", "rdx", "rcx", "r8", "r9")
_ARM = ("r0", "r1", "r2", "r3")
_AARCH64 = tuple(f"x{i}" for i in range(8))
_RISCV = tuple(f"a{i}" for i in range(8))
_IDA_BITS = {"_BYTE": 8, "_WORD": 16, "_DWORD": 32, "_QWORD": 64}
_ERRORS = (gdb.error, ValueError, TypeError, OverflowError)


def _argument_registers(arch):
    # The first line reports the effective ABI; the second is only GDB's
    # build-time default, which can differ for remote/cross debugging.
    try:
        osabi = gdb.execute("show osabi", to_string=True)
    except gdb.error:
        return None
    if '"GNU/Linux"' not in osabi.partition("\n")[0]:
        return None
    if arch.startswith("i386:x86-64"):
        return _X64
    if arch == "i386":
        return ()  # cdecl
    if arch.startswith("aarch64"):
        return _AARCH64
    if arch.startswith("arm"):
        return _ARM
    if arch.startswith("riscv:rv"):
        return _RISCV
    return None


def _type(arch, text):
    # Only look up type names. Neither types nor variable names from the RPC
    # are GDB expressions. Build pointer and array types with the Python API.
    text = re.sub(r"\b(?:const|volatile|restrict)\b", "", text or "")
    decl = re.fullmatch(r"([\w: ]+)([ *]*?)((?:\[\d+\]\s*)*)", text.strip())
    if not decl:
        return None
    name, stars, dims = decl.groups()
    name = " ".join(name.split())
    fixed = re.fullmatch(r"(unsigned |u)?(?:__)?int(8|16|32|64)(?:_t)?", name)
    if fixed:
        typ = arch.integer_type(int(fixed[2]), not fixed[1])
    elif name in _IDA_BITS:
        typ = arch.integer_type(_IDA_BITS[name], False)
    elif name in ("size_t", "ssize_t", "uintptr_t", "intptr_t"):
        bits = gdb.lookup_type("void").pointer().sizeof * 8
        typ = arch.integer_type(bits, name in ("ssize_t", "intptr_t"))
    else:
        try:
            typ = gdb.lookup_type(name)
        except gdb.error:
            if not stars:
                return None
            typ = gdb.lookup_type("void")
    for _ in range(stars.count("*")):
        typ = typ.pointer()
    for size in reversed(re.findall(r"\d+", dims)):
        typ = typ.array(int(size) - 1)
    return typ


def _at_entry(frame, data):
    if frame != gdb.newest_frame():
        return False
    if "at_entry" in data:
        return data["at_entry"] is True
    # An old server has no entry marker. Require independent confirmation.
    symbol = frame.function()
    return symbol is not None and frame.pc() == int(symbol.value().address)


def _frame_base(frame):
    # The return slot (not the caller SP) is offset zero in the IDA x86 frame.
    # The unwound caller SP is the CFA. It remains stable through a prologue,
    # even without a frame pointer. GDB may hide the caller of main.
    caller = frame.older()
    if caller is not None:
        cfa = int(caller.read_register("sp"))
    else:
        match = re.search(r"frame at (0x[\da-fA-F]+):", gdb.execute("info frame", to_string=True))
        if not match:
            return None
        cfa = int(match[1], 16)
    if not cfa:
        return None
    return cfa - gdb.lookup_type("void").pointer().sizeof


class VariableMapper:
    def __init__(self):
        self._values = {}

    def clear(self):
        for name, value in self._values.items():
            try:
                # Keep any value the user assigned since the previous refresh.
                current = gdb.convenience_variable(name)
                if current is not None and current.type == value.type and current.bytes == value.bytes:
                    gdb.set_convenience_variable(name, None)
            except gdb.error:
                continue
        self._values.clear()

    def _publish(self, registers, name, value):
        if not re.fullmatch(r"[a-zA-Z_][a-zA-Z_0-9]*", name or ""):
            return
        if registers.find(name) is not None or gdb.convenience_variable(name) is not None:
            return
        # Snapshot any lazy stack argument now, not after the inferior resumes.
        if value.is_lazy:
            value.fetch_lazy()
        gdb.set_convenience_variable(name, value)
        self._values[name] = value

    def update(self, data):
        self.clear()
        if not data or not (data.get("reg_vars") or data.get("stack_vars")):
            return
        try:
            frame = gdb.selected_frame()
            arch = frame.architecture()
            registers = arch.registers()
            if data.get("stack_vars"):
                self._stack(frame, arch, registers, data["stack_vars"])
            if data.get("reg_vars") and _at_entry(frame, data):
                self._arguments(frame, arch, registers, data["reg_vars"])
        except _ERRORS:
            self.clear()

    def _stack(self, frame, arch, registers, variables):
        sp = base = None
        for var in variables:
            try:
                offset = var.get("frame_offset")
                if offset is None and var.get("from_sp") is not None:
                    if sp is None:
                        sp = int(frame.read_register("sp"))
                    addr = sp + int(var["from_sp"], 0)
                else:
                    if base is None:
                        base = _frame_base(frame)
                    if base is None:
                        continue
                    if offset is not None:
                        addr = base + int(offset, 0)
                    else:
                        addr = base - int(var.get("from_frame"), 0)
                typ = _type(arch, var.get("type")) or gdb.lookup_type("void")
                self._publish(registers, var.get("name"), gdb.Value(addr).cast(typ.pointer()))
            except _ERRORS:
                continue

    def _arguments(self, frame, arch, registers, variables):
        abi = None if all(v.get("register") for v in variables) else _argument_registers(arch.name())
        word = gdb.lookup_type("void").pointer().sizeof
        floats = 0
        for var in variables:
            try:
                legacy = var.get("reg_name") or ""
                arg = re.fullmatch(r"arg(\d+)", legacy)
                reg = var.get("register") or (None if arg else legacy)
                typ = _type(arch, var.get("type"))
                code = typ.strip_typedefs().code if typ else None
                if code == gdb.TYPE_CODE_FLT and abi is _X64 and typ.sizeof in (4, 8):
                    # SysV allocates scalar FP and integer registers independently.
                    if not reg and floats < 8:
                        reg = f"xmm{floats}"
                    floats += 1
                elif code not in (gdb.TYPE_CODE_PTR, gdb.TYPE_CODE_INT, gdb.TYPE_CODE_BOOL,
                                  gdb.TYPE_CODE_ENUM, gdb.TYPE_CODE_CHAR) or typ.sizeof > word:
                    # Unknown register consumption: trust only explicit locations
                    # for this argument and the remainder of the prototype.
                    abi = None
                elif not reg and abi is not None:
                    index = int(var.get("index", arg[1] if arg else -1))
                    slot = index - floats
                    if 0 <= slot < len(abi):
                        reg = abi[slot]
                    elif slot >= len(abi) and floats <= 8:
                        # At a real entry point the stack starts immediately
                        # above the return address on x86, but at SP on the
                        # link-register ABIs (ARM, AArch64, and RISC-V).
                        stack_slot = slot - len(abi)
                        if abi in (_X64, ()):
                            stack_slot += 1
                        addr = int(frame.read_register("sp")) + word * stack_slot
                        value = gdb.Value(addr).cast(typ.pointer()).dereference()
                        self._publish(registers, var.get("name"), value)
                        continue
                if not reg:
                    continue
                reg = reg.lstrip("$").lower()
                value = frame.read_register(reg)
                if code == gdb.TYPE_CODE_FLT and reg.startswith("xmm"):
                    value = value["v4_float" if typ.sizeof == 4 else "v2_double"][0]
                if typ is not None:
                    value = value.cast(typ)
                self._publish(registers, var.get("name"), value)
            except _ERRORS:
                continue
