import mmap
import re
import struct
import subprocess
import tempfile
from pathlib import Path

import gdb
from elftools.elf.elffile import ELFFile

from ...utils import err, info, warn
from .utils import which


class SymbolMapper:
    """Load symbols in temporary ELF objects and track their GDB mappings."""

    __slots__ = ('text_base_addr', '_elf_cache', '_objcopy', '_gcc', '_last_sym_files')

    def __init__(self):
        self.text_base_addr = None
        self._elf_cache = None
        self._objcopy = None
        self._gcc = None
        self._last_sym_files = set()


    #
    # Native Symbol Support (Linux Only)
    # Inspired by Bata24
    #

    def add_native_symbols(self, sym_info_list):
        """
        Adds a list of symbols to gdb's internal symbol listing. Only function and global symbols are supported.
        Symbol info looks like:
        (symbol_name: str, base_addr: int, sym_type: str, size: int)
        If you don't know the size, pass 0.

        Explanation of how this works:
        Adding symbols to GDB is non-trivial, it requires the use of an entire object file. Because of its
        difficulty, this is currently only supported on ELFs. When adding a symbol, we use two binutils,
        gcc and objcopy. After making a small ELF, we strip it of everything but needed sections. We then
        use objcopy to one-by-one add a symbol to the file. Objcopy does not support sizing, so we do a byte
        patch on the binary to allow for a real size. Finally, the whole object is read in with the default
        gdb command: add-symbol-file.
        """

        if not self.check_native_symbol_support():
            err("Native symbol support not supported on this platform.")
            info("If you are on Linux and want native symbol support make sure you have gcc and objcopy.")
            return False

        if self.text_base_addr is None:
            err("Base address of the binary has not been discovered yet, please run the binary and try again.")
            return False

        self.clear()
        # GDB 18 ties a breakpoint to one objfile and its source line to
        # another if our section covers existing DWARF. Removing that object
        # then aborts in breakpoint_free_objfile. Keep the text symbols but
        # don't claim the address range already owned by a source objfile.
        claim_range = not self._has_source_info()
        args = []
        sizes = []
        text_size = 0
        try:
            for name, addr, typ, size in sym_info_list:
                if typ not in ("function", "object"):
                    warn(f"Skipping symbol {name}, type is not supported: {typ}")
                    continue
                if not name or not name.strip():
                    continue
                args.extend(("--add-symbol", f"{self._clean_string(name)}=.text:{addr:#x},global,{typ}"))
                sizes.append(size)
                if claim_range:
                    text_size = max(text_size, addr + (size or 1))
                if len(sizes) == 1500:
                    self._add_symbol_file(args, sizes, text_size)
                    args.clear()
                    sizes.clear()
                    text_size = 0
            if sizes:
                self._add_symbol_file(args, sizes, text_size)
        except Exception:
            self.clear()
            raise
        return True

    def _has_source_info(self):
        path = gdb.solib_name(self.text_base_addr) or gdb.current_progspace().filename
        if not path:
            return False
        if any(o.owner and o.owner.filename == path for o in gdb.objfiles()):
            return True
        if not Path(path).is_file():
            return True  # No local copy to inspect (remote debugging).
        with open(path, 'rb') as stream:
            obj = ELFFile(stream)
            return any(obj.get_section_by_name(s) is not None
                       for s in ('.debug_line', '.zdebug_line', '.gnu_debuglink'))

    def check_native_symbol_support(self):
        # validate binutils bins exist
        try:
            self._gcc = which("gcc")
            self._objcopy = which("objcopy")
        except FileNotFoundError as e:
            err(f"Binutils binaries not found: {e}")
            return False

        return True

    @staticmethod
    def _clean_string(string: str):
        return re.sub(r'[^\w_. :\-]', '_', string)

    def clear(self):
        for sym_file in self._last_sym_files:
            try:
                gdb.execute(f"remove-symbol-file {sym_file}", to_string=True)
            except gdb.error:
                # GDB drops the added objects itself when replacing the executable.
                pass
        self._last_sym_files.clear()

    def _construct_small_elf(self, path):
        if self._elf_cache is None:
            subprocess.run([self._gcc, '-x', 'c', '-c', '-', '-o', path],
                           input=b'int main(void) { return 0; }', check=True)
            subprocess.run([self._objcopy, '--strip-all', '--only-section=.text', path], check=True)
            subprocess.run([self._objcopy, '--only-keep-debug', path], check=True)
            self._elf_cache = path.read_bytes()
        else:
            path.write_bytes(self._elf_cache)

    @staticmethod
    def _force_update_sym_sizes(path, sizes, text_size):
        with path.open('r+b') as stream, mmap.mmap(stream.fileno(), 0) as data:
            elf = ELFFile(data)
            word = struct.Struct(('<' if elf.little_endian else '>') + ('Q' if elf.elfclass == 64 else 'I'))
            text = elf['e_shoff'] + elf.get_section_index('.text') * elf['e_shentsize']
            # sh_size follows the two 32-bit fields and three address-sized fields.
            word.pack_into(data, text + 8 + 3 * word.size, text_size)

            table = elf.get_section_by_name('.symtab')
            # sh_info is the first non-local index. Our stripped template has no globals.
            first = table['sh_info']
            if table.num_symbols() - first != len(sizes):
                raise ValueError('Unexpected number of symbols in objcopy output')
            size_offset = 16 if elf.elfclass == 64 else 8
            for index, size in enumerate(sizes, first):
                if size:
                    word.pack_into(data, table['sh_offset'] + index * table['sh_entsize'] + size_offset, size)

    def _add_symbol_file(self, args, sizes, text_size):
        with tempfile.TemporaryDirectory(dir='/tmp') as tmp:
            path = Path(tmp) / 'symbols.debug'
            self._construct_small_elf(path)
            subprocess.run([self._objcopy, *args, path], check=True)
            self._force_update_sym_sizes(path, sizes, text_size)
            gdb.execute(f"add-symbol-file {path} {self.text_base_addr:#x}", to_string=True)
            self._last_sym_files.add(str(path))

