import textwrap
import argparse
import contextlib
import io
import re

import gdb

from ..client import DecompilerClient
from ...utils import err, info, warn
from .utils import checksec, clear_runtime_caches, find_text_segment_base_addr, get_filepath, is_alive, is_remote_debug
from .symbol_mapper import SymbolMapper
from .variables import VariableMapper
from .decompiler_pane import DecompilerPane

#
# Decompiler Client Interface
#


class GDBDecompilerClient(DecompilerClient):
    def __init__(self, gdb_client, name="decompiler", host="127.0.0.1", port=3662):
        super(GDBDecompilerClient, self).__init__(name=name, host=host, port=port)
        self.gdb_client: "GDBClient" = gdb_client
        self.symbol_mapper = SymbolMapper()
        self.variables = VariableMapper()
        self._is_pie = None
        self._symbol_token = ""

    def connect(self, name=None, host=None, port=None, *, base_addr_start=None, base_addr_end=None):
        if self.connected:
            self.disconnect()
        clear_runtime_caches()
        self.gdb_client.base_addr_start = base_addr_start
        self.gdb_client.base_addr_end = base_addr_end
        self.gdb_client.base_manually_set = base_addr_start is not None
        try:
            return super().connect(name=name, host=host, port=port)
        finally:
            if not self.connected and self.gdb_client.base_manually_set:
                self.gdb_client._reset_target()

    @property
    def text_base_addr(self):
        return self.gdb_client.base_addr_start

    def _clear_loaded_state(self):
        self._symbol_token = ""
        self._is_pie = None
        self.clear_variables()
        self.symbol_mapper.clear()
        self.symbol_mapper.text_base_addr = None

    @property
    def is_pie(self):
        if self._is_pie is None:
            self._is_pie = self.gdb_client.is_pie

        return self._is_pie

    def rebase_addr(self, addr, up=False):
        if self.supports_offsets or self.gdb_client.base_manually_set or self.is_pie:
            base = self.text_base_addr
            if base is None:
                raise RuntimeError("No target base address available")
            return addr + base if up else addr - base
        return addr

    def decompiler_connected(self):
        self.gdb_client.on_decompiler_connected(self.name)

    def decompiler_disconnected(self):
        self.gdb_client.on_decompiler_disconnected(self.name)

    def update_symbols(self):
        self.gdb_client.ensure_target()
        if not self.native_sym_support:
            return False

        changes = self.symbol_changes(self._symbol_token)
        if changes is None:
            return True

        func_headers = changes["function_headers"]
        global_vars = changes["global_vars"]
        syms_to_add = []
        sym_name_set = set()
        for addr, func in func_headers.items():
            syms_to_add.append((func["name"], int(addr, 0), "function", func["size"]))
            sym_name_set.add(func["name"])

        for addr, global_var in global_vars.items():
            clean_name = re.sub(r"[^a-zA-Z0-9_]", "_", global_var["name"])
            if clean_name not in sym_name_set:
                syms_to_add.append((clean_name, int(addr, 0), "object", 8))

        # The mapper replaces the entire symbol set, including an empty one.
        self._symbol_token = ""
        try:
            self.symbol_mapper.text_base_addr = self.text_base_addr
            if not self.symbol_mapper.add_native_symbols(syms_to_add):
                return False
        except Exception as e:
            err(f"Failed to set symbols natively: {e}")
            return False

        self._symbol_token = changes["token"]
        return True

    def update_global_vars(self):
        return self.global_vars

    def update_function_headers(self):
        return self.function_headers

    def update_function_data(self, addr):
        self.variables.update(self.function_data(addr))

    def clear_variables(self):
        self.variables.clear()


#
# Command Interface
#

class DecompilerCommand(gdb.Command):
    """Connect to and control decompilers from GDB"""

    def __init__(self, decompiler, gdb_client):
        super(DecompilerCommand, self).__init__("decompiler", gdb.COMMAND_USER)
        self.decompiler = decompiler
        self.gdb_client = gdb_client
        self.arg_parser = self._init_arg_parser()

    def invoke(self, arg, from_tty):
        raw_args = arg.split()

        # Handle help requests (--help, -h, help) or show usage when no args provided
        if not raw_args or '--help' in raw_args or '-h' in raw_args or 'help' in raw_args:
            self.arg_parser.print_help()
            return

        # Parse arguments
        try:
            f = io.StringIO()
            with contextlib.redirect_stderr(f):
                args = self.arg_parser.parse_args(raw_args)
        except SystemExit:
            err("Missing or invalid arguments.")
            self.arg_parser.print_help()
            return
        except (RuntimeError, RuntimeWarning):
            return
        except Exception as e:
            err(f"Error parsing args: {e}")
            self.arg_parser.print_help()
            return

        if args.command == "connect" and not is_alive():
            warn("No debugging session active")
            print("\nThe 'decompiler connect' command requires an active debugging session.")
            print("Start debugging with 'run', 'start', or attach to a process first.")
            print("\nFor usage information, run: decompiler --help")
            return

        self._handle_cmd(args)

    @staticmethod
    def _init_arg_parser():
        parser = argparse.ArgumentParser(epilog="""
        Example runs:
        `decompiler connect ida` |
        `decompiler connect ghidra --host 192.168.1.2` |
        `decompiler connect ida --base-addr-start 0x00007ffff7452000 --base-addr-end 0x00007ffff766d000`
        """)
        commands = ["connect", "disconnect", "info"]
        parser.add_argument(
            'command', type=str, choices=commands, help="""
            Commands:
            [connect]: connects a decompiler by name, with optional host, port, and base address.
            [disconnect]: disconnects the current decompiler and removes its panel.
            [info]: lists useful info about connected decompilers
            """
        )
        parser.add_argument(
            'decompiler_name', type=str, nargs="?", help="""
            The name of the decompiler, which can be anything you like. It's suggested
            to use names like 'ida2' or 'ghidra1'. Required only for connect.
            """
        )
        parser.add_argument(
            '--host', type=str, default="localhost"
        )
        parser.add_argument(
            '--port', type=int, default=3662
        )
        parser.add_argument(
            '--base-addr-start', type=lambda x: int(x,0)
        )
        parser.add_argument(
            '--base-addr-end', type=lambda x: int(x,0), help="Exclusive end of the mapped address range"
        )

        return parser

    def _handle_cmd(self, args):
        cmd = args.command
        handler_str = f"_handle_{cmd}"
        handler = getattr(self, handler_str)
        handler(args)

    def _handle_connect(self, args):
        if not args.decompiler_name:
            err("You must provide a decompiler name when using this command!")
            return

        start, end = args.base_addr_start, args.base_addr_end
        if (start is None) != (end is None):
            err("You must use --base-addr-start and --base-addr-end together")
            return
        if start is not None and not 0 <= start < end:
            err("Expected 0 <= base-addr-start < base-addr-end")
            return

        try:
            connected = self.decompiler.connect(
                name=args.decompiler_name, host=args.host, port=args.port,
                base_addr_start=start, base_addr_end=end,
            )
        except Exception as e:
            err(f"Failed to connect to decompiler: {e}")
            return
        if not connected:
            err("Failed to connect to decompiler!")
            return

        info("Connected to decompiler!")

    def _handle_disconnect(self, args):
        self.decompiler.disconnect()
        info("Disconnected decompiler!")

    def _handle_info(self, args):
        if self.decompiler.connected and is_alive():
            try:
                self.gdb_client.ensure_target()
            except Exception as e:
                warn(str(e))
        info("Decompiler Info:")
        print(textwrap.dedent(
            f"""\
            Name: {self.gdb_client.name}
            Base Addr Start: {hex(self.gdb_client.base_addr_start) 
            if isinstance(self.gdb_client.base_addr_start, int) else self.gdb_client.base_addr_start}
            Base Addr End: {hex(self.gdb_client.base_addr_end)
            if isinstance(self.gdb_client.base_addr_end, int) else self.gdb_client.base_addr_end}
            """
        ))


class GDBClient:
    def __init__(self):
        self.dec_client = GDBDecompilerClient(self)
        self.cmd_interface = DecompilerCommand(self.dec_client, self)
        self.dec_pane = DecompilerPane(self.dec_client)

        self.name = None
        self.base_manually_set = False
        self.base_addr_start = None
        self.base_addr_end = None
        self._target = None
        self._connected_filename = None
        self._pane_registered = False
        self._target_events = []

    def register_decompiler_context_pane(self, decompiler_name):
        gdb.events.stop.connect(self.dec_pane.display_pane_and_title)

    def deregister_decompiler_context_pane(self, decompiler_name):
        gdb.events.stop.disconnect(self.dec_pane.display_pane_and_title)

    def find_text_segment_base_addr(self, is_remote=False):
        return find_text_segment_base_addr(is_remote=is_remote)

    @property
    def is_pie(self):
        checksec_status = checksec(get_filepath())
        return checksec_status["PIE"]  # if pie we will have offset instead of abs address.

    #
    # Event Handlers
    #

    def _reset_target(self):
        self._target = None
        self.base_addr_start = None
        self.base_addr_end = None
        self.base_manually_set = False
        clear_runtime_caches()
        self.dec_client._clear_loaded_state()
        self.dec_pane.ready_to_display = False

    def _target_gone(self, event):
        if self._target is None:
            return
        inferior, _, _, progspace, _, _ = self._target
        if getattr(event, "inferior", inferior) != inferior or getattr(event, "progspace", progspace) != progspace:
            return
        if self.base_manually_set:
            # A shared library may move or be absent on the next run.
            self.dec_client.disconnect()
        else:
            self._reset_target()

    def ensure_target(self):
        inferior = gdb.selected_inferior()
        progspace = gdb.current_progspace()
        target = (inferior, inferior.pid, inferior.connection_num, progspace,
                  progspace.filename, inferior.architecture().name())
        if target == self._target:
            return
        # A restarted executable can be rebased; a different binary or an
        # explicit library mapping requires the user to choose the server again.
        if progspace.filename != self._connected_filename or (self._target and self.base_manually_set):
            self.dec_client.disconnect()
            raise RuntimeError("Target changed; reconnect with the new mapping")
        if self._target is not None:
            self._reset_target()
        if not inferior.pid:
            raise RuntimeError("No debugging session active")
        if not self.base_manually_set:
            self.base_addr_start = self.find_text_segment_base_addr(is_remote=is_remote_debug())
        self._target = target

    def on_decompiler_connected(self, decompiler_name):
        self.name = decompiler_name
        self._connected_filename = gdb.current_progspace().filename
        self.dec_client.update_symbols()
        if not self._pane_registered:
            self.register_decompiler_context_pane(decompiler_name)
            self._pane_registered = True
            for event in (gdb.events.exited, gdb.events.clear_objfiles):
                event.connect(self._target_gone)
                self._target_events.append(event)

    def on_decompiler_disconnected(self, decompiler_name):
        self.name = None
        self._connected_filename = None
        for event in self._target_events:
            event.disconnect(self._target_gone)
        self._target_events.clear()
        try:
            if self._pane_registered:
                self._pane_registered = False
                self.deregister_decompiler_context_pane(decompiler_name)
        finally:
            self._reset_target()
