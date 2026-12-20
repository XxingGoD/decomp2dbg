"""Unified decomp2dbg XML-RPC server. Only plain Python data crosses GUI threads."""

from bisect import bisect_right
from concurrent.futures import Future
from contextlib import ExitStack
import socket
import sys
import threading
from uuid import uuid4
from xmlrpc.server import SimpleXMLRPCServer, SimpleXMLRPCRequestHandler

from declib.api import DecompilerInterface
from declib.artifacts import (Comment, Decompilation, FunctionHeader, GlobalVariable,
                              StackVariable, Struct)


class RequestHandler(SimpleXMLRPCRequestHandler):
    rpc_paths = ('/RPC2',)
    timeout = 10


class DecompilationCache:
    """One generation of native snapshots. Never retain IDA or Java objects."""

    def __init__(self):
        self.headers = None
        self.globals = None
        self.structs = None
        self.starts = []
        self.ranges = {}
        self.code = {}
        self.variables = {}
        self.token = uuid4().hex

    def containing(self, addr):
        index = bisect_right(self.starts, addr) - 1
        if index >= 0:
            start = self.starts[index]
            if addr < self.ranges[start][0]:
                return start
        return None

    def store_decompilation(self, func_addr, decomp):
        lines = decomp.text.splitlines()
        locations = {}
        for line, addresses in (decomp.line_map or {}).items():
            if line is None:
                continue
            # Ghidra's PrettyPrinter numbers from 1, Hex-Rays coordinates from 0.
            row = int(line) - int(decomp.decompiler == 'ghidra')
            if 0 <= row < len(lines):
                for addr in addresses or ():
                    locations[int(addr)] = row
        if lines:
            locations[func_addr] = 0
        self.code[func_addr] = lines, sorted(locations), locations

    def response(self, entry, addr):
        lines, addresses, locations = self.code[entry]
        row = locations.get(addr)
        if row is None and addresses:
            i = bisect_right(addresses, addr)
            nearest = min(addresses[max(0, i-1):i+1], key=lambda a: abs(a - addr))
            row = locations[nearest]
        _, name = self.ranges.get(entry, (None, None))
        return dict(decompilation=lines, curr_line=row, func_name=name)


class DecLibDecompilerServer:
    def __init__(self, deci=None, host='localhost', port=3662):
        self.host = host
        self.port = port
        self.deci = deci if deci is not None else DecompilerInterface.discover(thread_artifact_callbacks=False)
        self._gui = None if self.deci.headless else self.deci.name
        self._closed = threading.Event()
        self._resources = ExitStack()
        self._rpc = None
        self._worker = None
        self._lock = threading.RLock()
        self.cache = DecompilationCache()
        self._base_addr = None

    def _dispatch(self, func, *args, write=False):
        """Dispatch only cache misses. Never hold the cache lock across a GUI wait."""
        def run():
            if self._closed.is_set():
                raise RuntimeError('Decompiler server stopped')
            return func(*args)

        result = Future()

        def invoke():
            if result.set_running_or_notify_cancel():
                try:
                    result.set_result(run())
                except BaseException as exc:
                    result.set_exception(exc)
            return 1

        if self._gui == 'ida':
            import idaapi
            if idaapi.is_main_thread():
                return run()
            flags = idaapi.MFF_WRITE if write else idaapi.MFF_READ
            if idaapi.execute_sync(invoke, flags) == -1:
                raise RuntimeError('IDA refused main-thread request')
        elif self._gui == 'ghidra':
            from jpype import JClass, JProxy
            swing = JClass('javax.swing.SwingUtilities')
            if swing.isEventDispatchThread():
                return run()
            swing.invokeLater(JProxy('java.lang.Runnable', dict(run=invoke)))
        else:
            return run()
        try:
            return result.result(timeout=15)
        finally:
            result.cancel()

    def invalidate(self, *args, **kwargs):
        # Replacing the generation prevents an in-flight read from republishing stale data.
        with self._lock:
            self.cache = DecompilationCache()
            self._base_addr = None

    def invalidate_code(self, *args, **kwargs):
        with self._lock:
            old = self.cache
            if not old.code and not old.variables:
                return
            new = DecompilationCache()
            new.headers, new.globals, new.structs = old.headers, old.globals, old.structs
            new.starts, new.ranges, new.token = old.starts, old.ranges, old.token
            self.cache = new

    def _listen(self, callbacks, handler):
        callbacks.append(handler)
        self._resources.callback(callbacks.remove, handler)

    def _watch(self):
        deci = self.deci
        for artifact in (FunctionHeader, GlobalVariable, Struct):
            self._listen(deci.artifact_change_callbacks[artifact], self.invalidate)
        for artifact in (StackVariable, Comment, Decompilation):
            self._listen(deci.artifact_change_callbacks[artifact], self.invalidate_code)
        self._listen(deci.undo_event_callbacks, self.invalidate)
        self._listen(deci.decompiler_closed_callbacks, self.stop)
        if self._gui == 'ida':
            from .ida import watch_database
            self._resources.callback(watch_database(self).unhook)
        if self._gui in ('ida', 'ghidra') and not deci.artifact_watchers_started:
            self._resources.callback(self._stop_watchers)
            deci.start_artifact_watchers()

    def _stop_watchers(self):
        deci = self.deci
        if deci.artifact_watchers_started:
            if self._gui == 'ghidra':
                # declib 4.5 drops the monitor reference without removing the listener.
                deci.currentProgram.removeListener(deci._data_monitor)
            deci.stop_artifact_watchers()

    @property
    def base_addr(self):
        if self._base_addr is None:
            self._base_addr = int(self._dispatch(lambda: self.deci.binary_base_addr))
        return self._base_addr

    def rebase_addr(self, addr, down=False):
        # declib's public artifact addresses are already RVAs. Explicit strings also
        # avoid XML-RPC's signed 32-bit integer limit and high-RVA ambiguity.
        if down:
            return int(addr)
        if isinstance(addr, str) and addr.startswith('rva:'):
            return int(addr[4:])
        addr = int(addr)
        return addr if addr < self.base_addr else addr - self.base_addr

    def _load_headers(self, cache):
        headers, ranges = {}, {}
        for address, func in self.deci.functions.items():
            start = int(address)
            name = str(func.name or '')
            size = max(0, int(func.size or 0))
            ranges[start] = (start + max(1, size), name)
            if name and not name.startswith('.') and '@' not in name:
                headers[str(start)] = dict(name=name, size=size)
        with self._lock:
            cache.starts, cache.ranges = sorted(ranges), ranges
            cache.headers = headers
        return headers

    def function_headers(self):
        cache = self.cache
        if cache.headers is None:
            return self._dispatch(self._load_headers, cache)
        return cache.headers

    def _load_globals(self, cache):
        cache.globals = {str(int(a)): {'name': str(v.name)}
                         for a, v in self.deci.global_vars.items() if v.name}
        return cache.globals

    def global_vars(self):
        cache = self.cache
        if cache.globals is None:
            return self._dispatch(self._load_globals, cache)
        return cache.globals

    def symbol_changes(self, token):
        cache = self.cache
        if token == cache.token:
            return None
        headers = cache.headers if cache.headers is not None else self._dispatch(self._load_headers, cache)
        variables = cache.globals if cache.globals is not None else self._dispatch(self._load_globals, cache)
        return dict(token=cache.token, function_headers=headers, global_vars=variables)

    def _lookup(self, addr):
        addr = self.rebase_addr(addr)
        cache = self.cache
        if cache.headers is None:
            self._dispatch(self._load_headers, cache)
        return cache, addr, cache.containing(addr)

    def decompile(self, addr):
        cache, addr, entry = self._lookup(addr)
        if entry not in cache.code:
            empty = dict(decompilation=None, curr_line=None, func_name=None)
            if entry is None:
                return empty
            decomp = self._dispatch(self.deci.decompile, entry, True, write=True)
            if decomp is None or not decomp.text:
                return empty
            entry = int(decomp.addr)
            cache.store_decompilation(entry, decomp)
        return cache.response(entry, addr)

    def _variables(self, entry):
        if self.deci.name == 'ida':
            from .ida import function_data
            data = function_data(self.deci.art_lifter.lower_addr(entry))
            if data is None:
                return None
            _, stack, registers = data
            return stack, registers
        # ArtifactDict.get() fetches twice: once for membership and again for the value.
        try:
            func = self.deci.functions[entry]
        except KeyError:
            return None
        stack = [dict(name=str(v.name), type=str(v.type or ''), from_sp=None,
                      frame_offset=str(int(offset)), from_frame=str(-int(offset)))
                 for offset, v in func.stack_vars.items() if v.name and offset is not None]
        args = func.header.args if func.header else {}
        registers = [dict(name=str(v.name or ''), type=str(v.type or ''), index=int(i), reg_name=f'arg{int(i)}')
                     for i, v in sorted((args or {}).items())]
        return stack, registers

    def function_data(self, addr):
        cache, addr, entry = self._lookup(addr)
        if entry is None:
            return dict(stack_vars=[], reg_vars=[], at_entry=False)
        if entry not in cache.variables:
            data = self._dispatch(self._variables, entry, write=True)
            if data is None:
                return dict(stack_vars=[], reg_vars=[], at_entry=False)
            cache.variables[entry] = data
        stack, registers = cache.variables[entry]
        return dict(stack_vars=stack, reg_vars=registers, entry=str(entry), at_entry=addr == entry)

    def _load_structs(self, cache):
        structs = {}
        for name, struct in self.deci.structs.items():
            members = [dict(name=str(member.name or ''), type=str(member.type or ''),
                            size=int(member.size or 0), offset=int(offset))
                       for offset, member in (struct.members or {}).items()]
            structs[str(name)] = dict(name=str(name), members=members)
        cache.structs = structs
        return structs

    def structs(self):
        cache = self.cache
        if cache.structs is None:
            return self._dispatch(self._load_structs, cache)
        return cache.structs

    def breakpoints(self):
        return {}

    def binary_path(self):
        return self._dispatch(lambda: str(self.deci.binary_path or ''))

    def versions(self):
        return self._dispatch(self._versions, write=True)

    def _versions(self):
        result = dict(name=self.deci.name, version='unknown', python=sys.version)
        if self.deci.name == 'ida':
            import idaapi
            result['version'] = idaapi.get_kernel_version()
            if idaapi.init_hexrays_plugin():
                result['hexrays'] = idaapi.get_hexrays_version()
        elif self.deci.name == 'binja':
            import binaryninja
            result['version'] = binaryninja.core_version()
        elif self.deci.name == 'angr':
            import angr
            result['version'] = angr.__version__
        elif self.deci.name == 'ghidra':
            result['version'] = 'pyghidra'
        return result

    def focus_address(self, addr):
        return self._dispatch(self.deci.gui_goto, self.rebase_addr(addr), write=True) is not False

    def ping(self):
        return not self._closed.is_set()

    def _bind(self):
        if self._rpc is not None or self._closed.is_set():
            raise RuntimeError('Server already started or stopped')
        rpc = SimpleXMLRPCServer((self.host, self.port), requestHandler=RequestHandler,
                                 logRequests=False, allow_none=True)
        self._resources.callback(rpc.server_close)
        self.port = rpc.server_address[1]
        rpc.timeout = 0.25
        try:
            rpc.register_introspection_functions()
            for method in (self.decompile, self.function_headers, self.function_data, self.symbol_changes,
                           self.global_vars, self.structs, self.breakpoints, self.binary_path,
                           self.versions, self.focus_address, self.ping):
                rpc.register_function(method)
            self._dispatch(self._watch, write=True)
            self._rpc = rpc
        except BaseException:
            self.stop()
            raise

    def _serve(self):
        rpc = self._rpc
        assert rpc is not None
        while not self._closed.is_set():
            try:
                rpc.handle_request()
            except (OSError, ValueError):
                if not self._closed.is_set():
                    raise

    def start_background(self):
        if self.deci.headless and self.deci.name == 'ida':
            raise RuntimeError('idalib requires start_xmlrpc_server() on the main thread')
        self._bind()
        self._worker = threading.Thread(target=self._serve, name='decomp2dbg', daemon=True)
        try:
            self._worker.start()
        except BaseException:
            self.stop()
            raise
        print(f'[+] decomp2dbg server started on {self.host}:{self.port}')
        return self

    def start_xmlrpc_server(self, host=None, port=None):
        if host is not None:
            self.host = host
        if port is not None:
            self.port = port
        self._bind()
        print(f'[+] Starting XMLRPC server: {self.host}:{self.port}', flush=True)
        print('[+] Registered decompilation server!', flush=True)
        try:
            self._serve()
        finally:
            self.stop()

    def stop(self, **kwargs):
        # Never join a worker waiting for execute_sync from the GUI thread.
        if not self._closed.is_set():
            self._dispatch(self._close, write=True)

    def _close(self):
        self._closed.set()
        if self._rpc is not None:
            # A pending selector can hold a Linux listener open past close().
            # Wake it without joining a worker that might itself be waiting on IDA.
            try:
                self._rpc.socket.shutdown(socket.SHUT_RDWR)
            except OSError:
                # Platforms that disallow shutdown on listening sockets use close.
                pass
        self._resources.close()
        self.invalidate()
