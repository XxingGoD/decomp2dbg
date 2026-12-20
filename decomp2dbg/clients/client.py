import functools
import hashlib
import http.client
import json
import xmlrpc.client
from xml.parsers.expat import ExpatError


_RPC_ERRORS = (OSError, http.client.HTTPException, xmlrpc.client.Error, ExpatError)


class _Transport(xmlrpc.client.Transport):
    def make_connection(self, host):
        connection = super().make_connection(host)
        connection.timeout = 3
        return connection


def only_if_connected(f):
    @functools.wraps(f)
    def _only_if_connected(self, *args, **kwargs):
        if self.connected:
            return f(self, *args, **kwargs)

    return _only_if_connected


class DecompilerClient:
    def __init__(self, name="decompiler", host="localhost", port=3662, native_sym_support=True):
        self.name = name
        self.host = host
        self.port = port
        self.native_sym_support = native_sym_support
        self.server = None
        self._transport = None
        self.supports_offsets = False

    #
    # Server Ops
    #

    @property
    def connected(self):
        return True if self.server else False

    def connect(self, name=None, host=None, port=None) -> bool:
        """
        Connects to the remote decompiler.
        """
        if self.connected:
            self.disconnect()
        host = host or self.host
        port = port or self.port
        transport = _Transport()
        try:
            proxy = xmlrpc.client.ServerProxy(f"http://{host}:{port}", transport=transport)
            server = proxy
            try:
                server.ping()
            except xmlrpc.client.Fault:
                # Ghidra exposes its methods under the d2d namespace.
                server = proxy.d2d
                server.ping()
            try:
                methods = proxy.system.listMethods()
            except xmlrpc.client.Fault:
                methods = ()  # Older servers may not support introspection.
        except _RPC_ERRORS:
            return False
        else:
            self.name = name or self.name
            self.host, self.port = host, port
            self.supports_offsets = ("symbol_changes" if server is proxy else "d2d.symbol_changes") in methods
            self.server = server
            self._transport = transport
        finally:
            if self._transport is not transport:
                transport.close()

        try:
            self.decompiler_connected()
        except Exception:
            self._close()
            raise
        return True

    def decompiler_connected(self):
        pass

    def decompiler_disconnected(self):
        pass

    #
    # Decompiler Interface
    #

    def _close(self):
        self.server = None
        self.supports_offsets = False
        transport, self._transport = self._transport, None
        transport.close()
        self.decompiler_disconnected()

    @only_if_connected
    def disconnect(self):
        try:
            self.server.disconnect()
        except _RPC_ERRORS:
            pass
        finally:
            self._close()

    @only_if_connected
    def decompile(self, addr):
        return self.server.decompile(f"rva:{addr}" if self.supports_offsets else addr)

    @only_if_connected
    def function_data(self, addr):
        return self.server.function_data(f"rva:{addr}" if self.supports_offsets else addr)

    @only_if_connected
    def symbol_changes(self, token):
        if self.supports_offsets:
            return self.server.symbol_changes(token)

        snapshot = {"function_headers": self.function_headers, "global_vars": self.global_vars}
        digest = hashlib.sha256(json.dumps(snapshot, sort_keys=True).encode()).hexdigest()
        if digest == token:
            return None
        snapshot["token"] = digest
        return snapshot

    @property
    @only_if_connected
    def function_headers(self):
        return self.server.function_headers()

    @property
    @only_if_connected
    def global_vars(self):
        return self.server.global_vars()

    @property
    @only_if_connected
    def structs(self):
        return self.server.structs()

    @property
    @only_if_connected
    def breakpoints(self):
        return self.server.breakpoints()

    #
    # Client Setters
    #

    def update_global_vars(self):
        raise NotImplementedError

    def update_function_headers(self):
        raise NotImplementedError

    def update_function_data(self, addr):
        raise NotImplementedError
