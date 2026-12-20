# decomp2dbg - Decompiler to Debugger Bridge
# @author mahaloz
# @category decomp2dbg
# @menupath Tools.decomp2dbg.Start Server
# @keybinding ctrl shift d
# @runtime PyGhidra

from decomp2dbg.server import start_server, stop_server

DEFAULT_HOST = "localhost"
DEFAULT_PORT = 3662


def _stop(*args, **kwargs):
    stop_server()
    print("[*] decomp2dbg server stopped")


def _ask_and_start_server(*args, deci=None, **kwargs):
    """Menu action callback: ask user for host:port and start the server."""
    result = deci.gui_ask_for_string(
        "Server Host:Port (or 'stop' to stop the server)",
        title="Starting decomp2dbg server on host and port",
        default="localhost:3662"
    )

    if not result:
        return None

    result = result.strip()
    if result.lower() == 'stop':
        _stop()
        return
    host, sep, port = result.partition(':')
    try:
        port = int(port) if sep else DEFAULT_PORT
        if not host or not 1 <= port <= 65535:
            raise ValueError
    except ValueError:
        print('[!] Expected host:port with a port between 1 and 65535')
        return
    try:
        start_server(host=host, port=port, deci=deci)
    except OSError as exc:
        print(f'[!] Cannot listen on {host}:{port}: {exc}. Choose another port or stop the existing service.')


def create_plugin(*args, open_dialog_immediately=False, **kwargs):
    """Plugin entry point for all decompilers."""
    from declib.api import DecompilerInterface

    deci = DecompilerInterface.discover(
        plugin_name="decomp2dbg",
        thread_artifact_callbacks=False,
        init_plugin=True,
        gui_init_args=args,
        gui_init_kwargs=kwargs,
    )

    if open_dialog_immediately:
        _ask_and_start_server(deci=deci)
    else:
        deci.gui_register_ctx_menu(
            "Startdecomp2dbgServer",
            "Start decomp2dbg server",
            _ask_and_start_server,
            category="decomp2dbg",
            shortcut="Ctrl+Shift+D",
        )
        deci.gui_register_ctx_menu(
            "Stopdecomp2dbgServer", "Stop decomp2dbg server", _stop, category="decomp2dbg"
        )

    return deci.gui_plugin


# =============================================================================
# DecLib generic plugin loader
# =============================================================================
try:
    import idaapi
    has_ida = True
except ImportError:
    has_ida = False
try:
    import angrmanagement
    has_angr = True
except ImportError:
    has_angr = False
try:
    import ghidra
    has_ghidra = True
except ImportError:
    has_ghidra = False

if not has_ida and (has_ghidra or not has_angr):
    create_plugin(open_dialog_immediately=has_ghidra)
elif not has_ida and has_angr:
    from angrmanagement.plugins import BasePlugin

    class AngrBSPluginThunk(BasePlugin):
        def __init__(self, workspace):
            super().__init__(workspace)
            globals()["workspace"] = workspace
            self.plugin = create_plugin()

        def teardown(self):
            stop_server()


def PLUGIN_ENTRY(*args, **kwargs):
    """IDA plugin entry point."""
    return create_plugin(*args, **kwargs)
