"""Lifecycle for the GUI plugin. Headless servers run in the foreground."""

from .server import DecLibDecompilerServer, DecompilationCache

__all__ = ['DecLibDecompilerServer', 'DecompilationCache', 'start_server', 'stop_server']

_active = None


def stop_server():
    global _active
    if _active is not None:
        _active.stop()
        _active = None


def start_server(host='localhost', port=3662, *, deci=None):
    """Bind before reporting success. One GUI server owns the change listeners."""
    global _active
    if _active is not None and _active.ping():
        if (deci is None or deci is _active.deci) and (_active.host, _active.port) == (host, port):
            print(f'[*] decomp2dbg already running on {host}:{port}')
            return _active
        stop_server()
    server = DecLibDecompilerServer(deci=deci, host=host, port=port)
    _active = server.start_background()
    return _active
