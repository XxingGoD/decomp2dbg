import sys

import pwndbg

from .gdb_client import GDBClient
from .decompiler_pane import DecompilerPane


class PwndbgDecompilerPane(DecompilerPane):
    def context_gdecompiler(self, target=sys.stdout, with_banner=True, width=None, **kwargs):
        pane_title = self.title()
        if pane_title is None:
            return []

        output = [pwndbg.ui.banner(pane_title, target=target, width=width)] if with_banner else []
        output.extend(self.decompilation_text())
        return output


class PwndbgClient(GDBClient):
    def __init__(self):
        super(PwndbgClient, self).__init__()
        self.dec_pane = PwndbgDecompilerPane(self.dec_client)

        self._saved_context = None

    def register_decompiler_context_pane(self, decompiler_name):
        if self._saved_context is not None:
            return

        context = pwndbg.commands.context
        original = context.config_context_sections.value
        sections = original.split()
        # Pwndbg dispatches on the first letter but validates the full handler name.
        previous = next((s for s in sections if s.startswith("g")), None)
        if previous:
            sections[sections.index(previous)] = "gdecompiler"
        elif sections:
            index = sections.index("code") + 1 if "code" in sections else len(sections)
            sections.insert(index, "gdecompiler")
        installed = " ".join(sections)
        self._saved_context = context.context_sections.get("g"), original, installed, previous
        context.context_sections["g"] = self.dec_pane.context_gdecompiler
        context.config_context_sections.value = installed

    def deregister_decompiler_context_pane(self, decompiler_name):
        if self._saved_context is None:
            return

        context = pwndbg.commands.context
        handler, original, installed, previous = self._saved_context
        if handler is None:
            context.context_sections.pop("g", None)
        else:
            context.context_sections["g"] = handler

        layout = context.config_context_sections
        if layout.value == installed:
            layout.value = original
        elif "gdecompiler" in layout.value.split():
            # Keep user edits made while connected, undoing only our section.
            layout.value = " ".join(
                previous if s == "gdecompiler" else s
                for s in layout.value.split() if s != "gdecompiler" or previous
            )
        self._saved_context = None
