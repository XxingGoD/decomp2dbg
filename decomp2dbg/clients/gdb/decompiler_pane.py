from ...utils import Color, HORIZONTAL_LINE, RIGHT_ARROW, get_terminal_size, pprint, warn
from .utils import pc


class DecompilerPane:
    def __init__(self, decompiler, printer=pprint):
        self.decompiler = decompiler
        self.print = printer
        self._reset()

    def _reset(self):
        self.ready_to_display = False
        self.decomp_lines = ()
        self.curr_line = -1
        self.curr_func = ""

    def update_event(self, pc_):
        self._reset()
        client = self.decompiler
        try:
            if pc_ is None or not client.connected:
                return False
            target = client.gdb_client
            target.ensure_target()
            if target.base_addr_start is not None and pc_ < target.base_addr_start:
                return False
            if target.base_addr_end is not None and pc_ >= target.base_addr_end:
                return False

            rebased_pc = client.rebase_addr(pc_)
            client.update_symbols()
            if not client.connected:
                return False
            resp = client.decompile(rebased_pc)
            lines = resp.get("decompilation") if isinstance(resp, dict) else None
            if not client.connected or not isinstance(lines, (list, tuple)) or not any(lines):
                return False

            client.update_function_data(rebased_pc)
            if not client.connected:
                return False
            self.decomp_lines = lines
            line = resp.get("curr_line")
            if type(line) is int and 0 <= line < len(lines) and lines[line]:
                self.curr_line = line
            name = resp.get("func_name")
            self.curr_func = name if isinstance(name, str) and name.strip() else "?"
            self.ready_to_display = True
            return True
        except Exception as exc:
            # A failed debugger or RPC call must not abort the other context panes.
            warn(f"Decompiler pane refresh failed: {exc}")
            return False
        finally:
            if not self.ready_to_display:
                client.clear_variables()

    def decompilation_text(self):
        if not self.ready_to_display or not self.decompiler.connected:
            return
        # With no source mapping, preview the function without marking any line.
        center = max(self.curr_line, 0)
        for i in range(max(0, center - 5), min(len(self.decomp_lines), center + 6)):
            text = f"{i + 1:4d}\t {self.decomp_lines[i] or ''}"
            if i == self.curr_line:
                yield Color.colorify(RIGHT_ARROW[1:] + text, "green")
            elif i < self.curr_line:
                yield Color.colorify("  " + text, "gray")
            else:
                yield "  " + text

    def display_pane(self):
        for line in self.decompilation_text():
            self.print(line)

    def title(self):
        if not self.update_event(pc() if self.decompiler.connected else None):
            return None
        line = self.curr_line + 1 if self.curr_line >= 0 else "?"
        return f"decompiler:{self.decompiler.name}:{self.curr_func}:{line}"

    def display_pane_and_title(self, *args, **kwargs):
        title = self.title()
        if title is None:
            return
        columns = get_terminal_size()[1]
        padding = HORIZONTAL_LINE * max(columns - len(title) - 6, 0)
        self.print(Color.colorify(padding + " ", "gray") + Color.colorify(title, "cyan")
                   + Color.colorify(" " + HORIZONTAL_LINE * 4, "gray"))
        self.display_pane()
        self.print(Color.colorify(HORIZONTAL_LINE * columns, "gray"))
