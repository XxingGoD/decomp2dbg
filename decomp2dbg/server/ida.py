"""IDA-specific locations and IDB events missing from declib 4.5."""


def function_data(ea):
    import ida_frame
    import ida_funcs
    import ida_hexrays
    import ida_idp

    func = ida_funcs.get_func(ea)
    if not func:
        return None
    try:
        cfunc = ida_hexrays.decompile(func.start_ea)
    except ida_hexrays.DecompilationFailure:
        return None
    if not cfunc:
        return None

    # Hex-Rays uses offsets from the bottom of its virtual stack frame.
    # The last IDB frame member may be a stack argument, not the return slot.
    origin = cfunc.get_stkoff_delta() + ida_frame.frame_off_retaddr(func)
    stack = []
    for var in cfunc.lvars:
        if var.is_stk_var() and var.name:
            offset = int(var.get_stkoff() - origin)
            stack.append(dict(name=str(var.name), type=str(var.type()), frame_offset=str(offset),
                              from_frame=str(-offset), from_sp=None))

    registers = []
    for index, arg in enumerate(cfunc.arguments):
        if not arg.name or not arg.is_reg1():
            continue
        reg = ida_hexrays.mreg2reg(arg.get_reg1(), arg.width)
        if reg < 0:
            continue
        name = ida_idp.get_reg_name(reg, arg.width)
        if name:
            registers.append(dict(name=str(arg.name), type=str(arg.type()), index=index,
                                  register=name.lower(), reg_name=name.lower()))
    return func.start_ea, stack, registers


def watch_database(server):
    import ida_idp

    class DatabaseHooks(ida_idp.IDB_Hooks):
        def closebase(self):
            server.stop()
            return 0

        def _symbols_changed(self, *args):
            server.invalidate()
            return 0

        def _data_changed(self, *args):
            server.invalidate_code()
            return 0

        # declib reports renames but not changes to the set of functions.
        func_added = deleting_func = set_func_start = set_func_end = _symbols_changed
        # declib only reports changes to the return type of a prototype.
        ti_changed = byte_patched = frame_udm_changed = frame_udm_renamed = _data_changed

    hooks = DatabaseHooks()
    if not hooks.hook():
        raise RuntimeError('Could not register IDA database hooks')
    return hooks
