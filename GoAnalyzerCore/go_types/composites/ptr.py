
import ida_typeinf

from GoAnalyzerCore.utils.types import (
    get_tinfo,
    create_ptr
)

def create_ptr_tinfo(unit_typename: str) -> ida_typeinf.tinfo_t:

    ptr_tinfo = ida_typeinf.tinfo_t()

    unit_tinfo = get_tinfo(unit_typename)
    if unit_tinfo is not None:
        ptr_tinfo = create_ptr(unit_tinfo)
    else:
        ptr_tinfo = ida_typeinf.tinfo_t()
        ptr_tinfo.create_simple_type(ida_typeinf.BT_VOID)
        ptr_tinfo.create_ptr(ptr_tinfo.copy())

    return ptr_tinfo

