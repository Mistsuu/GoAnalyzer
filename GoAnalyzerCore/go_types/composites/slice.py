import ida_pro
import ida_bytes
import ida_typeinf
if ida_pro.IDA_SDK_VERSION < 850:
    import ida_struct   # type: ignore

from idc import BADADDR

from GoAnalyzerCore.utils.types import (
    create_struct,
    create_ptr,
    get_tinfo,
    get_tinfo_or_fail,
)

def create_slice_tinfo(unit_typename: str) -> ida_typeinf.tinfo_t:

    slice_tinfo = create_struct(None)
    
    if ida_pro.IDA_SDK_VERSION < 850:
        ida_struct.add_struc_member(
            slice_tinfo,
            "ptr",
            BADADDR,
            ida_bytes.qword_flag(),
            None,
            8,
        )
    else:
        slice_tinfo.add_udm("ptr", ida_typeinf.BT_UNK_QWORD, slice_tinfo.get_size() * 8)

    # set the ptr member type to be a pointer to our RTYPE
    unit_tinfo = get_tinfo(unit_typename)
    if unit_tinfo is not None:
        ptr_unit_tinfo = create_ptr(unit_tinfo)
    else:
        ptr_unit_tinfo = get_tinfo_or_fail("void*")

    if ida_pro.IDA_SDK_VERSION < 850:
        slice_ptr = ida_struct.get_member(slice_tinfo, 0)
        ida_struct.set_member_tinfo(slice_tinfo, slice_ptr, 0, ptr_unit_tinfo, 0)

        ida_struct.add_struc_member(
            slice_tinfo,
            "len",
            BADADDR,
            ida_bytes.qword_flag(),
            None,
            8,
        )
        ida_struct.add_struc_member(
            slice_tinfo,
            "cap",
            BADADDR,
            ida_bytes.qword_flag(),
            None,
            8,
        )
    else:
        slice_tinfo.set_udm_type(0, ptr_unit_tinfo)
        slice_tinfo.add_udm("len", ida_typeinf.BT_UNK_QWORD, slice_tinfo.get_size() * 8)
        slice_tinfo.add_udm("cap", ida_typeinf.BT_UNK_QWORD, slice_tinfo.get_size() * 8)

    return slice_tinfo

