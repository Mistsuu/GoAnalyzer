import ida_pro
import ida_bytes
import ida_typeinf
if ida_pro.IDA_SDK_VERSION < 850:
    import ida_struct   # type: ignore
    
from idc import BADADDR

def create(tinfo: ida_typeinf.tinfo_t):
    if ida_pro.IDA_SDK_VERSION < 850:
        ida_struct.add_struc_member(
            tinfo,
            "ptr",
            BADADDR,
            ida_bytes.qword_flag(),
            None,
            8,
        )
        ida_struct.add_struc_member(
            tinfo,
            "len",
            BADADDR,
            ida_bytes.qword_flag(),
            None,
            8,
        )
    else:
        tinfo.add_udm("ptr", ida_typeinf.BT_UNK_QWORD, 0)
        tinfo.add_udm("len", ida_typeinf.BT_UNK_QWORD, tinfo.get_size() * 8)

