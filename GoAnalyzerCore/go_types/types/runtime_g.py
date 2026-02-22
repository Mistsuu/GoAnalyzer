import ida_pro
import ida_typeinf
if ida_pro.IDA_SDK_VERSION < 850:
    import ida_struct   # type: ignore

from idc import BADADDR

def create(tinfo: ida_typeinf.tinfo_t):
    if ida_pro.IDA_SDK_VERSION < 850:
        # newer versions of ida seem to need the structure to have members in order to parse it correctly
        ida_struct.add_struc_member( tinfo,
                                        "data",
                                        BADADDR,
                                        0,
                                        None, 
                                        8 )
    else:
        tinfo.add_udm("data", ida_typeinf.BT_UNK_QWORD, 0)

