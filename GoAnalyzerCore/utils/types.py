from typing import Optional

import ida_pro
import ida_typeinf
if ida_pro.IDA_SDK_VERSION < 850:
    import ida_struct   # type: ignore

from idc import BADADDR

def create_struct(typename: Optional[str] = None) -> ida_typeinf.tinfo_t:
    if ida_pro.IDA_SDK_VERSION < 850:
        sid = ida_struct.add_struc(BADADDR, typename)
        return ida_struct.get_struc(sid)
    
    udt = ida_typeinf.udt_type_data_t()
    udt.is_union = False

    tinfo = ida_typeinf.tinfo_t()
    assert tinfo.create_udt(udt), ValueError("create_udt failed")

    if typename is not None:
        tinfo.set_named_type(None, typename) # type: ignore

    return tinfo

def type_exists(typename: str) -> bool:
    # FIXME: this will return False for simple types: "char", "bool", "int", etc...
    return ida_typeinf.get_named_type(None, typename, ida_typeinf.NTF_TYPE) is not None # type: ignore

def assign_tinfo(tinfo: ida_typeinf.tinfo_t, typedecl: str) -> bool:
    if not typedecl.strip().endswith(';'):
        typedecl += ';'
    if ida_typeinf.parse_decl(tinfo, None, typedecl, ida_typeinf.PT_SIL) is None:   # type: ignore
        return False
    return True

def get_tinfo(typedecl: str) -> Optional[ida_typeinf.tinfo_t]:
    tinfo = ida_typeinf.tinfo_t()
    if not assign_tinfo(tinfo, typedecl):
        return None
    return tinfo

def get_tinfo_or_fail(typedecl: str) -> ida_typeinf.tinfo_t:
    tinfo = get_tinfo(typedecl)
    assert tinfo is not None, ValueError(f"cannot assign \"{typedecl}\" to tinfo")
    return tinfo
    
def create_ptr(tinfo: ida_typeinf.tinfo_t) -> ida_typeinf.tinfo_t:
    type_ptr = ida_typeinf.tinfo_t()
    type_ptr.create_ptr(tinfo)
    return type_ptr

def get_tinfo_member(
    tinfo: ida_typeinf.tinfo_t,
    criteria: int | str | ida_typeinf.tinfo_t,
    strmem_flags: int
) -> Optional[ida_typeinf.udt_member_t]:
    member = ida_typeinf.udt_member_t()

    match strmem_flags:
        case ida_typeinf.STRMEM_OFFSET | ida_typeinf.STRMEM_INDEX:
            assert isinstance(criteria, int)
            member.offset = criteria

        case ida_typeinf.STRMEM_NAME:
            assert isinstance(criteria, str)
            member.name = criteria

        case ida_typeinf.STRMEM_TYPE:
            assert isinstance(criteria, ida_typeinf.tinfo_t)
            member.type = criteria
        
        case _:
            raise ValueError("not implemented")

    find_result = tinfo.find_udm(member, strmem_flags)
    if find_result == -1:
        return None 
    
    return member

def make_struct(
    struct_name: Optional[str], 
    fields: list[tuple[str, ida_typeinf.tinfo_t]]
) -> ida_typeinf.tinfo_t:
    """
    Erm... Does this works with IDA8?
    """

    udt = ida_typeinf.udt_type_data_t()
    udt.is_union = False
    for name, tinfo in fields:
        udm = ida_typeinf.udm_t()
        udm.name = name
        udm.type = tinfo
        udt.push_back(udm)

    struct_tinfo = ida_typeinf.tinfo_t()
    assert struct_tinfo.create_udt(udt), ValueError("create_udt failed")

    if struct_name is not None:
        struct_tinfo.set_named_type(None, struct_name) # type: ignore

    return struct_tinfo

def has_union_in_subtypes(tinfo: ida_typeinf.tinfo_t) -> bool:
    if tinfo.is_union():
        return True

    subtype_count = tinfo.get_udt_nmembers()
    if subtype_count == -1:
        return False

    if tinfo.is_array():
        return False

    for i in range(subtype_count):
        member = get_tinfo_member(tinfo, i, ida_typeinf.STRMEM_INDEX)
        assert member

        if has_union_in_subtypes(member.type):
            return True

    return False

