"""
I didn't really think through this...
Probably this part of code is just my OCD get in the way...
"""

from typing import Callable, Optional
from enum import Enum

import ida_pro
import ida_name
import ida_range
import ida_typeinf
if ida_pro.IDA_SDK_VERSION < 850:
    import ida_struct   # type: ignore

from .types import (
    create_struct,
    type_exists,
    get_tinfo_or_fail
)

def has_zero_members(tinfo: ida_typeinf.tinfo_t) -> bool:
    for i in range(tinfo.get_udt_nmembers()):
        # iterate over each member
        member        = ida_typeinf.udt_member_t()
        member.offset = i
        tinfo.find_udm(member, ida_typeinf.STRMEM_INDEX)
        
        # check recursively
        if member.size == 0 or has_zero_members(member.type):
            return True
        
    return False

def _reconstruct_with_no_zero_members(
    tinfo: ida_typeinf.tinfo_t, new_typename: str
) -> ida_typeinf.tinfo_t:
    """Create a new structure without zero size members in it from the type info we receive.
    
    Args:
        tinfo (ida_typeinf.tinfo_t): Input tinfo_t object.
        new_typename (str): Name of reconstructed type.

    Returns:
        output (ida_typeinf.tinfo_t): The corresponding tinfo.
    """

    struc_tif = create_struct(new_typename)
        
    for i in range(tinfo.get_udt_nmembers()):
        # find member
        member        = ida_typeinf.udt_member_t()
        member.offset = i
        tinfo.find_udm(member, ida_typeinf.STRMEM_INDEX)

        # check zero_sized members and fill them recursively
        if member.size == 0:
            continue

        if not has_zero_members(member.type):
            member_type = member.type
        else:
            member_type = reconstruct_tinfo(member.type, ReconstructType.NO_ZERO_MEMBERS)

        # convert tinfo information to struct information
        name = ida_name.validate_name(member.name, ida_name.SN_NOCHECK)
        if ida_pro.IDA_SDK_VERSION < 850:
            member_size   = member.size // 8
            member_offset = member.offset // 8

            ida_struct.add_struc_member(struc_tif, name, member_offset, 0, None, member_size)
            mem = ida_struct.get_member(struc_tif, member_offset)
            ida_struct.set_member_tinfo(struc_tif, mem, member_offset, member_type, 0)
        else:
            member.type = member_type
            member.name = name
            struc_tif.add_udm(member)
            
    return struc_tif

def _reconstruct_with_no_gaps(
    tinfo: ida_typeinf.tinfo_t, new_typename: str
) -> ida_typeinf.tinfo_t:
    """Create a new structure without gaps in it from the type info we receive.
    
    Args:
        tinfo (ida_typeinf.tinfo_t): Input tinfo_t object.
        new_typename (str): Name of reconstructed type.

    Returns:
        output (ida_typeinf.tinfo_t): The corresponding tinfo.
    """
    
    struc_tif = create_struct(new_typename)
    struc_tif.set_struct_size(tinfo.get_size())

    gap_range = ida_range.rangeset_t()
    filled_range = ida_range.rangeset_t()

    for i in range(tinfo.get_udt_nmembers()):
        member = ida_typeinf.udt_member_t()
        member.offset = i
        tinfo.find_udm(member, ida_typeinf.STRMEM_INDEX)

        # check member gaps and fill them recursively
        assert member.type.calc_gaps(gap_range), ValueError("cannot compute member's gap_range")
        if gap_range.empty():
            member_type = member.type
        else:
            member_type = reconstruct_tinfo(member.type, ReconstructType.NO_GAPS)

        # convert tinfo information to struct information
        name = ida_name.validate_name(member.name, ida_name.SN_NOCHECK)
        if ida_pro.IDA_SDK_VERSION < 850:
            member_size   = member.size // 8
            member_offset = member.offset // 8

            ida_struct.add_struc_member(struc_tif, name, member_offset, 0, None, member_size)
            mem = ida_struct.get_member(struc_tif, member_offset)
            ida_struct.set_member_tinfo(struc_tif, mem, member_offset, member_type, 0)
        else:
            member.type = member_type
            member.name = name
            struc_tif.add_udm(member)

        # add filled range to subtract from tinfo later
        filled_range.add(member.offset, member.offset + member_type.get_size())

    # since tinfo still has gaps from its subtypes,
    # we need to subtract the filled range
    assert tinfo.calc_gaps(gap_range), ValueError("cannot compute tinfo gap_range")
    gap_range.sub(filled_range)

    for range_item in gap_range:
        no_gap_struct_member_name = f"aligning_gap_{hex(range_item.start_ea)}"
        
        if ida_pro.IDA_SDK_VERSION < 850:
            ida_struct.add_struc_member(
                struc_tif,
                no_gap_struct_member_name,
                range_item.start_ea,
                0,
                None,
                range_item.end_ea - range_item.start_ea,
            )
        else:
            udm = ida_typeinf.udm_t()
            udm.offset = range_item.start_ea * 8
            udm.size = (range_item.end_ea - range_item.start_ea) * 8
            
            char_tif = ida_typeinf.tinfo_t()
            char_tif.create_simple_type(ida_typeinf.BTF_CHAR)

            tif = ida_typeinf.tinfo_t()
            tif.create_array(char_tif, range_item.end_ea - range_item.start_ea)

            udm.type = tif
            udm.name = no_gap_struct_member_name
            struc_tif.add_udm(udm)

    return struc_tif

# -------------------------------------------------------------------
# reconstruct general
# -------------------------------------------------------------------

class ReconstructType(Enum):
    NO_GAPS = 1
    NO_ZERO_MEMBERS = 2
    
    @property
    def type_suffix(self) -> str:
        if self == ReconstructType.NO_GAPS:
            return "_nogaps"
        if self == ReconstructType.NO_ZERO_MEMBERS:
            return "_nozeroes"
        raise ValueError("unimplemented reconstruct type suffix")
    
    @property
    def handler_fn(self) -> Callable[[ida_typeinf.tinfo_t, str], ida_typeinf.tinfo_t]:
        if self == ReconstructType.NO_GAPS:
            return _reconstruct_with_no_gaps
        if self == ReconstructType.NO_ZERO_MEMBERS:
            return _reconstruct_with_no_zero_members
        raise ValueError("unimplemented reconstruct type handler fn")

def classify_as_reconstructed_type(typename: str) -> Optional[ReconstructType]:
    for reconstruct_type in ReconstructType:
        if typename.endswith(reconstruct_type.type_suffix):
            return reconstruct_type
    return None

def reconstruct_tinfo(
    tinfo: ida_typeinf.tinfo_t | str, 
    reconstruct_type: ReconstructType
) -> ida_typeinf.tinfo_t:
    """Modify structure with some criteria.

    Args:
        tinfo (ida_typeinf.tinfo_t | str): The name of the struct we want to modify or the corresponding tinfo.
        reconstruct_type (ReconstructType): Type of reconstruction. Can be one of -
            - `ReconstructType.NO_GAPS`: The new structure doesn't have any gap between fields.
            - `ReconstructType.NO_ZERO_MEMBERS`: The new structure doesn't have any field with size of 0.

    Returns:
        tuple[str,ida_typeinf.tinfo_t]: Name of the new type and the corresponding tinfo.
    """
    
    if isinstance(tinfo, str):
        tinfo = get_tinfo_or_fail(tinfo)
        
    reconstructed_typename = tinfo.dstr() + reconstruct_type.type_suffix
    if type_exists(reconstructed_typename):
        return get_tinfo_or_fail(reconstructed_typename)
    
    reconstruct_fn = reconstruct_type.handler_fn
    return reconstruct_fn(tinfo, reconstructed_typename)

