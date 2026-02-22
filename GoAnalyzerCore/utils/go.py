import re

from functools import cache
from typing import Optional

import ida_pro
import ida_idaapi
import ida_ida
import ida_idp
import ida_typeinf
import ida_segment
import ida_bytes

from ida_kernwin import get_kernel_version
from idc import BADADDR

from .memory import mem2int

IDA_MIN_GO_SUPPORT_VERSION = 8.1

@cache
def ida_has_go_support() -> bool:
    return float(get_kernel_version()) >= IDA_MIN_GO_SUPPORT_VERSION

@cache
def go_calling_convention():
    if not ida_has_go_support():
        return ida_typeinf.CM_CC_MANUAL                 # type: ignore
    return ida_typeinf.CM_CC_GOLANG
    
@cache
def does_ida_support_golang_func_extension() -> bool:
    if not ida_has_go_support():
        return False
        
    if ida_pro.IDA_SDK_VERSION < 850:
        cm = ida_idaapi.get_inf_structure().cc.cm       # type: ignore
    else:
        cm = ida_ida.inf_get_cc_cm()

    return cm & ida_typeinf.CM_CC_MASK == ida_typeinf.CM_CC_GOLANG

def get_go_buildinfo_segment() -> Optional[ida_segment.segment_t]:
    """Obtain Go build info segment."""
    
    # if there is no data segment means it can't be in go
    filetype = ida_ida.inf_get_filetype()
    if filetype == ida_ida.f_PE:
        return ida_segment.get_segm_by_name(".data")
    if filetype == ida_ida.f_ELF:
        return ida_segment.get_segm_by_name(".go.buildinfo")
    return None


GO_BUILDINF_PATTERN   = " ".join(hex(char)[2:] for char in b"\xff Go buildinf:")
VERSION_STRING_OFFSET = 0x20

@cache
def find_go_version_string_in_binary() -> Optional[bytes]:
    """Search for the bytes containing Go version in the data segment.

    Returns:
        Optional[bytes]: The string containing go version.
    """
    
    data_segment = get_go_buildinfo_segment()
    if data_segment is None:
        return None
    
    # in newer versions of go they had some data put before the magic string we search for
    seg_start = data_segment.start_ea
    binpat_vec = ida_bytes.compiled_binpat_vec_t()

    ida_bytes.parse_binpat_str(binpat_vec, seg_start, GO_BUILDINF_PATTERN, 0x10)
    if ida_pro.IDA_SDK_VERSION < 850:
        version_string_start_ea = ida_bytes.bin_search(
            seg_start, seg_start + 0x1000, binpat_vec, ida_bytes.BIN_SEARCH_FORWARD
        )
    else:
        version_string_start_ea, _ = ida_bytes.bin_search(
            seg_start, seg_start + 0x1000, binpat_vec, ida_bytes.BIN_SEARCH_FORWARD
        )

    if version_string_start_ea == BADADDR:
        return None
    
    # check the data segment if the version string length is reasonable
    version_string_len = ida_bytes.get_db_byte(
        version_string_start_ea + VERSION_STRING_OFFSET
    )
    if (
           version_string_len is None
        or version_string_len > 15
        or version_string_len < 5
    ):
        return None
    
    # we probably have the go version string
    return ida_bytes.get_bytes(
        version_string_start_ea + VERSION_STRING_OFFSET + 1, version_string_len
    )
    
    
GO_VERSION_REGEX                = re.compile("go\\d\\.(\\d{1,2})(\\.\\d{1,2})?$")
MINIMAL_REGISTER_ABI_GO_VERSION = 17

def go_support_register_abi(go_version_string: str) -> bool:
    """Check if Register ABI is enabled based on the Go version string.

    Args:
        go_version_string (str): Go version string found in
                                 the build info segment.

    Returns:
        bool: True if register ABI is on, False otherwise.
    """

    gover_string_match = GO_VERSION_REGEX.match(go_version_string)    
    if not gover_string_match or int(gover_string_match.group(1)) < MINIMAL_REGISTER_ABI_GO_VERSION:
        return False
    
    return True


@cache
def go_fast_argument_registers() -> list[str]:
    """Return the registers passed as arguments in Golang-ABI.  
    Can be upgraded if used in other architectures.

    Returns:
        list[str]: List of registers
    """
    return ["rax", "rbx", "rcx", "rdi", "rsi", "r8", "r9", "r10", "r11"]

GO_ARGUMENT_REGISTERS = go_fast_argument_registers()


@cache
def go_argument_registers_ids() -> dict[int, str]:
    """Return the IDs of registers passed as arguments in Golang-ABI.
    Can be upgraded if used in other architectures. 

    Returns:
        dict[int, str]: List of register IDs with their respective 64-bit counterparts' name
    """
    
    register_ids = {}
    
    for register in GO_ARGUMENT_REGISTERS:
        for register_size in [1, 2, 4, 8]:
            if register_size == 8:
                register_id = ida_idp.str2reg(register)
            else:
                register_id = ida_idp.str2reg(ida_idp.get_reg_name(ida_idp.str2reg(register), register_size))
            register_ids[register_id] = register
    
    return register_ids
    

@cache
def go_argument_register_id(index: int, reg_size: int) -> Optional[int]:
    """Get the next argument register in Go calling convention.

    Args:
        reg_id (int): Current register ID.
        next_arg_size (int): Next argument register size.
        
    Returns:
        `None` if not exist.
    """
    if index >= len(GO_ARGUMENT_REGISTERS) or index < 0:
        return None

    return ida_idp.str2reg(
                ida_idp.get_reg_name(
                    ida_idp.str2reg(GO_ARGUMENT_REGISTERS[index]), 
                    reg_size
                )
            )


@cache
def next_go_argument_register(reg_id: int, next_arg_size: int) -> Optional[int]:
    """Get the next argument register in Go calling convention.

    Args:
        reg_id (int): Current register ID.
        next_arg_size (int): Next argument register size.
        
    Returns:
        `None` if not exist.
    """
    if reg_id not in go_argument_registers_ids():
        return None
    
    i_argument = GO_ARGUMENT_REGISTERS.index(go_argument_registers_ids()[reg_id])
    if i_argument == len(GO_ARGUMENT_REGISTERS) - 1:
        return None
    
    return ida_idp.str2reg(
                ida_idp.get_reg_name(
                    ida_idp.str2reg(GO_ARGUMENT_REGISTERS[i_argument + 1]), 
                    next_arg_size
                )
            )

    
@cache
def prev_go_argument_register(reg_id: int, prev_arg_size: int) -> Optional[int]:
    """Get the next argument register in Go calling convention.

    Args:
        reg_id (int): Current register ID.
        prev_arg_size (int): Previous argument register size.
        
    Returns:
        `None` if not exist.
    """
    if reg_id not in go_argument_registers_ids():
        return None
    
    i_argument = GO_ARGUMENT_REGISTERS.index(go_argument_registers_ids()[reg_id])
    if i_argument == 0:
        return None
    
    return ida_idp.str2reg(
                ida_idp.get_reg_name(
                    ida_idp.str2reg(GO_ARGUMENT_REGISTERS[i_argument - 1]), 
                    prev_arg_size
                )
            )


@cache
def go_argument_register_index(reg_id: int) -> Optional[int]:
    reg_ids = go_argument_registers_ids()
    if reg_id not in reg_ids:
        return None
    return GO_ARGUMENT_REGISTERS.index(reg_ids[reg_id])


@cache
def get_rodata_base() -> Optional[int]:
    """
    Not appopriately named...
    """
    filetype = ida_ida.inf_get_filetype()

    match filetype:
        case ida_ida.f_PE:
            segm = ida_segment.get_segm_by_name(".rdata")
        case ida_ida.f_ELF:
            segm = ida_segment.get_segm_by_name(".rodata")
        case _:
            return None
    
    return segm.start_ea

def extract_name_strlen(name_obj_addr: int) -> tuple[int, int]:
    strlen = 0

    for i in range(4):
        data = ida_bytes.get_bytes(name_obj_addr+1 + i, 1)
        if data is None:
            return -1, -1
        
        strlen <<= 7
        strlen += data[0] & 0x7f
        if data[0] & 0x80 == 0:
            return strlen, i+1

    # there's no way we're getting a 1 billion length string :)
    return -1, -1


def extract_name_str(name_obj_addr: int) -> Optional[str]:
    # Derived from https://github.com/mandiant/GoReSym/blob/d7f23b7a3e8e259ae7dd0bec9a94eec66df6257d/objfile/objfile.go#L431-L444
    # Assuming we're in go1.17+...
    # Yeah, this is gonna byte us later...

    strlen, lenlen = extract_name_strlen(name_obj_addr)
    if strlen == -1:
        return None

    result = ida_bytes.get_bytes(name_obj_addr+1 + lenlen, strlen)
    if result is None:
        return None

    try:
        return result.decode("utf-8")
    except UnicodeDecodeError:
        pass

    return None

