from typing import Optional, Generator

import ida_ua
import ida_idp

from idc import BADADDR

def decode_prev_insns(
    insn: ida_ua.insn_t, 
    ea: int, 
    until_ea: Optional[int] = None
) -> Generator[int, None, None]:
    """Decode instructions in [until_ea, ea)

    Args:
        insn: While yielding, decoded instruction will be placed here.
        ea: Start EA.
        until_ea: Can be placed `None` if not intended to stop. 

    Yields:
        int: EA of the currently processed instruction.
    """
    while True:
        ea = ida_ua.decode_prev_insn(insn, ea)
        if ea == BADADDR:
            return
        if until_ea is not None and ea < until_ea:
            return
        yield ea

def decode_insns(
    insn: ida_ua.insn_t, 
    ea: int, 
    until_ea: Optional[int] = None
) -> Generator[int, None, None]:
    """Decode instructions in [ea, until_ea)

    Args:
        insn: While yielding, decoded instruction will be placed here.
        ea: Start EA.
        until_ea: Can be placed `None` if not intended to stop. 

    Yields:
        int: EA of the currently processed instruction.
    """
    while True:
        insn_len = ida_ua.decode_insn(insn, ea)
        if insn_len == 0:
            return
        if until_ea is not None and ea >= until_ea:
            return
        yield ea
        ea += insn_len

def get_insn_call_dest(
    insn: ida_ua.insn_t
) -> Optional[int]:
    """Extract the destination address in the call instruction.
    Can't resolve if the call input is a register.

    Args:
        insn (ida_ua.insn_t): Instruction being analyzed.
    Returns:
        Optional[int]: EA of the destination call.
    """
    assert insn.get_canon_feature() & ida_idp.CF_CALL != 0

    if insn.Op1.type == ida_ua.o_reg:
        return None

    return insn.Op1.addr

