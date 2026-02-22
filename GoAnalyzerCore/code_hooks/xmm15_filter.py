import ida_hexrays
import ida_idp
import ida_segregs
import ida_allins

class Xmm15Filter(ida_hexrays.microcode_filter_t):
    """
    According to the go internal abi xmm15 stores 16 bytes of zero,
    we want to optimize the decompiler output to show 16 zeros instead of saying the value of xmm15 is undefined
    """

    xmm15_code = ida_idp.str2reg("xmm15")

    def apply(self, cdg: ida_hexrays.codegen_t) -> int:
        """
        Define moving of xmm15 into the stack as a 16 bytes zero
        as specified in the go abi
        """
        l_reg = cdg.load_effective_address(0)
        if l_reg == ida_hexrays.mr_none:
            return ida_hexrays.MERR_INSN

        # initialize micro operands
        off = ida_hexrays.mop_t(l_reg, 8)
        sel_reg = ida_hexrays.reg2mreg(ida_segregs.R_ss)
        if sel_reg == ida_hexrays.mr_none:
            return ida_hexrays.MERR_INSN
        
        sel = ida_hexrays.mop_t(sel_reg, 2)
        zero = ida_hexrays.mop_t()
        zero.make_number(0, 8)

        # this puts zero at the first 8 bytes of the memory
        cdg.emit(ida_hexrays.m_stx, zero, sel, off)

        # add 8 to the offset
        offset_8 = ida_hexrays.mop_t()
        offset_8.make_number(8, 8)
        cdg.emit(ida_hexrays.m_add, offset_8, off, off)

        # put zero at the second 8 bytes of the memory
        cdg.emit(ida_hexrays.m_stx, zero, sel, off)
        return ida_hexrays.MERR_OK

    def match(self, cdg: ida_hexrays.codegen_t) -> bool:
        """Check if the second operand is xmm15"""
        if cdg.insn.itype in [ida_allins.NN_movups, ida_allins.NN_movdqu]:
            return cdg.insn.Op2.reg == self.xmm15_code
        
        return False

