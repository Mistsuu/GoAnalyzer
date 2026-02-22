import ida_typeinf
import ida_hexrays
import ida_idp

from GoAnalyzerCore.utils.types import get_tinfo_or_fail
from GoAnalyzerCore.utils.go import go_calling_convention

class R14Optimizer(ida_hexrays.optinsn_t):

    def __init__(self) -> None:
        super().__init__()
        self.r14_code = ida_hexrays.reg2mreg(ida_idp.str2reg("r14"))
        self.runtime_g = get_tinfo_or_fail("runtime_g_nozeroes *")

    def func(
        self, blk: ida_hexrays.mblock_t, ins: ida_hexrays.minsn_t, optflags: int
    ) -> int:
        """
        Find uses of r14 in the microcode, replace them with calls to an helper named CurrentGoroutine
        This helper is meant to mimic how ida converts fs/gs access to the NtCurrentTeb helper
        """
        current_insn = blk.head

        while current_insn != blk.tail and current_insn is not None:
            left_op = current_insn.l
            if (
                current_insn.opcode == ida_hexrays.m_mov
                and left_op.t == ida_hexrays.mop_r
                and left_op.r == self.r14_code
            ):
                # take the operand and the type from the original micro instruction
                call_insn = ida_hexrays.minsn_t(current_insn.ea)
                call_insn.opcode = ida_hexrays.m_call

                # initialize the helper part -- can this part be cached ?
                helper_mop = ida_hexrays.mop_t()
                helper_mop.make_helper("CurrentGoroutine")
                call_insn.l = helper_mop

                # initialize the callinfo part
                callinfo_mop = ida_hexrays.mop_t()
                callinfo = ida_hexrays.mcallinfo_t()

                # set function return regs
                regs_vec = ida_hexrays.mopvec_t()
                return_mop = ida_hexrays.mop_t()
                return_mop.make_reg(current_insn.d.r, 8)
                regs_vec.push_back(return_mop)

                # set the function return locations
                regs_list = ida_hexrays.mlist_t()
                regs_list.add(current_insn.d.r, 8)

                # set the location of the returned value
                ret_loc = ida_typeinf.argloc_t()
                ret_loc.set_reg1(current_insn.d.r)

                # set the registers spoiled by this function
                spoiled_list = ida_hexrays.mlist_t()
                spoiled_list.add(current_insn.d.r, 8)

                # set all of the callinfo information
                # set the return type to be the runtime_g (the goroutine struct)
                callinfo.return_type = self.runtime_g.copy()
                callinfo.retregs = regs_vec
                callinfo.return_regs = regs_list
                callinfo.spoiled = spoiled_list
                callinfo.return_argloc = ret_loc
                callinfo.flags = ida_hexrays.FCI_NOSIDE
                callinfo.cc = go_calling_convention()

                # set the actual micro instruction
                callinfo_mop.t = ida_hexrays.mop_f
                callinfo_mop.f = callinfo
                callinfo_mop.size = 8
                call_insn.d = callinfo_mop

                # put the call to the helper as an operand
                blk.insert_into_block(call_insn, current_insn.prev)
                blk.make_nop(current_insn)
            current_insn = current_insn.next

        return 0

