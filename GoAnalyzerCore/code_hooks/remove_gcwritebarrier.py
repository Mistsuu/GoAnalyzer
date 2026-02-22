import ida_hexrays
import ida_funcs
import idc
import ida_gdl
import ida_idp
import ida_ua

from GoAnalyzerCore.utils.insn import (
    decode_insns,
    get_insn_call_dest,
)

class GCFuncRemover(ida_hexrays.optinsn_t):

    def __init__(self) -> None:
        super().__init__()
        self.cached_func_ea = idc.BADADDR
        self.prune_insn_eas = set()

    def func(
        self, blk: ida_hexrays.mblock_t, ins: ida_hexrays.minsn_t, optflags: int
    ) -> int:
        """
        Removes runtime.gcWriteBarrier calls.
        """

        current_func_ea = blk.mba.entry_ea
        current_func_name = ida_funcs.get_func_name(current_func_ea)
        if current_func_name.startswith("runtime.gcWriteBarrier"):
            return 0

        if self.cached_func_ea != current_func_ea:
            self.cached_func_ea = current_func_ea
            self.prune_insn_eas = set()

            func = ida_funcs.get_func(current_func_ea)
            if func is None:
                return 0

            flow_chart = ida_gdl.qflow_chart_t("", func, func.start_ea, func.end_ea, 0)
            if flow_chart is None:
                return 0

            insn = ida_ua.insn_t()
            for block_num in range(flow_chart.node_qty()):
                block_insn_eas = []
                block_contains_gcwritebarrier = False

                for insn_ea in decode_insns(insn, flow_chart[block_num].start_ea, flow_chart[block_num].end_ea):
                    block_insn_eas.append(insn_ea)

                    if insn.get_canon_feature() & ida_idp.CF_CALL == 0:
                        continue

                    call_dest = get_insn_call_dest(insn)
                    if not call_dest:
                        continue

                    if ida_funcs.get_func_name(call_dest).startswith("runtime.gcWriteBarrier"):
                        block_contains_gcwritebarrier = True

                if not block_contains_gcwritebarrier:
                    continue

                self.prune_insn_eas.update(block_insn_eas)

                if flow_chart.npred(block_num) != 1:
                    print(f"*** {flow_chart[block_num].start_ea}: this runtime.gcWriteBarrier block is referenced by more than 1 block")
                    continue
                
                if_block_num = flow_chart.pred(block_num, 0)
                
                jmp_insn_ea = ida_ua.decode_prev_insn(insn, flow_chart[if_block_num].end_ea)
                if jmp_insn_ea != idc.BADADDR:
                    self.prune_insn_eas.add(jmp_insn_ea)
                
        current_insn: ida_hexrays.minsn_t = blk.head
        while current_insn != blk.tail and current_insn is not None:
            if current_insn.ea in self.prune_insn_eas:
                blk.make_nop(current_insn)
            current_insn = current_insn.next

        return 0

