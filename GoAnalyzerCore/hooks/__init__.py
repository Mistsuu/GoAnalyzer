
import ida_hexrays
import ida_funcs
import ida_typeinf

from GoAnalyzerCore.known_go_calls import KNOWN_GO_FUNCTIONS_PROTOTYPE

from .fix_go_string        import FixGoStringRunner
from .fix_func_declaration import FixFuncDeclarationRunner

class GoAnalyzerHooks(ida_hexrays.Hexrays_Hooks):
    def __init__(self) -> None:
        super().__init__()
        
    def build_callinfo(
        self, blk: ida_hexrays.mblock_t, call_type: ida_typeinf.tinfo_t
    ) -> ida_hexrays.mcallinfo_t | None:
        """
        Fix the calls our decompiled function calls to, resulting in a satisfying decompilation
        ~~Also fix casts of known functions~~
        """

        call_insn = blk.tail

        # in the hexrays microcode the callee is at the left operand
        # we check here that the type of call is global, which means it is a call to a specific function
        # and not to an interface
        if call_insn.l.t != ida_hexrays.mop_v:
            return None
            
        callee_ea = call_insn.l.g
        func_name = ida_funcs.get_func_name(callee_ea)

        if func_name in KNOWN_GO_FUNCTIONS_PROTOTYPE.keys():
            return KNOWN_GO_FUNCTIONS_PROTOTYPE[func_name].get_decl_mi(
                blk.mba, call_insn.ea, callee_ea
            )

        FixFuncDeclarationRunner(blk.mba, callee_ea).start()
        return None

    def maturity(self, cfunc: ida_hexrays.cfunc_t, new_maturity: int) -> int:
        if new_maturity != ida_hexrays.CMAT_FINAL:
            return 0
        
        FixFuncDeclarationRunner(cfunc.mba, cfunc.entry_ea).start()
        FixGoStringRunner(cfunc).start()
        return 0

