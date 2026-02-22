import json
import os
import re

from typing import Optional
from functools import cache

import ida_pro
import ida_hexrays
import ida_gdl
import ida_ua
import ida_xref
import ida_nalt
import ida_bytes
import ida_name
import ida_idp
import ida_funcs
import ida_typeinf
if ida_pro.IDA_SDK_VERSION < 850:
    import ida_struct   # pyright: ignore[reportMissingImports]
    
from idc import BADADDR

from GoAnalyzerCore.utils.insn import (
    decode_insns,
    decode_prev_insns,
    get_insn_call_dest
)
from GoAnalyzerCore.utils.go import (
    does_ida_support_golang_func_extension,
    GO_ARGUMENT_REGISTERS,
    go_argument_registers_ids
)
from GoAnalyzerCore.utils.types import get_tinfo, get_tinfo_or_fail, type_exists, create_struct
from GoAnalyzerCore.go_callinfo import GoCall
from GoAnalyzerCore.ida_store import IDAPersistentStore

CONCATSTRING_NUMBER_REGEX = re.compile("runtime\\.concatstring(\\d+)")

RUNTIME_MORESTACK_FUNCTIONS = [
    "runtime.morestack_noctxt",
    "runtime.morestack"
]

DECL_CFG_FILE = "decl_config.json"
KNOWN_GO_FUNCTIONS_DECLARATIONS = {}

@cache
def load_known_go_function_cfg():
    global KNOWN_GO_FUNCTIONS_DECLARATIONS

    if __file__ == "":
        return

    libdir = os.path.dirname(__file__)
    cfgpath = os.path.join(libdir, DECL_CFG_FILE)
    if not os.path.exists(cfgpath):
        return

    cfgdata = open(cfgpath, "r").read()
    cfgdata = json.loads(cfgdata)
    if not isinstance(cfgdata, dict):
        return

    if 'cdecl' in cfgdata and isinstance(cfgdata['cdecl'], dict):
        KNOWN_GO_FUNCTIONS_DECLARATIONS.update(cfgdata['cdecl'])

load_known_go_function_cfg()

class FixFuncDeclarationRunner:
    
    # ------------------------------------------------------------------------------------


    def _load_visited_eas_list(self) -> list[int]:
        visited_eas = IDAPersistentStore.load("x")
        if visited_eas is None:
            visited_eas = list()
        assert isinstance(visited_eas, list)
        return visited_eas
        
    def _save_ea_as_visited(self, ea: int) -> None:
        self.visited_eas_list.append(ea)
        self.visited_eas_set.add(ea)
        IDAPersistentStore.store("x", self.visited_eas_list)
      
    def _is_ea_visited(self, ea: int) -> bool:
        return ea in self.visited_eas_set


    # ------------------------------------------------------------------------------------


    def __init__(self, mba: ida_hexrays.mba_t, callee_ea: int) -> None:
        self.mba:       ida_hexrays.mba_t = mba
        self.callee_ea: int               = callee_ea

        self.visited_eas_list = self._load_visited_eas_list()
        self.visited_eas_set  = set(self.visited_eas_list) 
        
        self.use_golang_func_extension = does_ida_support_golang_func_extension()

        
    # ------------------------------------------------------------------------------------

   
    @staticmethod
    def get_func_return_type(ea: int) -> str:
        tinfo = ida_typeinf.tinfo_t()
        ida_hexrays.get_type(ea, tinfo, ida_hexrays.GUESSED_FUNC)
        
        func_details = ida_typeinf.func_type_data_t()
        tinfo.get_func_details(func_details)
        return func_details.rettype.dstr()

        
    @classmethod
    def analyze_func_return_blocks(cls, func: ida_funcs.func_t) -> tuple[int, set[int]]:
        """Analyze return blocks of a function and returns:
        - Maximum-indexed register used to return based on the ABI.
        - The list of EA containing call instructions before returning from the function.

        Args:
            func (ida_funcs.func_t): Function to analyze.

        Returns:
            tuple[int,set[int]]: The index of the returned maximum register and
                                 the set of children functions' EAs.
        """
        
        max_idx_argument_register: int      = -1
        child_func_eas:            set[int] = set()

        flow_chart = ida_gdl.qflow_chart_t("", func, func.start_ea, func.end_ea, 0)
        if flow_chart is None:
            return -1, set()
        
        for block_num in range(flow_chart.node_qty()):
            # iterate blocks that return from the function they might contain the result registers
            if not flow_chart.is_ret_block(block_num):
                continue
            
            block_start_ea = flow_chart[block_num].start_ea
            block_end_ea   = flow_chart[block_num].end_ea
            
            # skip the stack extension block, it is considered as a return block for some reason
            if ida_xref.get_first_cref_from(block_end_ea) == func.start_ea:
                continue

            insn = ida_ua.insn_t()
            
            for insn_ea in decode_prev_insns(insn, block_end_ea, block_start_ea):
                # record child functions EAs if encountered a call
                if insn.get_canon_feature() & ida_idp.CF_CALL != 0:
                    child_func_ea = get_insn_call_dest(insn)
                    if child_func_ea is not None:
                        child_func_eas.add(child_func_ea)
                    break
                
                # if the register we currently change is a return register we check it
                if (
                        insn.Op1.type  == ida_ua.o_reg
                    and insn.Op1.reg   in go_argument_registers_ids()
                    # in order to assign a value to a register we need to have a second operand
                    and insn.Op2.dtype != ida_ua.o_void
                ):
                    # each time we take the max register which is changed, we can assume the function
                    # wouldn't change it if it wasn't part of its result
                    max_idx_argument_register = max(
                        max_idx_argument_register,
                        GO_ARGUMENT_REGISTERS.index(
                            ida_idp.get_reg_name(insn.Op1.reg, 8)
                        )
                    )

        return max_idx_argument_register, child_func_eas


    @staticmethod
    def create_func_return_type(func_ea: int, max_idx_reg_used: int) -> str:
        if max_idx_reg_used == 0:
            return "void *"

        retval_struct_name = f"retval_{func_ea:X}"
        if type_exists(retval_struct_name):
            return retval_struct_name
        
        retval_struct_tinfo = create_struct(retval_struct_name)

        for i in range(max_idx_reg_used + 1):
            name = f"part_{i}"
            if ida_pro.IDA_SDK_VERSION < 850:
                ida_struct.add_struc_member(
                    retval_struct_tinfo,
                    name,
                    BADADDR,
                    ida_bytes.qword_flag(),
                    None,
                    8,
                )
            else:
                retval_struct_tinfo.add_udm(name, ida_typeinf.BT_UNK_QWORD, retval_struct_tinfo.get_size() * 8)

        return retval_struct_name


    @classmethod
    def guess_func_return_type(cls, ea: int) -> str:
        func = ida_funcs.get_func(ea)
        
        max_idx_argument_register, child_func_eas = cls.analyze_func_return_blocks(func)
        if max_idx_argument_register != -1:
            return cls.create_func_return_type(func.start_ea, max_idx_argument_register)
        
        # if no return register is detected, 
        # try get return type from the children 
        # functions.
        for child_func_ea in child_func_eas:
            child_rettype = None

            if ida_nalt.get_aflags(child_func_ea) & ida_nalt.AFL_USERTI:
                child_rettype = cls.get_func_return_type(child_func_ea)
            else:
                child_rettype = cls.guess_func_return_type(child_func_ea)

            if child_rettype is not None:
                return child_rettype

        return "void"
    
    
    # ------------------------------------------------------------------------------------


    def _known_func_decl(self, func_name: str) -> Optional[str]:
        func_decl = KNOWN_GO_FUNCTIONS_DECLARATIONS[func_name]
        if func_decl.strip() == "void func()":
            return func_decl

        func_tinfo = get_tinfo(func_decl)
        if func_tinfo is None:
            return None

        return GoCall(self.mba, self.callee_ea, func_tinfo, self.use_golang_func_extension).get_decl_string()


    def _concatstring_func_decl(self, string_count: int) -> str:
        """Get function declaration for `runtime.concatstring{string_count}` functions."""
        string_concat_declaration = f"string (*)(void * tmpbuf, {', '.join([f'string a{d}' for d in range(string_count)])});"
        string_concat_func_tinfo = get_tinfo_or_fail(string_concat_declaration)
        return GoCall(self.mba, self.callee_ea, string_concat_func_tinfo, False).get_decl_string()


    def _user_defined_func_decl(self) -> Optional[str]:
        """Change user-defined function prototype into Golang calling convention."""
        
        func_tinfo = ida_typeinf.tinfo_t()
        if not ida_hexrays.get_type(self.callee_ea, func_tinfo, ida_hexrays.GUESSED_FUNC):
            return None

        return GoCall(self.mba, self.callee_ea, func_tinfo, self.use_golang_func_extension).get_decl_string()


    def _guess_func_decl(self) -> Optional[str]:
        """
        Before runtime.morestack is called, several argument registers
        are moved into the stack. We can use this knowledge to guess
        how many registers are used as arguments, building the corresponding
        return type.
        """

        func = ida_funcs.get_func(self.callee_ea)
        insn = ida_ua.insn_t()

        # find the first branch instruction of the function.
        # the stack extension block often lies at the non
        # fall-through block following the jump
        stack_extension_block_start_ea: Optional[int] = None

        for insn_ea in decode_insns(insn, func.start_ea, func.end_ea):
            # if two code references are found at current EA, 
            # it's probably a jump instruction
            next_insn_ea = insn_ea + insn.size
            next_xref_ea = ida_xref.get_next_cref_from(insn_ea, next_insn_ea)

            if next_xref_ea != BADADDR:
                stack_extension_block_start_ea = next_xref_ea
                break

        if stack_extension_block_start_ea is None:
            return None
       

        # iterating the stack extension block,
        # extract registers used for parameters by following
        # mov [reg + offset], reg instructions  
        # until the runtime.morestack is called.

        func_args_decls = []

        for insn_ea in decode_insns(insn, stack_extension_block_start_ea, func.end_ea):
            # must encounter a runtime.morestack call
            if insn.get_canon_feature() & ida_idp.CF_CALL != 0:
                call_dest_ea = get_insn_call_dest(insn)
                if call_dest_ea is None:
                    return None
                if ida_name.get_name(call_dest_ea) not in RUNTIME_MORESTACK_FUNCTIONS:
                    return None
                break
            
            if insn.Op1.type != ida_ua.o_displ:
                continue
            if insn.Op1.addr == 0:
                continue
            if insn.Op2.reg not in go_argument_registers_ids():
                return None

            op2_size = ida_ua.get_dtype_size(insn.Op2.dtype)
            func_arg_decl = f"__int{op2_size * 8}"
            if not self.use_golang_func_extension:
                func_arg_decl += f"@<{ida_idp.get_reg_name(insn.Op2.reg, op2_size)}>"

            func_args_decls.append(func_arg_decl)
        
        else: # reach the end of function before any call, bye bye :)
            return None


        # finalize func declaration
        func_decl_head = ""
        func_ret_type = self.guess_func_return_type(self.callee_ea)
        
        if self.use_golang_func_extension:
            func_decl_head = f"{func_ret_type} __golang func"
        elif func_ret_type == "void":
            func_decl_head = "void __usercall func"
        else:
            call = GoCall(None, 0, use_golang_func_extension=self.use_golang_func_extension)
            if not call.set_ret(get_tinfo_or_fail(func_ret_type)):
                return None
            func_decl_head = f"{call.ret_type} __usercall func@<{call.ret_loc}>"
        
        return func_decl_head + f"({','.join(func_args_decls)});"

    
    
    def calculate_func_decl(self) -> Optional[str]:
        func_name = ida_funcs.get_func_name(self.callee_ea)

        if func_name in KNOWN_GO_FUNCTIONS_DECLARATIONS:
            return self._known_func_decl(func_name)

        if (regex_match := CONCATSTRING_NUMBER_REGEX.match(func_name)):
            return self._concatstring_func_decl(int(regex_match.group(1)))

        # NOTE: currently disable as it inteferes with closure definitions.
        if ida_nalt.get_aflags(self.callee_ea) & ida_nalt.AFL_USERTI:
            # return self._user_defined_func_decl()
            return None

        return self._guess_func_decl()
   

    def start(self) -> None:
        # we don't want to visit twice the same function
        if self._is_ea_visited(self.callee_ea):
            return
        self._save_ea_as_visited(self.callee_ea)

        func_decl = self.calculate_func_decl()
        if func_decl is None:
            return

        # replace the current function definition with our guessed one
        func_tinfo = get_tinfo_or_fail(func_decl)
        ida_typeinf.apply_tinfo(self.callee_ea, func_tinfo, ida_typeinf.TINFO_DEFINITE)

