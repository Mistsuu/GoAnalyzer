from collections import defaultdict
from dataclasses import dataclass
from typing import Callable, Optional

import ida_hexrays
import ida_funcs
import ida_segment
import ida_bytes
import ida_ua
import ida_idp
import ida_xref
import ida_nalt
import ida_typeinf

from idc import BADADDR

from GoAnalyzerCore.utils.types import get_tinfo_member, get_tinfo_or_fail
from GoAnalyzerCore.utils.ctree import extract_ea, skip_ref, skip_cast
from GoAnalyzerCore.utils.go import (
    GO_ARGUMENT_REGISTERS,
    go_argument_register_index,
    go_argument_registers_ids,
    next_go_argument_register,
    prev_go_argument_register
)

@dataclass
class GoString:
    pointer: int = 0
    length: int = 0
    
    
class FixGoStringRunner:
    def __init__(self, cfunc: ida_hexrays.cfunc_t) -> None:
        self.cfunc = cfunc
        
    def start(self) -> None:
        c_tree_visitor = FixGoStringVisitor(self.cfunc)
        c_tree_visitor.apply_to(self.cfunc.body, None)  # type: ignore
        c_tree_visitor.finalize()


class FixGoStringVisitor(ida_hexrays.ctree_visitor_t):
    
    def __init__(self, cfunc: ida_hexrays.cfunc_t) -> None:
        ida_hexrays.ctree_visitor_t.__init__(self, ida_hexrays.CV_PARENTS)
        
        self.cfunc = cfunc
        self.func = ida_funcs.get_func(cfunc.entry_ea)
        
        self.string_tinfo = get_tinfo_or_fail("string")
        self.string_assignments: dict[str, GoString] = defaultdict(GoString)
    
    
    @staticmethod
    def define_strlit(string_ea: int, string_size: int) -> None:
        """Define correctly a string constant"""

        # string is longer than the segment it is contained in, probably false
        segment_containing_string = ida_segment.getseg(string_ea)
        if segment_containing_string is None:
            return
        if segment_containing_string.size() < string_size:
            return
        
        # no need to define a string, the reference is to a struct already
        if ida_bytes.get_flags(string_ea) & ida_bytes.FF_STRUCT == ida_bytes.FF_STRUCT:
            return

        string_bytes = ida_bytes.get_bytes(string_ea, string_size)
        if string_bytes is None:
            return

        # if the string is not decodable don't define it
        # NOTE: should this be printable string? \x00 is still
        # decodable...
        try:
            _ = string_bytes.decode("utf-8")
        except UnicodeError:
            return

        # undefine the string
        if not ida_bytes.del_items(string_ea, 0, string_size):
            return
        
        # define the string correctly
        if not ida_bytes.create_strlit(string_ea, string_size, ida_nalt.STRTYPE_C):
            return
        
        return

        
    def _find_dref_insn_near_ea(self, ea: int) -> Optional[int]:
        """Find EA of data referenced from instructions near `ea`.

        Args:
            ea (int): Start EA to search.

        Returns:
            Optional[int]: Result EA. `None` if there's not any.
        """
        
        # if we haven't found the address of the data referenced 
        # by the current instruction, iterate backwards until 
        # we've found one
        insn = ida_ua.insn_t()

        while True:
            data_ref_result = ida_xref.get_first_dref_from(ea)
            if data_ref_result != BADADDR:
                return data_ref_result
            
            ea = ida_ua.decode_prev_insn(insn, ea)
            if ea < self.func.start_ea or ea == BADADDR:
                return None
            if insn.get_canon_feature() & ida_idp.CF_CALL != 0:
                return None


    def _visit_block_insn(self, cinsn: ida_hexrays.cinsn_t) -> int:
        """Look for:
        - `v.ptr = "<string-literal>"` and 
        - `v.len = <string-length>`\n 
        in C-tree source code to correct strings. 

        Args:
            cinsn (ida_hexrays.cinsn_t): Block instance.

        Returns:
            int: Visit status code. Always 0.
        """
        assert cinsn.cblock is not None
        
        for cexpr in cinsn.cblock:
            # looking for <lhs> = <rhs> expression
            if cexpr.op != ida_hexrays.cit_expr:
                continue
            if cexpr.cexpr.op != ida_hexrays.cot_asg:
                continue

            assign_expr = cexpr.cexpr
            lhs_expr = assign_expr.x
            rhs_expr = skip_cast(assign_expr.y)
            if (
                lhs_expr.op != ida_hexrays.cot_memref               # <lhs> is object.member?
                or (
                        lhs_expr.x.op != ida_hexrays.cot_var        # <object> is variable?
                    and lhs_expr.x.op != ida_hexrays.cot_memptr     # <object> is variable->member?
                    and lhs_expr.x.op != ida_hexrays.cot_idx        # <object> is array[]?
                )
                or lhs_expr.x.type.compare(self.string_tinfo)       # <object> is type string?
            ):
                continue

            assigned_string_object = lhs_expr.x.dstr()
    
            # <lhs> is either object."ptr" or object."len"
            lhs_member = get_tinfo_member(self.string_tinfo, lhs_expr.m * 8, ida_typeinf.STRMEM_OFFSET)
            assert lhs_member

            if lhs_member.name == "ptr":
                rhs_expr = skip_ref(rhs_expr)
                
                match rhs_expr.op:
                    case ida_hexrays.cot_idx:
                        strlit_ea = self._find_dref_insn_near_ea(extract_ea(rhs_expr, self.cfunc))
                    case ida_hexrays.cot_obj:
                        strlit_ea = rhs_expr.obj_ea
                    case _:
                        print(f'*** GoAnalyzer: FixGoStringVisitor: _visit_block_insn: {rhs_expr.op = }: Unhandled case ***')
                        strlit_ea = None

                if strlit_ea is not None:
                    self.string_assignments[assigned_string_object].pointer = strlit_ea

            elif lhs_member.name == "len":
                if rhs_expr.op == ida_hexrays.cot_num and rhs_expr.n:
                    self.string_assignments[assigned_string_object].length = rhs_expr.n._value
                    
        return 0


    def visit_insn(self, cinsn: ida_hexrays.cinsn_t) -> int:
        match cinsn.op:
            case ida_hexrays.cit_block:
                return self._visit_block_insn(cinsn)
        return 0


    def _visit_call_expr(self, cexpr: ida_hexrays.cexpr_t) -> int:
        """Correct strings when visit a call() expression that has
        string paramters.

        Args:
            cexpr (ida_hexrays.cexpr_t): Call expression. Must have `op == cot_call`.

        Returns:
            int: Visit status code.
        """
        assert cexpr.a is not None
        
        # in the case that inside the decompiler an object's type is a string
        # we then define the string param correctly
        for item in cexpr.a:
            orig_item: ida_hexrays.carg_t = item
            
            item = skip_cast(item)
            if item.op != ida_hexrays.cot_call: # FIXME: why cot_call? Shouldn't it be cot_obj?
                continue
            assert item.a is not None

            if (
                orig_item.formal_type.compare(self.string_tinfo) == 0
                and item.a[0].op == ida_hexrays.cot_num
                and item.a[1].op == ida_hexrays.cot_obj
            ):
                self.define_strlit(item.a[1].obj_ea, item.a[0].n._value)

        return 0

    
    @staticmethod
    def parse_as_string_size_store_insn(
        insn: ida_ua.insn_t, strsize_reg: Optional[int] = None
    ) -> Optional[int]:
        """
        Check if the instruction stores a valid size for our searched string.
        If data is stored to our wanted register not in the expected format 
        we know it's ruined.
        
        If true, return suggested string size.
        
        Return `None` if it's not likely to be a load string size instruction.
        
        Return `-1` if the supposed "string size" is an invalid value.
        """
        if insn.get_canon_feature() & ida_idp.CF_CALL != 0:
            return -1
        
        # only consider instruction involves registers 
        if insn.Op1.type != ida_ua.o_reg:
            return None
        if strsize_reg is not None and insn.Op1.reg != strsize_reg:
            return None

        # string::len can never be in the first argument register
        # also only consider 32-bit argument registers
        if insn.Op1.reg not in go_argument_registers_ids():
            return None
        if insn.Op1.dtype != ida_ua.dt_dword:
            return None
        if go_argument_register_index(insn.Op1.reg) == 0:
            return None

        # the string size is stored as a dword, 
        # and for some reason its phrase is void 
        # and not imm
        if insn.Op2.phrase == ida_ua.o_void:
            return insn.Op2.value
        
        return -1

    @staticmethod
    def parse_as_string_ptr_store_insn(
        insn: ida_ua.insn_t, strptr_reg: Optional[int] = None
    ) -> Optional[int]:
        """
        Check if the instruction stores a valid string literal for our searched string.
        If data is stored to our wanted register not in the expected format 
        we know it's ruined.
        
        If true, returns suggested string literal's EA.
        
        Return `None` if it's not likely to be a load string size instruction.
        
        Return `-1` if the supposed "string pointer" is an invalid value.
        """
        if insn.get_canon_feature() & ida_idp.CF_CALL != 0:
            return -1
        
        # only consider instruction involves registers 
        if insn.Op1.type != ida_ua.o_reg:
            return None
        if strptr_reg is not None and insn.Op1.reg != strptr_reg:
            return None

        # string::ptr can never be in the last argument register
        # also only consider 64-bit argument registers
        if insn.Op1.reg not in go_argument_registers_ids():
            return None
        if insn.Op1.dtype != ida_ua.dt_qword:
            return None
        if go_argument_register_index(insn.Op1.reg) == len(GO_ARGUMENT_REGISTERS) - 1:
            return None
        
        if insn.Op2.phrase == ida_ua.o_imm:
            return insn.Op2.addr
        
        # move something that's not string::ptr => skip
        return -1
    
    def _extract_string_item_near_insn(
        self, insn_ea: int, 
        extract_fn: Callable[[ida_ua.insn_t, Optional[int]], Optional[int]],
        stritem_reg: Optional[int],
    ) -> Optional[int]:
        
        insn = ida_ua.insn_t()
        
        next_insn_ea = insn_ea + ida_ua.decode_insn(insn, insn_ea)
        while next_insn_ea < self.func.end_ea:
            insn_len = ida_ua.decode_insn(insn, next_insn_ea)
            if insn_len == 0:
                break

            result = extract_fn(insn, stritem_reg)
            if result == -1:
                break
            if result is not None:
                return result

            next_insn_ea += insn_len
            
        prev_insn_ea = insn_ea
        while True:
            prev_insn_ea = ida_ua.decode_prev_insn(insn, prev_insn_ea)
            if prev_insn_ea < self.func.start_ea or prev_insn_ea == BADADDR:
                break

            result = extract_fn(insn, stritem_reg)
            if result == -1:
                break
            if result is not None:
                return result
        
        return None
    
    def _try_define_string_ptr_len(self, insn: ida_ua.insn_t) -> bool:
        maybe_strlit_ea = self.parse_as_string_ptr_store_insn(insn)
        if maybe_strlit_ea is None or maybe_strlit_ea == -1:
            return False
        
        strsize_reg = next_go_argument_register(insn.Op1.reg, 4)
        assert strsize_reg is not None, ValueError("wtf")
        
        maybe_strsize = self._extract_string_item_near_insn(
                            insn.ea, 
                            self.parse_as_string_size_store_insn,
                            strsize_reg
                        )
        if maybe_strsize is None:
            return False
        
        self.define_strlit(maybe_strlit_ea, maybe_strsize)
        return True
    
    def _try_define_string_len_ptr(self, insn: ida_ua.insn_t) -> bool:
        maybe_strsize = self.parse_as_string_size_store_insn(insn)
        if maybe_strsize is None or maybe_strsize == -1:
            return False
        
        strlit_reg = prev_go_argument_register(insn.Op1.reg, 8)
        assert strlit_reg is not None, ValueError("wtf")
        
        maybe_strlit_ea = self._extract_string_item_near_insn(
                            insn.ea, 
                            self.parse_as_string_ptr_store_insn,
                            strlit_reg
                          )
        if maybe_strlit_ea is None:
            return False
        
        self.define_strlit(maybe_strlit_ea, maybe_strsize)
        return True

    def _visit_obj_expr(self, cexpr: ida_hexrays.cexpr_t) -> int:
        """Look for instances of mov(s) into registers specified by Go calling convention,
        deduce which registers used for string pointer and length; fix string definitions
        from there.

        Args:
            cexpr (ida_hexrays.cexpr_t): Any object access expression.

        Returns:
            int: Visit status code.
        """
        
        current_insn = ida_ua.insn_t()
        current_ea   = extract_ea(cexpr, self.cfunc)
        if ida_ua.decode_insn(current_insn, current_ea) == 0:
            return 0
        
        if self._try_define_string_ptr_len(current_insn):
            return 0
        if self._try_define_string_len_ptr(current_insn):
            return 0
        return 0

    def visit_expr(self, cexpr: ida_hexrays.cexpr_t) -> int:
        """
        Iterate all objects in decompiler and correct the size of strings
        """
        match cexpr.op:
            case ida_hexrays.cot_call:
                return self._visit_call_expr(cexpr)
            case ida_hexrays.cot_obj:
                return self._visit_obj_expr(cexpr)
            
        return 0

    def finalize(self):
        for go_string in self.string_assignments.values():
            if go_string.pointer != 0 and go_string.length != 0:
                self.define_strlit(go_string.pointer, go_string.length)

