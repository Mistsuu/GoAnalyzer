from typing import Optional

import ida_idp
import ida_range
import ida_hexrays
import ida_typeinf

from GoAnalyzerCore.utils.registers import get_sized_register_by_name
from GoAnalyzerCore.utils.go import (
    GO_ARGUMENT_REGISTERS, 
    go_calling_convention
)
from GoAnalyzerCore.utils.types import (
    assign_tinfo, 
    get_tinfo_member, 
    has_union_in_subtypes
)
from GoAnalyzerCore.utils.reconstruct_types import (
    reconstruct_tinfo, 
    ReconstructType
)

N_ARGUMENT_REGISTERS = len(GO_ARGUMENT_REGISTERS)

def align_offset(offset: int, align_size: int) -> int:
    if offset % align_size != 0:
        offset += align_size - (offset % align_size)
    return offset

class GoRegisterAssigner:
    """
    Get a tinfo and iterate it recursively to decide whether it is serializable
    for being passed through registers via `assign_type()`.

    If so, `output_reg_sizes` list stores how to split it among registers.
    """

    def __init__(self, output_reg_sizes: list) -> None:
        self.assigned_reg_sizes = output_reg_sizes

    def assign_type(self, tinfo: ida_typeinf.tinfo_t) -> bool:
        """
        Try to assign the current received type return whether it
        can be serialized in registers.

        Add member sizes to the arg_size list.
        """
        if tinfo.get_size() == 0:
            return True

        if tinfo.is_union():
            return False

        subtype_count = tinfo.get_udt_nmembers()
        
        # the type is atomic
        if subtype_count == -1 and (
               tinfo.is_bool() 
            or tinfo.is_scalar() 
            or tinfo.is_ptr()
        ):
            self.assigned_reg_sizes.append(tinfo.get_size())
            return True

        if tinfo.is_array():
            # arrays of 2 and more make the type passed on the stack
            if tinfo.get_array_nelems() > 1:
                self.assigned_reg_sizes.clear()
                return False

            # array of one is recursively assigned to registers
            else:
                return self.assign_type(tinfo.get_array_element())
    
        # recursively assign the subtypes
        for i in range(subtype_count):
            member = get_tinfo_member(tinfo, i, ida_typeinf.STRMEM_INDEX)
            assert member

            if not self.assign_type(member.type):
                return False
            
        return True


class GoCall:
    """
    Transforms the `tinfo` intended for a regular function call 
    into a Go calling-convention one.
    """

    def __init__(
        self,
        mba: Optional[ida_hexrays.mba_t],
        callee_ea: int,
        tinfo: Optional[ida_typeinf.tinfo_t] = None,
        use_golang_func_extension: bool = True,
    ) -> None:
        self.mba: ida_hexrays.mba_t = mba                               # type: ignore
        self.use_golang_func_extension = use_golang_func_extension

        self.n_argument_registers_used = 0              # number of registers used for argument storage
        self.stkoff_used = 0                            # stack offset used for argument&return storage
        self.__args_decls = []

        self.callinfo = ida_hexrays.mcallinfo_t()
        self.callinfo.args = ida_hexrays.mcallargs_t()
        self.callinfo.solid_args = 0
        self.callinfo.spoiled = ida_hexrays.mlist_t()
        self.callinfo.return_regs = ida_hexrays.mlist_t()
        self.callinfo.retregs = ida_hexrays.mopvec_t()
        self.callinfo.callee = callee_ea
        
        self.ret_type = "void *"
        self.ret_loc = GO_ARGUMENT_REGISTERS[0]

        if tinfo is not None:
            for i in range(tinfo.get_nargs()):
                self.add_arg(tinfo.get_nth_arg(i))
            self.set_ret(tinfo.get_rettype())

            self.callinfo.cc = go_calling_convention()
            self.callinfo.flags |= ida_hexrays.FCI_EXPLOCS


    def get_decl_string(self) -> str:
        """Format the function prototype from our known args and return values"""
        if self.use_golang_func_extension:
            return f"{self.ret_type} __golang func({','.join(self.__args_decls)});"
        elif self.ret_type == "void":
            return f"void __usercall func({','.join(self.__args_decls)});"
        else:
            return f"{self.ret_type} __usercall func@<{self.ret_loc}>({','.join(self.__args_decls)});"

    @staticmethod
    def upsert_stack_struct(tinfo: ida_typeinf.tinfo_t):
        """Replaces tinfo with a version of it that can be placed into stack.

        Args:
            tinfo (ida_typeinf.tinfo_t)
        """
        gap_range = ida_range.rangeset_t()
        tinfo.calc_gaps(gap_range)
        
        if not gap_range.empty():
            no_gap_tinfo = reconstruct_tinfo(tinfo, ReconstructType.NO_GAPS)
            assign_tinfo(tinfo, no_gap_tinfo.dstr())

    def _create_argloc(
        self, tinfo: ida_typeinf.tinfo_t,
        is_return_argloc: bool
    ) -> tuple[ida_typeinf.scattered_aloc_t | None, str]:

        tinfo_size = tinfo.get_size()
        if tinfo_size == ida_typeinf.BADSIZE:
            return None, ""

        if is_return_argloc:
            n_registers_used = 0
        else:
            n_registers_used = self.n_argument_registers_used

        assigned_reg_sizes = list()
        use_registers = (
                n_registers_used < N_ARGUMENT_REGISTERS
            and GoRegisterAssigner(assigned_reg_sizes).assign_type(tinfo)
            and len(assigned_reg_sizes) <= N_ARGUMENT_REGISTERS - n_registers_used
        )

        if not use_registers:
            if tinfo.get_udt_nmembers() != -1: # type is a struct, so we can upsert stack struct :)
                self.upsert_stack_struct(tinfo)
            
            argpart = ida_typeinf.argpart_t()
            argpart.off = 0
            argpart.size = tinfo_size
            argpart.set_stkoff(self.stkoff_used)

            arglocs = ida_typeinf.scattered_aloc_t()
            arglocs.push_back(argpart)

            if not is_return_argloc:
                self.stkoff_used += tinfo_size

            return arglocs, f"0:^{self.stkoff_used}.{tinfo_size}"

        arglocs = ida_typeinf.scattered_aloc_t()
        reg_split_decls = []
        current_type_offset = 0

        for assigned_reg_size in assigned_reg_sizes:
            # aligns if not aligned
            current_type_offset = align_offset(current_type_offset, assigned_reg_size)

            reg_name = get_sized_register_by_name(GO_ARGUMENT_REGISTERS[n_registers_used], assigned_reg_size)
            if is_return_argloc:
                reg_num = ida_idp.str2reg(reg_name)
            else: # argument arglocs use scattered arguments from vdloc, so micro registers are used instead of regular registers
                reg_num = ida_hexrays.reg2mreg(ida_idp.str2reg(reg_name))

            argpart = ida_typeinf.argpart_t()
            argpart.off = current_type_offset
            argpart.size = assigned_reg_size
            argpart.set_reg1(reg_num)

            arglocs.push_back(argpart)
                
            reg_split_decls.append(f"{current_type_offset}:{reg_name}")
            current_type_offset += assigned_reg_size
            n_registers_used += 1

        if not is_return_argloc:
            self.n_argument_registers_used = n_registers_used

        return arglocs, ",".join(reg_split_decls)

    def add_arg(self, tinfo: ida_typeinf.tinfo_t) -> bool:
        """
        Calculate the string needed for inserting the current type to the function prototype as an argument
        """
        # how would you handle this case :D,
        # Go doesn't have unions...
        if has_union_in_subtypes(tinfo):
            return False

        tinfo_copy = tinfo.copy()

        arg_arglocs, argtype_loc_decl = self._create_argloc(tinfo_copy, is_return_argloc=False)
        if not arg_arglocs:
            return False
        
        mcallarg = ida_hexrays.mcallarg_t()

        # convert the argloc we got into a vdloc for the mcallarg
        if len(arg_arglocs) == 1:
            arg_argloc = arg_arglocs[0]
            arg_vdloc = ida_hexrays.vdloc_t()

            if arg_argloc.is_reg1():
                arg_mreg = arg_argloc.reg1()
                arg_reg = ida_hexrays.mreg2reg(arg_mreg, arg_argloc.size)

                arg_vdloc.set_reg1(arg_mreg)

                mcallarg.t = ida_hexrays.mop_r
                mcallarg.argloc.set_reg1(arg_reg)
            else:
                arg_vdloc.set_stkoff(arg_argloc.stkoff())

                mcallarg.t = ida_hexrays.mop_S
                mcallarg.argloc = arg_vdloc

            mcallarg.create_from_vdloc(self.mba, arg_vdloc, tinfo_copy.get_size())

        elif len(arg_arglocs) > 1:
            arg_vdloc = ida_hexrays.scif_t(self.mba, tinfo_copy.copy(), "")
            arg_vdloc.consume_scattered(arg_arglocs)
            
            mcallarg.argloc = arg_vdloc
            mcallarg.create_from_scattered_vdloc(
                self.mba, None, tinfo_copy.copy(), arg_vdloc # type: ignore
            )

        mcallarg.type = tinfo_copy.copy()
        mcallarg.size = tinfo_copy.get_size()

        self.callinfo.args.push_back(mcallarg)
        self.callinfo.solid_args += 1

        # finalize the argument string
        arg_decl = tinfo_copy.dstr()
        if not self.use_golang_func_extension:
            arg_decl += f"@<{argtype_loc_decl}>"
        self.__args_decls.append(arg_decl)

        return True

    def set_ret(self, tinfo: ida_typeinf.tinfo_t) -> bool:
        """
        Calculate the string needed for inserting the current type to the function prototype as the return type
        """
        # how would you handle this case :D,
        # Go doesn't have unions...
        if has_union_in_subtypes(tinfo):
            return False

        tinfo_copy = tinfo.copy()

        ret_arglocs, rettype_loc_decl = self._create_argloc(tinfo_copy, is_return_argloc=True)
        if not ret_arglocs:
            ret_arglocs = []
        if rettype_loc_decl != "":
            self.ret_loc = rettype_loc_decl
        
        # stack placement only has 1 argloc
        if len(ret_arglocs) >= 1 and ret_arglocs[0].is_reg1():
            for ret_argloc in ret_arglocs:
                ret_part_reg = ret_argloc.reg1()
                ret_part_mreg = ida_hexrays.reg2mreg(ret_part_reg)

                mop = ida_hexrays.mop_t()
                mop.make_reg(ret_part_mreg, ret_argloc.size)

                self.callinfo.retregs.push_back(mop)
                self.callinfo.return_regs.add(ret_part_mreg, ret_argloc.size)
                self.callinfo.spoiled.add(ret_part_mreg, ret_argloc.size)

        if len(ret_arglocs) == 1:
            self.callinfo.return_argloc = ret_arglocs[0]
        elif len(ret_arglocs) > 1:
            self.callinfo.return_argloc.consume_scattered(ret_arglocs)

        self.ret_type = tinfo_copy.dstr()
        self.callinfo.return_type = tinfo_copy.copy()

        return True

