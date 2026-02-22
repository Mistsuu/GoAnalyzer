import re

from typing import Optional

import ida_ua
import ida_idp
import ida_name
import ida_funcs
import ida_allins
import ida_hexrays
import ida_typeinf

from GoAnalyzerCore.go_types.maker import resolve_go_typedef
from GoAnalyzerCore.utils.go import (
    go_argument_register_id,
    get_rodata_base,
    extract_name_str
)
from GoAnalyzerCore.ida_shims import (
    get_enum_member_value,
    get_enum_member_by_name,
    get_enum_member_bmask
)
from GoAnalyzerCore.go_types import auto_make_type
from GoAnalyzerCore.go_callinfo import GoCall
from GoAnalyzerCore.utils.memory import mem2int
from GoAnalyzerCore.utils.insn import decode_prev_insns
from GoAnalyzerCore.utils.types import (
    get_tinfo,
    get_tinfo_member,
    type_exists,
)

def translate(format: str, translation_dict: dict) -> str:
    processed = format
    for key, value in translation_dict.items():
        processed = processed.replace(key, value)
    return processed


class RtypeCall:
    """
    Resolve returned pointer type returned from a Go runtime call
    by examining the RTYPE object involved.
    """

    TYPE_HEADER = "RTYPE_"
    TYPE_BASED_DEFINITION_REGEX = re.compile("([A-Za-z0-9_]*{type}[A-Za-z0-9_]*)")

    def __init__(self, definition_format: str) -> None:
        self.func_definition_format = definition_format

    @classmethod
    def is_rtype_obj(cls, rtype_addr: int) -> bool:
        return ida_name.get_name(rtype_addr).startswith(cls.TYPE_HEADER)
    
    @classmethod
    def typename_from_rtype(cls, rtype_obj_addr: int) -> Optional[str]:
        if not cls.is_rtype_obj(rtype_obj_addr):
            return None

        referenced_type = ida_name.get_name(rtype_obj_addr)[len(cls.TYPE_HEADER):]
        if not type_exists(referenced_type):
            return None

        return referenced_type

    @classmethod
    def find_rtype_obj_referenced_near_insn(cls, call_ea: int) -> Optional[int]:
        """Returns the address of the RTYPE object that is initialized
        before this EA."""
        func = ida_funcs.get_func(call_ea)
        insn = ida_ua.insn_t()
        
        for insn_ea in decode_prev_insns(insn, call_ea, func.start_ea):
            if insn.get_canon_feature() & ida_idp.CF_CALL != 0:
                break
            
            if (
                    insn.itype != ida_allins.NN_nop
                and insn.itype != ida_allins.NN_fnop
                and not (
                        insn.itype   == ida_allins.NN_xchg
                    and insn.Op1.reg == insn.Op2.reg
                )
                and insn.Op2.addr != 0
                and cls.is_rtype_obj(insn.Op2.addr)
            ):
                return insn.Op2.addr
            
        return None

    def get_decl_mi(
        self, caller_mba: ida_hexrays.mba_t, call_ea: int, callee_ea: int
    ) -> Optional[ida_hexrays.mcallinfo_t]:
        translation_dict = self.resolve_placeholders(call_ea)
        if translation_dict is None:
            return None

        call_definition = translate(self.func_definition_format, translation_dict)
        call_tinfo = get_tinfo(call_definition)
        if call_tinfo is None:
            print(f'Error parsing "{call_definition}" at {hex(call_ea)}')
            return
        
        return GoCall(caller_mba, callee_ea, call_tinfo).callinfo

    def resolve_placeholders(self, call_ea: int) -> Optional[dict[str, str]]:
        rtype_obj_addr = self.find_rtype_obj_referenced_near_insn(call_ea)
        if rtype_obj_addr is None:
            return None
        
        referenced_go_c_type = self.typename_from_rtype(rtype_obj_addr)
        if referenced_go_c_type is None:
            return None

        translation_dict = {
            "{type}": referenced_go_c_type
        }
        
        typedef_match = self.TYPE_BASED_DEFINITION_REGEX.search(self.func_definition_format)
        if not typedef_match:
            return translation_dict
        
        return_go_c_type = translate(typedef_match.group(1), translation_dict)
        if type_exists(return_go_c_type):
            return translation_dict

        # if type doesn't exist, maybe we can create it? :)
        if not auto_make_type(return_go_c_type):
            return None

        return translation_dict


class NewObjectCall(RtypeCall):
    """
    Same as RtypeCall but adds a special case for runtime.newobject.
    """

    def __init__(self, definition_format: str) -> None:
        super().__init__(definition_format)
        self.disabled = True
        self.initialized = False

    def find_rtype_obj_referenced_near_insn(self, call_ea: int) -> Optional[int]:
        """Returns the address of the RTYPE object that is initialized
        before this EA."""
        func = ida_funcs.get_func(call_ea)
        insn = ida_ua.insn_t()
        
        for _ in decode_prev_insns(insn, call_ea, func.start_ea):
            if insn.get_canon_feature() & ida_idp.CF_CALL != 0:
                break
            
            if (
                    insn.itype != ida_allins.NN_nop
                and insn.itype != ida_allins.NN_fnop
                and not (
                        insn.itype   == ida_allins.NN_xchg
                    and insn.Op1.reg == insn.Op2.reg
                )
                and insn.Op2.addr != 0
                and insn.Op1.reg == go_argument_register_id(0, 8)
            ):
                return insn.Op2.addr
            
        return None


    def _init_rodata_base(self) -> bool:
        rodata_base = get_rodata_base()
        if rodata_base is None:
            return False

        self.rodata_base = rodata_base
        return True

    def _init_rtype_tinfo(self) -> bool:
        # if we don't have type definitions we can't parse the rtype for the mapcall
        rtype_tinfo = get_tinfo("RTYPE")
        if rtype_tinfo is None:
            return False

        kind_mem = get_tinfo_member(rtype_tinfo, "kind", ida_typeinf.STRMEM_NAME)
        str_mem = get_tinfo_member(rtype_tinfo, "str", ida_typeinf.STRMEM_NAME)
        if kind_mem is None or str_mem is None:
            return False

        # KIND_ENUM describes the type of Golang objects
        KIND_STRUCT = get_enum_member_value(
            get_enum_member_by_name("KIND_STRUCT")
        )
        KIND_MASK = get_enum_member_bmask(
            get_enum_member_by_name("KIND_MASK")
        )
        if KIND_STRUCT is None or KIND_MASK is None:
            return False

        self.rtype_tinfo = rtype_tinfo
        self.rtype_str_offset = str_mem.offset // 8
        self.rtype_str_size = str_mem.size // 8
        self.rtype_kind_offset = kind_mem.offset // 8
        self.rtype_kind_size = kind_mem.size // 8

        self.KIND_STRUCT = KIND_STRUCT
        self.KIND_MASK = KIND_MASK

        return True
    
    def init(self) -> None:
        self.disabled = (
               not self._init_rodata_base()
            or not self._init_rtype_tinfo()
        )
        self.initialized = True

    def extract_rtype_str(self, rtype_obj_addr: int) -> Optional[str]:
        rtype_stroff = mem2int(rtype_obj_addr + self.rtype_str_offset, self.rtype_str_size)
        return extract_name_str(self.rodata_base + rtype_stroff)

    def resolve_placeholders(self, call_ea: int) -> Optional[dict[str, str]]:
        translation_dict = super().resolve_placeholders(call_ea)
        if translation_dict is not None:
            return translation_dict

        if not self.initialized:
            self.init()
        if self.disabled:
            return None

        # if type is not nicely resolved, probably it is due to closure being used
        rtype_obj_addr = self.find_rtype_obj_referenced_near_insn(call_ea)
        if rtype_obj_addr is None:
            return None

        rtype_str = self.extract_rtype_str(rtype_obj_addr)
        if rtype_str is None:
            return None

        resolved_tinfo: Optional[ida_typeinf.tinfo_t] = None

        # it seems like every string definitions inside of 
        # RTYPE definition starts with *, but we should be
        # careful
        if rtype_str.startswith('*'):
            rtype_str = rtype_str[1:]

        rtype_str = 'type X ' + rtype_str
        rtype_str = rtype_str.replace(".autotmp", "autotmp") # for some reason, .autotmp is placed

        resolved_tinfo = resolve_go_typedef(rtype_str, typename=f"_closure_{rtype_obj_addr:X}")
        if resolved_tinfo is None:
            return None

        return {
            "{type}": resolved_tinfo.dstr()
        }




class MapCall(RtypeCall):
    """
    Same as RtypeCall but with map-related Go runtime calls.
    """

    def __init__(self, *args) -> None:
        super().__init__(*args)
        self.disabled = False
        self.initialized = False
       
    def _init_rtype_tinfo(self) -> bool:
        # if we don't have type definitions we can't parse the rtype for the mapcall
        rtype_tinfo = get_tinfo("RTYPE")
        if rtype_tinfo is None:
            return False

        kind = get_tinfo_member(rtype_tinfo, "kind", ida_typeinf.STRMEM_NAME)
        if kind is None:
            return False

        # KIND_ENUM describes the type of Golang objects
        KIND_FUNC = get_enum_member_value(
            get_enum_member_by_name("KIND_FUNC")
        )
        KIND_MASK = get_enum_member_bmask(
            get_enum_member_by_name("KIND_MASK")
        )
        if KIND_FUNC is None or KIND_MASK is None:
            return False

        self.rtype_tinfo = rtype_tinfo
        self.rtype_kind_offset = kind.offset // 8
        self.rtype_kind_size = kind.size // 8

        self.KIND_FUNC = KIND_FUNC
        self.KIND_MASK = KIND_MASK

        return True
    
    def _init_maptype_tinfo(self) -> bool:
        maptype_tinfo = get_tinfo("MAP_TYPE")
        if maptype_tinfo is None:
            return False

        key = get_tinfo_member(maptype_tinfo, "key", ida_typeinf.STRMEM_NAME)
        elem = get_tinfo_member(maptype_tinfo, "elem", ida_typeinf.STRMEM_NAME)
        if key is None or elem is None:
            return False
        
        self.maptype_tinfo = maptype_tinfo
        self.maptype_key_offset = key.offset // 8
        self.maptype_key_size = key.size // 8
        self.maptype_elem_offset = elem.offset // 8
        self.maptype_elem_size = elem.size // 8

        return True

    def init(self) -> None:
        self.disabled = (
               not self._init_rtype_tinfo()
            or not self._init_maptype_tinfo()
        )
        self.initialized = True

    def resolve_placeholders(self, call_ea: int) -> Optional[dict[str, str]]:
        if not self.initialized:
            self.init()
        if self.disabled:
            return None

        translation_dict = super().resolve_placeholders(call_ea)
        if translation_dict is None:
            return None

        rtype_obj_addr = self.find_rtype_obj_referenced_near_insn(call_ea)
        if rtype_obj_addr is None:
            return None
        maptype_obj_addr = rtype_obj_addr + self.rtype_tinfo.get_size()

        maptype_key_addr = mem2int(maptype_obj_addr + self.maptype_key_offset, self.maptype_key_size)
        maptype_elem_addr = mem2int(maptype_obj_addr + self.maptype_elem_offset, self.maptype_elem_size)

        mapkey_type = self.typename_from_rtype(maptype_key_addr)
        mapval_type = self.typename_from_rtype(maptype_elem_addr)
        if (
               mapkey_type is None
            or mapval_type is None
        ):
            return None

        elem_kind = mem2int(maptype_elem_addr + self.rtype_kind_offset, self.rtype_kind_size)
        if elem_kind & self.KIND_MASK == self.KIND_FUNC:
            mapval_type = f"PTR_{mapval_type}"
        
        if (
               not type_exists(mapval_type)
            or not type_exists(mapkey_type)
        ):
            return None

        translation_dict["{key}"] = mapkey_type
        translation_dict["{value}"] = mapval_type
        return translation_dict


KNOWN_GO_FUNCTIONS_PROTOTYPE: dict[str, RtypeCall] = {
    "runtime.typedmemmove": RtypeCall(
        "{type} * typedmemmove(RTYPE * _typ, {type} *, {type} *);"
    ),
    "runtime.newobject": NewObjectCall(
        "{type} * newobject(RTYPE * _typ);"
    ),
    "runtime.makeslice": RtypeCall(
        "_slice_{type} * makeslice(RTYPE * _typ, __int32, __int32);"
    ),
    "runtime.makeslice64": RtypeCall(
        "_slice_{type} * makeslice64(RTYPE * _typ, __int64, __int64);"
    ),
    "runtime.makeslicecopy": RtypeCall(
        "_slice_{type} * makeslicecopy(RTYPE * _typ, int, int, {type} *);"
    ),
    "runtime.growslice": RtypeCall(
        "_slice_{type} growslice(_slice_{type}, int, RTYPE * _typ);"
    ),
    "runtime.convT": RtypeCall(
        "{type} * convT(RTYPE * _typ, {type} *);",
    ),
    "runtime.makemap64": RtypeCall(
        "{type} * makemap64(RTYPE * _typ, __int64, {type});",
    ),
    "runtime.makemap": RtypeCall(
        "{type} * makemap(RTYPE * _typ, int, {type});",
    ),
    "runtime.mapaccess1": MapCall(
        "{value} * mapaccess1(RTYPE * _typ, {type}, {key} *);",
    ),
    "runtime.mapaccess1_fast32": MapCall(
        "{value} * mapaccess1_fast32(RTYPE * _typ, {type}, __int32);",
    ),
    "runtime.mapaccess1_fast64": MapCall(
        "{value} * mapaccess1_fast64(RTYPE * _typ, {type}, __int64);",
    ),
    "runtime.mapaccess1_faststr": MapCall(
        "{value} * mapaccess1_faststr(RTYPE * _typ, {type}, string);",
    ),
    "runtime.mapaccess1_fat": MapCall(
        "{value} * mapaccess1_fat(RTYPE * _typ, {type}, {key} *, char *);",
    ),
    "runtime.mapassign": MapCall(
        "{value} * mapassign(RTYPE * _typ, {type}, {key} *);",
    ),
    "runtime.mapassign_fast32": MapCall(
        "{value} * mapassign_fast64(RTYPE * _typ, {type}, __int32);",
    ),
    "runtime.mapassign_fast32ptr": MapCall(
        "{value} * mapassign_fast64(RTYPE * _typ, {type}, __int32 *);",
    ),
    "runtime.mapassign_fast64": MapCall(
        "{value} * mapassign_fast64(RTYPE * _typ, {type}, __int64);",
    ),
    "runtime.mapassign_fast64ptr": MapCall(
        "{value} * mapassign_fast64(RTYPE * _typ, {type}, __int64 *);",
    ),
    "runtime.mapassign_faststr": MapCall(
        "{value} * mapassign_faststr(RTYPE * _typ, {type}, string);",
    ),
    "runtime.mapdelete": MapCall(
        "void mapdelete(RTYPE * _typ, {type}, {key} *);",
    ),
    "runtime.mapdelete_fast32": MapCall(
        "void mapdelete_fast32(RTYPE * _typ, {type}, __int32);",
    ),
    "runtime.mapdelete_fast64": MapCall(
        "void mapdelete_fast64(RTYPE * _typ, {type}, __int64);",
    ),
    "runtime.mapdelete_faststr": MapCall(
        "void mapdelete_faststr(RTYPE * _typ, {type}, string);",
    ),
    "runtime.mapclear": MapCall(
        "void mapdelete_faststr(RTYPE * _typ, {type});",
    ),
}

