import traceback

from typing import Optional

import ida_name
import ida_typeinf

from GoAnalyzerCore.ida_store import IDAPersistentStore
from GoAnalyzerCore.go_types.maker import resolve_go_typedef
from GoAnalyzerCore.utils.memory import mem2int
from GoAnalyzerCore.utils.types import (
    get_tinfo,
    get_tinfo_member,
    get_tinfo_or_fail,
    type_exists,
)
from GoAnalyzerCore.utils.go import (
    extract_name_str,
    get_rodata_base
)
from GoAnalyzerCore.ida_shims import (
    get_enum_member_value,
    get_enum_member_by_name,
    get_enum_member_bmask
)

class FixInterfaceRunner:

    def _init_visited_types_list(self) -> None:
        fixed_interface_types_list = IDAPersistentStore.load('f')
        if fixed_interface_types_list is None:
            fixed_interface_types_list = []

        self.fixed_interface_types_list = fixed_interface_types_list
        self.fixed_interface_types_set = set(fixed_interface_types_list)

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
        KIND_INTERFACE = get_enum_member_value(
            get_enum_member_by_name("KIND_INTERFACE")
        )
        KIND_MASK = get_enum_member_bmask(
            get_enum_member_by_name("KIND_MASK")
        )
        if KIND_INTERFACE is None or KIND_MASK is None:
            return False

        self.rtype_tinfo = rtype_tinfo
        self.rtype_str_offset = str_mem.offset // 8
        self.rtype_str_size = str_mem.size // 8
        self.rtype_kind_offset = kind_mem.offset // 8
        self.rtype_kind_size = kind_mem.size // 8

        self.KIND_INTERFACE = KIND_INTERFACE
        self.KIND_MASK = KIND_MASK

        return True

    def _init_interface_type_tinfo(self) -> bool:
        interface_type_tinfo = get_tinfo("INTERFACE_TYPE")
        if interface_type_tinfo is None:
            return False

        imethod_tinfo = get_tinfo("IMETHOD")
        if imethod_tinfo is None:
            return False

        imethod = get_tinfo_member(interface_type_tinfo, "imethod", ida_typeinf.STRMEM_NAME)
        num_imethods = get_tinfo_member(interface_type_tinfo, "num_imethods", ida_typeinf.STRMEM_NAME)
        if imethod is None or num_imethods is None:
            return False

        nameoff = get_tinfo_member(imethod_tinfo, "nameOff", ida_typeinf.STRMEM_NAME)
        typeoff = get_tinfo_member(imethod_tinfo, "typeOff", ida_typeinf.STRMEM_NAME)
        if nameoff is None or typeoff is None:
            return False
        
        self.interface_type_tinfo = interface_type_tinfo
        self.interface_type_imethod_offset = imethod.offset // 8
        self.interface_type_imethod_size = imethod.size // 8
        self.interface_type_num_imethods_offset = num_imethods.offset // 8
        self.interface_type_num_imethods_size = num_imethods.size // 8

        self.imethod_tinfo = imethod_tinfo
        self.imethod_nameoff_offset = nameoff.offset // 8
        self.imethod_nameoff_size = nameoff.size // 8
        self.imethod_typeoff_offset = typeoff.offset // 8
        self.imethod_typeoff_size = typeoff.size // 8

        return True


    def extract_rtype_str(self, rtype_obj_addr: int) -> Optional[str]:
        rtype_nameoff = mem2int(rtype_obj_addr + self.rtype_str_offset, self.rtype_str_size)
        return extract_name_str(self.rodata_base + rtype_nameoff)

    def extract_rtype_kind(self, rtype_obj_addr: int) -> int:
        return mem2int(rtype_obj_addr + self.rtype_kind_offset, self.rtype_kind_size) & self.KIND_MASK

    def extract_imethod_name(self, imethod_obj_addr: int) -> Optional[str]:
        imethod_nameoff = mem2int(imethod_obj_addr + self.imethod_nameoff_offset, self.imethod_nameoff_size)
        return extract_name_str(self.rodata_base + imethod_nameoff)

    def extract_imethod_rtype(self, imethod_obj_addr: int) -> int:
        imethod_typeoff = mem2int(imethod_obj_addr + self.imethod_typeoff_offset, self.imethod_typeoff_size)
        return self.rodata_base + imethod_typeoff

    def extract_num_imethods(self, interface_type_obj_addr: int) -> int:
        return mem2int(interface_type_obj_addr + self.interface_type_num_imethods_offset, self.interface_type_num_imethods_size)

    def extract_ptr_imethods(self, interface_type_obj_addr: int) -> int:
        return mem2int(interface_type_obj_addr + self.interface_type_imethod_offset, self.interface_type_imethod_size)


    def __init__(self) -> None:
        self._init_visited_types_list()
        self.enabled = (
                self._init_rodata_base()
            and self._init_rtype_tinfo()
            and self._init_interface_type_tinfo()
        )
        print(f'{self.enabled = }')
        if not self.enabled:
            return

        rtype_objs = []
        n = ida_name.get_nlist_size()
        for i in range(n):
            symbol_name = ida_name.get_nlist_name(i)
            # don't fix interface_ if it already exists :)
            if symbol_name == "RTYPE_interface_" and type_exists("interface_"):
                continue
            if symbol_name.startswith("RTYPE_"):
                rtype_objs.append(ida_name.get_nlist_ea(i))

        rtype_interfaces = []
        for rtype_obj_addr in rtype_objs:
            rtype_kind = self.extract_rtype_kind(rtype_obj_addr)
            if rtype_kind != self.KIND_INTERFACE:
                continue
            if rtype_obj_addr in self.fixed_interface_types_set:
                continue
            rtype_interfaces.append(rtype_obj_addr)

        self.rtype_interfaces = rtype_interfaces


    def get_go_method_decl(self, imethod_name: str, imethod_rtype_addr: int) -> Optional[str]:
        rtype_str = self.extract_rtype_str(imethod_rtype_addr)
        if rtype_str is None:
            return None

        if not rtype_str.startswith("*func"):
            return None

        return f"{imethod_name} {rtype_str[len('*func'):]}"


    def resolve_interface_rtype(self, rtype_obj_addr: int) -> None:
        rtype_obj_name = ida_name.get_name(rtype_obj_addr)
        print(f"resolving {rtype_obj_name}")

        interface_typename = rtype_obj_name[len("RTYPE_"):]
        if interface_typename == "":
            return
        
        interface_type_obj_addr = rtype_obj_addr + self.rtype_tinfo.get_size()
        num_imethods = self.extract_num_imethods(interface_type_obj_addr)
        ptr_imethods = self.extract_ptr_imethods(interface_type_obj_addr)

        interface_go_decl = "type X interface {\n"

        for i in range(num_imethods):
            imethod_obj_addr = ptr_imethods + self.imethod_tinfo.get_size() * i

            imethod_name = self.extract_imethod_name(imethod_obj_addr)
            if imethod_name is None:
                return None

            imethod_rtype_addr = self.extract_imethod_rtype(imethod_obj_addr)

            imethod_go_decl = self.get_go_method_decl(imethod_name, imethod_rtype_addr)
            if imethod_go_decl is None:
                return None

            interface_go_decl += "    " + imethod_go_decl + "\n"

        interface_go_decl += "}"
        
        try:
            resolved_tinfo = resolve_go_typedef(interface_go_decl, interface_typename + "_")
            if resolved_tinfo is None:
                return
            
            # currently, every interface is resolved into BUILTIN_INTERFACE.
            # so i need to remove it :)
            if not type_exists(interface_typename):
                alias_tinfo = ida_typeinf.tinfo_t()
                alias_tinfo.create_typedef(resolved_tinfo)
                alias_tinfo.set_named_type(None, interface_typename) # type: ignore
                
            elif resolved_tinfo.get_ordinal() != 0:
                alias_tinfo = get_tinfo_or_fail(interface_typename)
                alias_tinfo.set_type_alias(resolved_tinfo.get_ordinal())
                resolved_tinfo.rename_type(interface_typename)

        except (ValueError, AssertionError) as e:
            print('Trace:')
            traceback.print_exc()
            print(f'Error occured: {e}')
            print(f'debug: {interface_go_decl = }')
            print(f'debug: {interface_typename = }')



    def start(self) -> None:
        if not self.enabled:
            return

        for rtype_obj_addr in self.rtype_interfaces:
            if rtype_obj_addr in self.fixed_interface_types_set:
                continue

            self.resolve_interface_rtype(rtype_obj_addr)
            
            # we don't want to keep fixing interfaces...
            self.fixed_interface_types_list.append(rtype_obj_addr)
            self.fixed_interface_types_set.add(rtype_obj_addr)
            IDAPersistentStore.store('f', self.fixed_interface_types_list)

