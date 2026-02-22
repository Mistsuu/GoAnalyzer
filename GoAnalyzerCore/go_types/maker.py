import hashlib
import tree_sitter as ts

from typing import Optional

import ida_typeinf
import ida_name

from GoAnalyzerCore.utils.go import does_ida_support_golang_func_extension
from GoAnalyzerCore.go_callinfo import GoCall
from GoAnalyzerCore.utils.types import (
    get_tinfo,
    get_tinfo_member,
    get_tinfo_or_fail, 
    make_struct, 
    type_exists,
    create_ptr
)
    
from GoAnalyzerCore.utils.parse_go import (
    check_error,
    parse_func_node,
    parse_go_source,
    parse_interface_node,
    parse_struct_node,
)

from .composites import CompositeType, make_composite_type

TYPENAME_LENGTH_LIMIT = 256

def mangle_go_type(ast_type: ts.Node) -> str:
    # NOTE: this probably only works for Golang-supported versions of IDA
    assert ast_type.text is not None

    # sometimes, validate a whole interface or a large
    # struct would create a very long name. Hashing should
    # be enough to return a concrete stamp.
    returned_name = ida_name.validate_name(ast_type.text.decode(), ida_name.SN_NOCHECK | 0x800).replace(".", "_")
    if len(returned_name) > TYPENAME_LENGTH_LIMIT:
        return "_" + hashlib.sha256(returned_name.encode()).hexdigest()

    return returned_name


def make_struct_type(ast_type: ts.Node) -> Optional[ida_typeinf.tinfo_t]:
    assert ast_type.type == "struct_type"
    
    fields_and_types_nodes = parse_struct_node(ast_type)
    fields = []

    for field_node, type_node in fields_and_types_nodes:
        assert field_node.text is not None

        type_tinfo = resolve_go_type(type_node)
        if type_tinfo is None:
            return None

        # NOTE: This will probably be turned into a closure struct,
        # so... we need to change this :)
        if type_node.type == "function_type":
            type_tinfo = create_ptr(create_ptr(type_tinfo))

        fields.append((field_node.text.decode(), type_tinfo))

    return make_struct(None, fields)
    

def simple_go_type(go_typename: str) -> Optional[ida_typeinf.tinfo_t]:
    tinfo = ida_typeinf.tinfo_t()

    match go_typename:
        case "int":
            tinfo.create_simple_type(ida_typeinf.BT_INT64)
        case "uintptr":
            tinfo.create_simple_type(ida_typeinf.BT_VOID)
            tinfo.create_ptr(tinfo.copy())
        case "bool":
            tinfo.create_simple_type(ida_typeinf.BT_BOOL)
        case default:
            return get_tinfo(default)

    return tinfo


def unique_retval_struct_name(return_names_and_types_nodes: list[tuple[Optional[ts.Node], ts.Node]]) -> str:
    hash_obj = hashlib.sha256()
    hash_obj.update(b"--retval_iv--")

    for i, (return_item_name_node, return_item_type_node) in enumerate(return_names_and_types_nodes):
        if return_item_name_node is None:
            return_item_name = f'anon_{i}'.encode()
        else:
            return_item_name = return_item_name_node.text

        return_item_type = return_item_type_node.text

        assert return_item_name is not None
        assert return_item_type is not None

        hash_obj.update(return_item_name + b'||' + return_item_type + b'||')

    return "retval_" + hash_obj.hexdigest()[:32]

def make_func_type(ast_type: ts.Node) -> Optional[ida_typeinf.tinfo_t]:
    assert ast_type.type in [ "function_type", "method_elem" ]
    assert ast_type.text is not None
    
    """
        For function arguments/return values, Go will create a corresponding
        closure structure pointers. Since there's no way we can know the
        closure types until we've read the actual function's defintion, 
        void* will be used instead.

        On the bright side, this should reduce the computation time as we don't parse
        Go functions definitions, hehe :-)

        I will leave the comments if someone wishes to process any function
        arugments/values as double pointer to that function.
    """

    params_names_and_types_nodes, return_names_and_types_nodes = parse_func_node(ast_type)

    params = []
    if ast_type.type == "method_elem":
        params.append(("self", get_tinfo_or_fail("void*")))

    for i, (param_name_node, param_type_node) in enumerate(params_names_and_types_nodes):
        # --- function as void* route ---
        if param_type_node.type == 'function_type':
            param_type_tinfo = ida_typeinf.tinfo_t()
            param_type_tinfo.create_simple_type(ida_typeinf.BT_VOID)
            param_type_tinfo.create_ptr(param_type_tinfo.copy())
        else:
            param_type_tinfo = resolve_go_type(param_type_node)

        if param_type_tinfo is None:
            return None

        # --- function as double pointer route ---
        # param_type_tinfo = resolve_go_type(param_type_node)
        # if param_type_tinfo is None:
        #     return None
        # if param_type_node.type == 'function_type':
        #     param_type_tinfo = create_ptr(create_ptr(param_type_tinfo))
        
        if param_name_node is None:
            param_name = f'anon_{i}'
        else:
            assert param_name_node.text is not None
            param_name = param_name_node.text.decode()

        params.append((param_name, param_type_tinfo))

    return_items = []
    for i, (return_item_name_node, return_item_type_node) in enumerate(return_names_and_types_nodes):
        # --- function as void* route ---
        if return_item_type_node.type == 'function_type':
            return_item_type_tinfo = ida_typeinf.tinfo_t()
            return_item_type_tinfo.create_simple_type(ida_typeinf.BT_VOID)
            return_item_type_tinfo.create_ptr(return_item_type_tinfo.copy())
        else:
            return_item_type_tinfo = resolve_go_type(return_item_type_node)
        if return_item_type_tinfo is None:
            return None

        # --- function as double pointer route ---
        # return_item_type_tinfo = resolve_go_type(return_item_type_node)
        # if return_item_type_tinfo is None:
        #     return None
        # if return_item_type_node.type == 'function_type':
        #     return_item_type_tinfo = create_ptr(create_ptr(return_item_type_tinfo))
        
        if return_item_name_node is None:
            return_item_name = f'anon_{i}'
        else:
            assert return_item_name_node.text is not None
            return_item_name = return_item_name_node.text.decode()

        return_items.append((return_item_name, return_item_type_tinfo))
  
    use_golang_func_extension = False
    if ast_type.type == "method_elem":
        use_golang_func_extension = does_ida_support_golang_func_extension()

    call = GoCall(None, 0, None, use_golang_func_extension=use_golang_func_extension)
    for param_name, param_tinfo in params:
        assert call.add_arg(param_tinfo), ValueError(f"add_arg failed for param_tinfo = {param_tinfo.dstr()}")

    if len(return_items) == 0:
        void_tinfo = ida_typeinf.tinfo_t()
        void_tinfo.create_simple_type(ida_typeinf.BT_VOID)
        assert call.set_ret(void_tinfo), ValueError("set_ret failed for ret_struct_tinfo = void*")

    elif len(return_items) == 1:
        assert call.set_ret(return_items[0][1]), ValueError(f"set_ret failed for ret_struct_tinfo = {return_items[0][1].dstr()}")

    else:
        # make a struct out of these types :D
        ret_struct_name = unique_retval_struct_name(return_names_and_types_nodes)

        if not type_exists(ret_struct_name):
            ret_struct_tinfo = make_struct(ret_struct_name, return_items)
        else:
            ret_struct_tinfo = get_tinfo_or_fail(ret_struct_name)
        
        assert call.set_ret(ret_struct_tinfo), ValueError(f"set_ret failed for ret_struct_tinfo = {ret_struct_tinfo.dstr()}")

    return get_tinfo_or_fail(call.get_decl_string())


def make_chan_type(ast_type: ts.Node) -> ida_typeinf.tinfo_t:
    assert ast_type.type == 'channel_type', \
        ValueError(f"node.type = '{ast_type.type}' != 'channel_type'")

    chan_tinfo = ida_typeinf.tinfo_t()
    chan_tinfo.create_simple_type(ida_typeinf.BT_VOID)
    chan_tinfo.create_ptr(chan_tinfo.copy())
    return chan_tinfo


def make_map_type(ast_type: ts.Node) -> ida_typeinf.tinfo_t:
    assert ast_type.type == 'map_type', \
        ValueError(f"node.type = '{ast_type.type}' != 'map_type'")

    map_tinfo = ida_typeinf.tinfo_t()
    map_tinfo.create_simple_type(ida_typeinf.BT_VOID)
    map_tinfo.create_ptr(map_tinfo.copy())
    return map_tinfo


def make_method_elem(ast_type: ts.Node) -> tuple[str, Optional[ida_typeinf.tinfo_t]]:
    assert ast_type.type == 'method_elem', \
        ValueError(f"node.type = '{ast_type.type}' != 'method_elem'")

    name_node = ast_type.child_by_field_name("name")
    assert name_node is not None, \
        ValueError("method has no name")

    method_name = name_node.text
    assert method_name is not None

    try:
        method_name = method_name.decode('utf-8')
    except UnicodeDecodeError:
        return "", None

    return method_name, make_func_type(ast_type)


def make_interface_type(
    ast_type: ts.Node,
) -> Optional[ida_typeinf.tinfo_t]:

    assert ast_type.type == 'interface_type', \
        ValueError(f"node.type = '{ast_type.type}' != 'interface_type'")

    method_elems = []
    method_elem_nodes = parse_interface_node(ast_type)
    for node in method_elem_nodes:
        method_name, method_tinfo = make_method_elem(node)
        if method_tinfo is None:
            return None

        method_elems.append((method_name, create_ptr(method_tinfo)))

    # special case: if interface{} is specified,
    # it is likely that it is inputted as a placeholder
    # for arbitary items...
    interface_typename = None
    itab_typename = None

    if len(method_elems) == 0:
        if type_exists("interface_"):
            return get_tinfo_or_fail("interface_")

        interface_typename = "interface_"
        itab_typename = "_runtime_itab_interface__"

    # it seems like Go interfaces sort methods by their names
    # alphabetically :)
    method_elems.sort(key=lambda x:x[0])

    itab_fields = [
        ("Inter", get_tinfo_or_fail("void*")),
        ("Type", get_tinfo_or_fail("void*")),
        ("Hash", get_tinfo_or_fail("uint32_t")),
    ]
    for method_name, method_tinfo in method_elems:
        itab_fields.append((method_name, method_tinfo))

    itab_tinfo = make_struct(itab_typename, itab_fields)
    return make_struct(interface_typename, [
        ("itab", create_ptr(itab_tinfo)),
        ("data", get_tinfo_or_fail("void*")),
    ])


def make_slice_type(ast_type: ts.Node) -> Optional[ida_typeinf.tinfo_t]:
    assert ast_type.type == 'slice_type', \
        ValueError(f"node.type = '{ast_type.type}' != 'slice_type'")

    unit_ast_type = ast_type.child_by_field_name("element")
    assert unit_ast_type is not None, ValueError("impossible type slice type")

    unit_tinfo = resolve_go_type(unit_ast_type)
    if unit_tinfo is None:
        return None

    return make_composite_type(CompositeType.SLICE_TYPE, [unit_tinfo.dstr()])


def make_array_type(ast_type: ts.Node) -> Optional[ida_typeinf.tinfo_t]:
    assert ast_type.type == 'array_type', \
        ValueError(f"node.type = '{ast_type.type}' != 'array_type'")

    unit_ast_type = ast_type.child_by_field_name("element")
    assert unit_ast_type is not None, ValueError("impossible type array type")

    length_node = ast_type.child_by_field_name("length")
    assert (
            length_node is not None
        and length_node.text is not None
    ), ValueError("array type has no length")

    try:
        nelems = int(length_node.text)
    except ValueError:
        return None

    unit_tinfo = resolve_go_type(unit_ast_type)
    if unit_tinfo is None:
        return None

    array_maker = ida_typeinf.array_type_data_t()
    array_maker.elem_type = unit_tinfo
    array_maker.base = 0
    array_maker.nelems = nelems

    array_tinfo = ida_typeinf.tinfo_t()
    array_tinfo.create_array(array_maker)
    return array_tinfo


def make_ptr_type(ast_type: ts.Node) -> Optional[ida_typeinf.tinfo_t]:
    assert ast_type.type == 'pointer_type', \
        ValueError(f"node.type = '{ast_type.type}' != 'pointer_type'")

    unit_tinfo = resolve_go_type(ast_type.children[1])
    if unit_tinfo is None:
        return None

    return make_composite_type(CompositeType.PTR_TYPE, [unit_tinfo.dstr()])


def make_go_type(ast_type: ts.Node) -> Optional[ida_typeinf.tinfo_t]:
    assert ast_type.text is not None

    match ast_type.type:
        case 'type_identifier':
            return simple_go_type(ast_type.text.decode())

        case 'qualified_type':
            return get_tinfo(mangle_go_type(ast_type))

        case 'pointer_type':
            return make_ptr_type(ast_type)
        
        case 'struct_type':
            return make_struct_type(ast_type)

        case 'function_type':
            return make_func_type(ast_type)

        case 'slice_type':
            return make_slice_type(ast_type)

        case 'array_type':
            return make_array_type(ast_type)

        case 'channel_type':
            return make_chan_type(ast_type)

        case 'map_type':
            return make_map_type(ast_type)

        case 'interface_type':
            return make_interface_type(ast_type)

        case unknown_node_type:
            print(f"_resolve_go_type: unhandled node_type = {unknown_node_type}")
            return None


def _resolve_go_type(ast_type: ts.Node, typename: Optional[str] = None) -> Optional[ida_typeinf.tinfo_t]:
    # some types can be derived using simple names
    if typename is None:
        if ast_type.type in [ 'slice_type', 'channel_type', 'map_type', 'array_type' ]:
            typename = mangle_go_type(ast_type)

    if typename is not None and type_exists(typename):
        return get_tinfo_or_fail(typename)

    resolved_tinfo = make_go_type(ast_type) # skips source_file & ERROR nodes :)
    if resolved_tinfo is None:
        return None

    if typename is not None:
        resolved_tinfo.set_named_type(None, typename) # type: ignore

        match ast_type.type:
            # set typename for itab field
            case 'interface_type':
                itab_typename = "_runtime_itab_" + typename

                member = get_tinfo_member(resolved_tinfo, "itab", ida_typeinf.STRMEM_NAME)
                if member is not None:
                    itab_tinfo = member.type.copy()
                    itab_tinfo.remove_ptr_or_array()
                    itab_tinfo.set_named_type(None, itab_typename) # type: ignore
                    itab_tinfo.create_ptr(itab_tinfo.copy())
                    resolved_tinfo.set_udm_type(0, itab_tinfo)
                
    return resolved_tinfo

def resolve_go_type(ast_type: ts.Node, typename: Optional[str] = None) -> Optional[ida_typeinf.tinfo_t]:
    """
    This function is used to log when there's error :)
    """
    resolve_tinfo = _resolve_go_type(ast_type, typename) # skips source_file & ERROR nodes :)
    if resolve_tinfo is None:
        print(f"cannot resolve Go type {ast_type.text}, please add definition manually")
    else:
        print(f"{ast_type.text} resolved to {resolve_tinfo.dstr()} successfully")
    return resolve_tinfo

def resolve_go_typedef(typedef: str, typename: Optional[str] = None) -> Optional[ida_typeinf.tinfo_t]:
    if typename is not None and type_exists(typename):
        return get_tinfo_or_fail(typename)

    source_root_node = parse_go_source(typedef.encode())

    ok, _ = check_error(source_root_node)
    if not ok:
        print(f"!!! {typedef} has error(s)!")
        return None

    assert source_root_node.type == 'source_file'
    if source_root_node.child_count == 0:
        return None

    # HACK: because i just assume user will always input type X ... into this :)
    return resolve_go_type(
        source_root_node.children[0].children[1].children[1], typename
    ) 

