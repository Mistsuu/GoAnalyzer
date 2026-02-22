import tree_sitter as ts 
import tree_sitter_go as tsgo

from typing import Optional

GO_LANGUAGE = ts.Language(tsgo.language())
GO_PARSER = ts.Parser(GO_LANGUAGE)

def parse_struct_node(struct_node: ts.Node) -> list[tuple[ts.Node, ts.Node]]:
    assert struct_node.type == 'struct_type', \
        ValueError(f"node.type = '{struct_node.type}' != 'struct_type'")

    field_declaration_nodes = []
    for node in struct_node.children[1].children:
        if node.type == 'field_declaration':
            field_declaration_nodes.append(node)

    fields_and_types_nodes = []
    for node in field_declaration_nodes:
        name_nodes = node.children_by_field_name('name')
        type_node = node.child_by_field_name('type')
        for name_node in name_nodes:
            fields_and_types_nodes.append((name_node, type_node))
    return fields_and_types_nodes

def parse_param_list_node(param_list_node):
    assert param_list_node.type == "parameter_list", \
        ValueError(f"unhandled {param_list_node.type = }")

    params_names_and_types_nodes: list[tuple[ts.Node | None, ts.Node]] = []

    for node in param_list_node.children:
        if node.type != "parameter_declaration":
            continue

        param_type_node = node.child_by_field_name("type")
        assert param_type_node is not None

        params_names_nodes = node.children_by_field_name("name")
        if len(params_names_nodes) == 0: # sometimes the parameters has no name...
            params_names_and_types_nodes.append((None, param_type_node))
        else:
            for param_name_node in params_names_nodes:
                params_names_and_types_nodes.append((param_name_node, param_type_node))

    return params_names_and_types_nodes

def parse_func_node(
    func_node: ts.Node
) -> tuple[
        list[tuple[ts.Node | None, ts.Node]], 
        list[tuple[ts.Node | None, ts.Node]]
     ]:

    assert func_node.type in [ 'function_type', 'method_elem' ], \
        ValueError(f"node.type = '{func_node.type}' != 'function_type' or 'method_elem'")

    return_names_and_types_nodes: list[tuple[ts.Node | None, ts.Node]] = []

    parameters_node = func_node.child_by_field_name("parameters")
    assert parameters_node is not None, \
        ValueError("func_node has no parameters")
    assert parameters_node.type == "parameter_list", \
        ValueError(f"unhandled {parameters_node.type = }")

    params_names_and_types_nodes = parse_param_list_node(parameters_node)

    return_names_and_types_nodes = []

    result_node = func_node.child_by_field_name("result")
    if result_node is not None:
        match result_node.type:
            case (
                  "type_identifier" 
                | "qualified_type"
                | "pointer_type"
                | "function_type"
                | "channel_type"
                | "map_type"
                | "slice_type"
                | "array_type"
            ):
                return_names_and_types_nodes.append((None, result_node))
            case "interface_type":
                method_elems = parse_interface_node(result_node)
                if len(method_elems) != 0:
                    raise ValueError(f"unhandled interface_type node with {len(method_elems)} > 0 method elems")
                return_names_and_types_nodes.append((None, result_node))
            case "parameter_list":
                return_names_and_types_nodes.extend(parse_param_list_node(result_node))
            case _:
                raise ValueError(f"unhandled {result_node.type = }")

    return (
        params_names_and_types_nodes, 
        return_names_and_types_nodes
    )


def parse_method_elem_node(
    method_node: ts.Node
) -> tuple[
        str,
        list[tuple[ts.Node | None, ts.Node]], 
        list[tuple[ts.Node | None, ts.Node]]
     ]:
    assert method_node.type == 'method_elem', \
        ValueError(f"node.type = '{method_node.type}' != 'method_elem'")

    name_node = method_node.child_by_field_name("name")
    assert name_node is not None, \
        ValueError("method has no name")

    method_name = name_node.text
    assert method_name is not None

    try:
        method_name = method_name.decode('utf-8')
    except UnicodeDecodeError:
        raise ValueError("method name cannot decode")

    params_names_and_types_nodes, return_names_and_types_nodes = parse_func_node(method_node)

    return (
        method_name,
        params_names_and_types_nodes, 
        return_names_and_types_nodes
    )


def parse_interface_node(
    interface_node: ts.Node
) -> list[ts.Node]:
    assert interface_node.type == 'interface_type', \
        ValueError(f"node.type = '{interface_node.type}' != 'function_type'")
    
    elem_nodes = []
    for node in interface_node.children:
        if node.type == 'method_elem':
            elem_nodes.append(node)

    return elem_nodes


ERROR_QUERY = ts.Query(GO_LANGUAGE,
"""
(ERROR) @error_nodes
""")
ERROR_QUERY_CURSOR = ts.QueryCursor(ERROR_QUERY)  # not thread-safe...

def check_error(root: ts.Node) -> tuple[bool, list[ts.Node]]:
    matches = ERROR_QUERY_CURSOR.matches(root)
    if len(matches) == 0:
        return True, []

    errpos = []
    for error_node in matches[0][1]['error_nodes']:
        errpos.append(error_node)

    return False, errpos 


# check if tree matches "*struct { F uintptr; ... }"
CLOSURE_QUERY = ts.Query(GO_LANGUAGE,
"""
(pointer_type
  (struct_type
    (field_declaration_list
      (field_declaration
        name: (field_identifier) @first_field_name
        type: (type_identifier) @first_field_type
      )
      (#eq? @first_field_name "F")
      (#eq? @first_field_type "uintptr")
    )    
  ) @struct_node
)
""")
CLOSURE_QUERY_CURSOR = ts.QueryCursor(CLOSURE_QUERY)  # not thread-safe...

def find_closure_struct_node(root: ts.Node) -> Optional[ts.Node]:
    matches = CLOSURE_QUERY_CURSOR.matches(root)
    if len(matches) != 1:
        return None
    if len(matches[0][1]['struct_node']) != 1: 
        return None
    return matches[0][1]['struct_node'][0] # type: ignore


def parse_go_source(gosrc: bytes) -> ts.Node:
    return GO_PARSER.parse(gosrc).root_node

