import ida_hexrays

from idc import BADADDR

def skip_cast(cexpr: ida_hexrays.cexpr_t) -> ida_hexrays.cexpr_t:
    """Strip type cast from expression. Example:
    ```
    (int*)&var.x => &var.x
    (int)tmp     => tmp
    ```

    Args:
        cexpr (ida_hexrays.cexpr_t): Expression to strip.

    Returns:
        ida_hexrays.cexpr_t: Stripped expression.
    """
    if cexpr.op != ida_hexrays.cot_cast:
        return cexpr
    
    assert cexpr.x
    return cexpr.x
    
def skip_ref(cexpr: ida_hexrays.cexpr_t) -> ida_hexrays.cexpr_t:
    if cexpr.op != ida_hexrays.cot_ref:
        return cexpr
    
    assert cexpr.x
    return cexpr.x

def extract_ea(citem: ida_hexrays.citem_t, cfunc: ida_hexrays.cfunc_t) -> int:
    """Find EA of the C-tree item. Raises exception if couldn't find any.

    Args:
        expr (ida_hexrays.citem_t): Expression C-tree item.
        cfunc (ida_hexrays.cfunc_t): Function containing the C-tree item. `cfunc.body` must contain `expr`.

    Returns:
        int: Result EA.
    """
    
    # some expression nodes don't encode EA within themselves,
    # so we have to look from the parent nodes.
    for _ in range(1000):
        if citem.ea != BADADDR:
            break
        citem = cfunc.body.find_parent_of(citem)
    
    assert citem.ea != BADADDR, ValueError("cannot find EA of C-expression")
    return citem.ea

