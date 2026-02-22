import ida_idp

def get_sized_register_by_name(reg_name: str, reg_size: int) -> str:
    """Get register name and wanted size and convert the full register name to one that also represents size"""
    return ida_idp.get_reg_name(ida_idp.str2reg(reg_name), reg_size)

