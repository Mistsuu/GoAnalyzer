import idc
import ida_pro

if ida_pro.IDA_SDK_VERSION < 850:
    import ida_enum # type: ignore
    get_enum_member_value = ida_enum.get_enum_member_value
    get_enum_member_by_name = ida_enum.get_enum_member_by_name
    get_enum_member_bmask = ida_enum.get_enum_member_bmask
else:
    get_enum_member_value = idc.get_enum_member_value
    get_enum_member_by_name = idc.get_enum_member_by_name
    get_enum_member_bmask = idc.get_enum_member_bmask

