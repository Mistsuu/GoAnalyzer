from enum import Enum
from typing import Optional

import ida_typeinf

from .slice import create_slice_tinfo
from .ptr import create_ptr_tinfo

class CompositeType(Enum):
    SLICE_TYPE = 1
    PTR_TYPE = 2
    CHAN_TYPE = 3
    CHAN_LEFT_CHAN_TYPE = 4
    CHAN_CHAN_LEFT_TYPE = 5
    MAP_TYPE = 6

    @property
    def type_prefix(self):
        match self:
            case CompositeType.SLICE_TYPE:
                return "_slice_"
            case CompositeType.PTR_TYPE:
                return "_ptr_"
            case CompositeType.CHAN_TYPE:
                return "chan_"
            case CompositeType.CHAN_CHAN_LEFT_TYPE:
                return "chan_chan_left__"
            case CompositeType.CHAN_LEFT_CHAN_TYPE:
                return "_chan_left_chan_"
            case CompositeType.MAP_TYPE:
                return "map_"

def units_from_name(type_of_composite: CompositeType, typename: str) -> list[str]:
    assert typename.startswith(type_of_composite.type_prefix)

    match type_of_composite:
        case (
            CompositeType.SLICE_TYPE |
            CompositeType.PTR_TYPE |
            CompositeType.CHAN_TYPE |
            CompositeType.CHAN_CHAN_LEFT_TYPE |
            CompositeType.CHAN_LEFT_CHAN_TYPE
        ):
            return [typename[len(type_of_composite.type_prefix):]]
        case _:
            raise ValueError("not implemented for map type")

def classify_as_composite_type(typename: str) -> Optional[CompositeType]:
    for composite_type in CompositeType:
        if typename.startswith(composite_type.type_prefix):
            return composite_type
    return None

def make_composite_type(
    type_of_composite: CompositeType,
    ingredient_types: list[str],
) -> ida_typeinf.tinfo_t:

    match type_of_composite:
        case CompositeType.SLICE_TYPE:
            return create_slice_tinfo(*ingredient_types)
        case CompositeType.PTR_TYPE:
            return create_ptr_tinfo(*ingredient_types)
        case _:
            raise ValueError(f"unhandled case for {type_of_composite.type_prefix}")

