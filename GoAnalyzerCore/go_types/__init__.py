import os
import sys
import importlib
import importlib.util

from GoAnalyzerCore.utils.types import (
    create_struct,
    type_exists, 
)
from GoAnalyzerCore.utils.reconstruct_types import (
    classify_as_reconstructed_type,
    reconstruct_tinfo
)
from .composites import (
    classify_as_composite_type,
    make_composite_type,
    units_from_name
)

"""
Auto load structure creators from a directory.
"""
__type_creators = {}

def import_from_path(module_name, file_path):
    if module_name in sys.modules:
        return None

    spec = importlib.util.spec_from_file_location(module_name, file_path)
    if spec is None or spec.loader is None:
        return None

    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module

    spec.loader.exec_module(module)
    return module

def load_type_creators():
    types_dir = os.path.join(os.path.dirname(__file__), "types")
    if not os.path.exists(types_dir):
        return
     
    for _, _, filenames in os.walk(types_dir, followlinks=False):
        for filename in filenames:
            if not filename.endswith('.py'):
                continue
            typename = filename[:-len('.py')]

            module_name = f'__GoTypesModule__{typename}'
            type_module = import_from_path(module_name, os.path.join(types_dir, filename))
            if type_module is None:
                continue

            if not hasattr(type_module, "create"):
                return

            create_fn = type_module.create
            if not callable(create_fn):
                return

            __type_creators[typename] = create_fn

if not __type_creators:
    load_type_creators()

def require_type(name: str) -> None:
    """
    Create type if not existed. 
    Handle special structures whose name ends with:
    - `_nozeroes`: Structure with no zeroes elements (yup, even in the children structs)
    - `_nogaps`: Structure with no gaps

    Args:
        name (str): Structure name.
    """
    if type_exists(name):
        return
    
    if (type_of_reconstruction := classify_as_reconstructed_type(name)) is not None:
        base_typename = name[:-len(type_of_reconstruction.type_suffix)]
        require_type(base_typename)
        reconstruct_tinfo(base_typename, type_of_reconstruction)
        return
    
    if (type_of_composite := classify_as_composite_type(name)) is not None:
        unit_typenames = units_from_name(type_of_composite, name)
        composite_tinfo = make_composite_type(type_of_composite, unit_typenames)
        composite_tinfo.set_named_type(None, name) # type: ignore
        return

    assert name in __type_creators, \
        ValueError(f"type \"{name}\" does not exist and "
                    "there is no function to create it")
   
    __type_creators[name](create_struct(name))

def require_types(names: list[str]) -> None:
    for name in names:
        require_type(name)

def auto_make_type(name: str) -> bool:
    try:
        require_type(name)
    except ValueError:
        return False
    return True

