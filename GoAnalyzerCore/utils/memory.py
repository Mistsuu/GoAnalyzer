from typing import Literal

import ida_bytes

def mem2int(data_addr: int, data_size: int, endian: Literal["big"] | Literal["little"] = "little"):
    data = ida_bytes.get_bytes(data_addr, data_size)
    assert data is not None
    return int.from_bytes(data, endian)

