import json
import ida_netnode

class IDAPersistentStore(object):
    NETNODE_NAME = "GoAnalyzerNode"
    STORE_INITED = False
    
    @classmethod
    def init(cls) -> None:
        if cls.STORE_INITED:
            return
        
        cls.netnode = ida_netnode.netnode()
        cls.netnode.create(cls.NETNODE_NAME)
        cls.netnode_index = cls.netnode.index()
        assert cls.netnode_index != ida_netnode.BADNODE, ValueError(f"{cls.__name__}: netnode query failed")

        cls.STORE_INITED = True
   
    @classmethod 
    def load(cls, tag_name):
        if not cls.STORE_INITED:
            cls.init()

        blob = cls.netnode.getblob(cls.netnode_index, tag_name)
        if not blob:
            return None
        
        try:
            decoded_val = json.loads(blob.decode("ascii"))
        except json.JSONDecodeError:
            raise ValueError(f"{cls.__name__}: Decoded JSON data error")

        return decoded_val

    @classmethod
    def store(cls, tag_name, data):
        if not cls.STORE_INITED:
            cls.init()
        
        encoded_val = json.dumps(data).encode("ascii")
        if not cls.netnode.setblob(encoded_val, cls.netnode_index, tag_name):
            raise ValueError(f"{cls.__name__}: netnode store failed, len(json.dumps(data)) = {len(encoded_val)}")

