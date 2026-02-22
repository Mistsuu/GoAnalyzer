import ida_ida
import ida_idp
import ida_idaapi
import ida_hexrays

from GoAnalyzerCore.fix_iface import FixInterfaceRunner
from GoAnalyzerCore.utils.go import (
    find_go_version_string_in_binary,
    go_support_register_abi
)
from GoAnalyzerCore.go_types import require_types
from GoAnalyzerCore.hooks import GoAnalyzerHooks
from GoAnalyzerCore.code_hooks import (
    Xmm15Filter,
    R14Optimizer,
    GCFuncRemover
)

class GoAnalyzer(ida_idaapi.plugin_t):
    flags = ida_idaapi.PLUGIN_FIX
    wanted_name = "GoAnalyzer"
    
    @staticmethod
    def _is_arch_supported():
        # only 64 bit go has the abi we fix (and in Intel. Sorry ARM buddies)
        return ida_ida.inf_is_64bit() or ida_idp.ph_get_id() != ida_idp.PLFM_386

    def init(self) -> int:
        self.enabled = False
        self.initialized = False

        if not ida_hexrays.init_hexrays_plugin():
            return ida_idaapi.PLUGIN_SKIP

        if not self._is_arch_supported():
            return ida_idaapi.PLUGIN_SKIP

        supposed_version_string = find_go_version_string_in_binary()
        if supposed_version_string is None:
            return ida_idaapi.PLUGIN_SKIP

        # NOTE: add manual activation in the future?
        supposed_version_string = supposed_version_string.decode("ascii")
        if "unknown" in supposed_version_string.lower():
            print("Didn't detect go version, try manually in the plugins menu")
            return ida_idaapi.PLUGIN_KEEP

        if not go_support_register_abi(supposed_version_string):
            return ida_idaapi.PLUGIN_SKIP

        print(f"Detected {supposed_version_string}")
        self.run(None)
        return ida_idaapi.PLUGIN_KEEP

    def enable(self) -> None:
        self.hooks.hook()
        for microcode_filter in self.microcode_filters:
            ida_hexrays.install_microcode_filter(microcode_filter, True)
        for microcode_optimizer in self.microcode_optimizers:
            microcode_optimizer.install()

        self.enabled = True
        print("GoAnalyzer Enabled")

    def disable(self) -> None:
        self.hooks.unhook()
        for microcode_filter in self.microcode_filters:
            ida_hexrays.install_microcode_filter(microcode_filter, False)
        for microcode_optimizer in self.microcode_optimizers:
            microcode_optimizer.remove()
        
        self.enabled = False
        print("GoAnalyzer Disabled")

    def run(self, _) -> int:
        """Install all the hooks we need and do our initialization"""
        if not self.initialized:
            require_types([
                "string",
                "runtime_g",
                "runtime_g_nozeroes"
            ])
            
            self.microcode_filters    = [ Xmm15Filter() ]
            self.microcode_optimizers = [ R14Optimizer(), GCFuncRemover() ]
            self.hooks                = GoAnalyzerHooks()

            FixInterfaceRunner().start()

            self.initialized = True
            print("GoAnalyzer Initialized")

        if not self.enabled:
            self.enable()
        else:
            self.disable()

        return 0

    def term(self) -> None:
        pass


def PLUGIN_ENTRY() -> GoAnalyzer:
    return GoAnalyzer()

