# Changing microcode hooks

Currently, this extension:
- replaces `r14` with `CurrentGoroutine()`
- replaces any mov `xmm15` with mov `0`.
- removes `if`-paths that leads to `runtime.gcWriteBarrier` being called.

All of this suits `x64` architecture. Future changes might include 
other architectures as well.

