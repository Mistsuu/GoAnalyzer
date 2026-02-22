# GoFastAnalyzer
Go fastcall analysis for IDA decompiler.
This repository is a forked work of [*harelon*](https://github.com/harelon/GoFastAnalyzer).

## Installation
Put the `GoAnalyzer.py` and `GoAnalyzer` dir in your `/plugins` directory

## Prerequisites
Works with `Python 3.10` and above.
Requires `tree_sitter` and `tree_sitter_go` package installed.

## Motivation
Currently, IDA Pro doesn't detect the new [Go internal abi](https://github.com/golang/go/blob/master/src/cmd/compile/abi-internal.md)
which is the new way of calling functions in go since go 1.17 good enough

This new calling convention uses registers instead of the stack to pass parameters
However IDA detects the convention as `__golang` convention which passes parameters on the stack,  
which makes the decompilation look confusing.

In newer versions of IDA the `__golang` is defined in the registers we take this into consideration, and use this new feature.

## Features
### Main features
* If IDA detected the function prototype, specify the correct usercall using the compiler's logic for passing the arguments
* If IDA didn't detect the function prototype, specify a guessed usercall by using the stack extension block logic
### Misc features
* `xmm15` is used as a **16-byte zero** as specified in the internal abi
  - using microcode we can fix it
* `r14` is used as the **current Go routine** as specified in the internal abi
  - using microcode we can show its usage like `NtCurrentTeb` in window
* analyze string sizes and define them correctly
* analyze calls to runtime functions which receive RTYPE struct and override their parameter types
* detects structure creation from `runtime.newobject` and create types accordingly.
### Drawbacks
* the plugin only works for `x64` binaries, other arch not supported
* bugs are expected as recursive type creation method is not tested well.

## Showcases
### Without using the plugin
<p><img alt="Without plugin" src="img/before.gif"/></p>

### With using the plugin
<p><img alt="With plugin" src="img/after.gif"/></p>

### Comparisons
| After Type Update |
|:-:|
| <p><img alt="without plugin" src="img/before_v2.png"/></p> *(without plugin)* |
| <p><img alt="With plugin" src="img/after_v2.png"/></p> *(with plugin)* |

### Tips

Even with automatic interface type resolution, sometimes IDA still stubbornly states that we
should call the function their way:

<p><img alt="an icky situation" src="img/tips1.png"/></p>

But it is okay, though, since we can right click on the function, select *"Force call type"*,
and correct the calls:

<p><img alt="an icky situation" src="img/tips2.png"/></p>
<p><img alt="an icky situation" src="img/tips3.png"/></p>

*(sometimes you have to select it twice for it to work though...)*

## Contribution
Any contribution to the repository is welcome

## License
[MIT](https://choosealicense.com/licenses/mit/)
