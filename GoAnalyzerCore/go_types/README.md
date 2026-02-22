# Usage

This directory should be used to write code to manually 
generate internal Golang structures if they have not 
been provided by IDA. 

To create a new type, create `"types/{typename}.py"` and
place your definition into the `create()` function.
Examples can be found at the created files.

Current structures generated:
- `runtime_g`
- `string`

# Note

In `unique_go_calls.py`, `RTYPE` and `MAP_TYPE` must be 
defined to use the functions. Future additions might include 
those definitions, but it is likely to have low priority.

