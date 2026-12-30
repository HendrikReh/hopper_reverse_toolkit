.text
.p2align 2
.globl _probe
_probe:
    add x0, x0, #1
    b _sink
