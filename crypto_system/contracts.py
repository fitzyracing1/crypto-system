"""Built-in example contracts, written in the VM's assembly language.

Method selector is always ARG 0.
"""
from __future__ import annotations

from .vm import assemble

COUNTER = """
; counter: method 0 = increment (returns new value), method 1 = get
    ARG 0
    JNZ get
    PUSH 0
    PUSH 0
    LOAD
    PUSH 1
    ADD
    STORE
get:
    PUSH 0
    LOAD
    RETURN
"""

FACTORIAL = """
; factorial: ARG 0 = n, returns n! (mod 2^256) and stores it in slot 0
    PUSH 1          ; acc
    ARG 0           ; acc n
loop:
    DUP
    JZ done
    SWAP            ; n acc
    OVER            ; n acc n
    MUL             ; n acc*n
    SWAP            ; acc' n
    PUSH 1
    SUB             ; acc' n-1
    JUMP loop
done:
    POP             ; acc
    DUP
    PUSH 0
    SWAP
    STORE           ; slot0 = acc
    RETURN
"""

ESCROW = """
; escrow: 0 = fund(beneficiary) with call value, 1 = release (depositor only),
;         2 = refund (depositor only), 3 = amount held
; slots: 0 depositor, 1 beneficiary, 2 amount
    ARG 0
    JZ fund
    ARG 0
    PUSH 1
    EQ
    JNZ release
    ARG 0
    PUSH 2
    EQ
    JNZ refund
    PUSH 2
    LOAD
    RETURN
fund:
    PUSH 2
    LOAD
    NOT
    ASSERT          ; not already funded
    VALUE
    ASSERT          ; must send value
    ARG 1
    ASSERT          ; beneficiary required
    PUSH 0
    CALLER
    STORE
    PUSH 1
    ARG 1
    STORE
    PUSH 2
    VALUE
    STORE
    VALUE
    RETURN
release:
    PUSH 0
    LOAD
    CALLER
    EQ
    ASSERT          ; only depositor
    PUSH 2
    LOAD
    DUP
    ASSERT          ; funded
    PUSH 1
    LOAD
    PUSH 2
    LOAD
    PAY             ; beneficiary <- amount
    PUSH 2
    PUSH 0
    STORE
    RETURN
refund:
    PUSH 0
    LOAD
    CALLER
    EQ
    ASSERT
    PUSH 2
    LOAD
    DUP
    ASSERT
    PUSH 0
    LOAD
    PUSH 2
    LOAD
    PAY             ; depositor <- amount
    PUSH 2
    PUSH 0
    STORE
    RETURN
"""

VOTING = """
; voting: method 0 = vote(option 1..3), one vote per caller; method 1 = tally(option)
    ARG 0
    JNZ tally
    CALLER
    LOAD
    NOT
    ASSERT          ; caller has not voted
    ARG 1
    PUSH 1
    LT
    NOT
    ASSERT          ; option >= 1
    ARG 1
    PUSH 4
    LT
    ASSERT          ; option <= 3
    CALLER
    PUSH 1
    STORE           ; mark voted
    ARG 1
    ARG 1
    LOAD
    PUSH 1
    ADD
    STORE
    ARG 1
    LOAD
    RETURN
tally:
    ARG 1
    LOAD
    RETURN
"""

SPIN = """
; spin: loops forever; every call runs out of gas and reverts
top:
    PUSH 1
    POP
    JUMP top
"""

SOURCES = {"counter": COUNTER, "factorial": FACTORIAL, "escrow": ESCROW, "voting": VOTING, "spin": SPIN}


def builtin_code(name: str) -> list[list]:
    try:
        return assemble(SOURCES[name])
    except KeyError:
        raise KeyError(f"unknown built-in contract {name!r} (have: {', '.join(sorted(SOURCES))})") from None
