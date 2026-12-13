"""Gas-metered deterministic stack VM for on-chain contracts.

A contract is a list of [OPCODE] / [OPCODE, int] instructions. Words are
unsigned 256-bit integers (arithmetic wraps). There is no I/O, clock,
randomness or floating point: the only inputs are the call arguments, caller,
call value, contract balance and contract storage, so every node computes the
same result. Every instruction costs gas; running out of gas aborts the call.

Stack convention for binary ops: b = pop(), a = pop(), push(a OP b).
STORE pops value then key. PAY pops amount then payee (address as integer).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Sequence

WORD = 1 << 256
MASK = WORD - 1
MAX_CODE = 512
MAX_STACK = 256
MAX_ARGS = 16
MAX_STORAGE_SLOTS = 256
ADDRESS_LIMIT = 1 << 160

# opcode: (gas cost, takes an immediate argument)
OPCODES: dict[str, tuple[int, bool]] = {
    "STOP": (1, False), "PUSH": (1, True), "POP": (1, False), "DUP": (1, False),
    "SWAP": (1, False), "OVER": (1, False),
    "ADD": (2, False), "SUB": (2, False), "MUL": (3, False), "DIV": (3, False), "MOD": (3, False),
    "EQ": (2, False), "LT": (2, False), "GT": (2, False), "NOT": (2, False),
    "AND": (2, False), "OR": (2, False),
    "JUMP": (2, True), "JZ": (3, True), "JNZ": (3, True),
    "ARG": (2, True), "NARGS": (1, False), "CALLER": (2, False), "VALUE": (2, False),
    "BALANCE": (2, False), "LOAD": (10, False), "STORE": (25, False), "PAY": (30, False),
    "ASSERT": (2, False), "RETURN": (1, False), "REVERT": (1, False),
}
JUMPS = frozenset({"JUMP", "JZ", "JNZ"})
_BINOPS = frozenset({"ADD", "SUB", "MUL", "DIV", "MOD", "EQ", "LT", "GT", "AND", "OR"})


class VMError(Exception):
    gas_used = 0


class CodeError(VMError):
    """Contract code is malformed."""


class OutOfGas(VMError):
    """Execution exceeded its gas limit."""


class Revert(VMError):
    """Execution reverted (assertion, REVERT, stack fault, bad PAY, /0)."""


def _is_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def validate_code(code: Any) -> list[list]:
    if not isinstance(code, list) or not code:
        raise CodeError("code must be a non-empty list of instructions")
    if len(code) > MAX_CODE:
        raise CodeError(f"code too long ({len(code)} > {MAX_CODE} instructions)")
    out = []
    for i, ins in enumerate(code):
        if not isinstance(ins, (list, tuple)) or not ins or not isinstance(ins[0], str):
            raise CodeError(f"instruction {i} is malformed")
        op = ins[0]
        if op not in OPCODES:
            raise CodeError(f"unknown opcode {op!r} at {i}")
        if OPCODES[op][1]:
            if len(ins) != 2 or not _is_int(ins[1]) or not 0 <= ins[1] < WORD:
                raise CodeError(f"{op} at {i} needs one integer argument in [0, 2^256)")
            if op in JUMPS and ins[1] >= len(code):
                raise CodeError(f"jump target {ins[1]} at {i} out of range")
            if op == "ARG" and ins[1] >= MAX_ARGS:
                raise CodeError(f"ARG index {ins[1]} at {i} out of range")
        elif len(ins) != 1:
            raise CodeError(f"{op} at {i} takes no argument")
        out.append(list(ins))
    return out


def assemble(source: str) -> list[list]:
    """Two-pass assembler: 'label:' definitions, 'OP [int|label]', ';' or '#' comments."""
    labels: dict[str, int] = {}
    pending: list[tuple[int, str, str | None]] = []
    for lineno, raw in enumerate(source.splitlines(), 1):
        line = raw.split(";", 1)[0].split("#", 1)[0].strip()
        while ":" in line:
            label, _, rest = line.partition(":")
            label = label.strip()
            if not label.isidentifier():
                raise CodeError(f"line {lineno}: bad label {label!r}")
            if label in labels:
                raise CodeError(f"line {lineno}: duplicate label {label!r}")
            labels[label] = len(pending)
            line = rest.strip()
        if not line:
            continue
        parts = line.split()
        op = parts[0].upper()
        if op not in OPCODES:
            raise CodeError(f"line {lineno}: unknown opcode {parts[0]!r}")
        if len(parts) > 2:
            raise CodeError(f"line {lineno}: too many operands")
        pending.append((lineno, op, parts[1] if len(parts) == 2 else None))
    code: list[list] = []
    for lineno, op, arg in pending:
        takes = OPCODES[op][1]
        if takes and arg is None:
            raise CodeError(f"line {lineno}: {op} needs an argument")
        if not takes and arg is not None:
            raise CodeError(f"line {lineno}: {op} takes no argument")
        if arg is None:
            code.append([op])
        elif arg in labels:
            code.append([op, labels[arg]])
        else:
            try:
                code.append([op, int(arg, 0)])
            except ValueError:
                raise CodeError(f"line {lineno}: bad argument {arg!r}") from None
    return validate_code(code)


def disassemble(code: Sequence[Sequence]) -> str:
    lines = []
    for i, ins in enumerate(code):
        lines.append(f"{i:04d}  {ins[0]}" + (f" {ins[1]}" if len(ins) > 1 else ""))
    return "\n".join(lines)


@dataclass
class ExecResult:
    gas_used: int
    return_value: int | None
    storage: dict[int, int]
    payouts: list[tuple[int, int]] = field(default_factory=list)
    steps: int = 0


def _binop(op: str, a: int, b: int) -> int:
    if op == "ADD":
        return a + b
    if op == "SUB":
        return a - b
    if op == "MUL":
        return a * b
    if op in ("DIV", "MOD"):
        if b == 0:
            raise Revert("division by zero")
        return a // b if op == "DIV" else a % b
    if op == "EQ":
        return int(a == b)
    if op == "LT":
        return int(a < b)
    if op == "GT":
        return int(a > b)
    if op == "AND":
        return a & b
    return a | b


def execute(code: Sequence[Sequence], *, args: Sequence[int] = (), storage: dict[int, int] | None = None,
            caller: int = 0, value: int = 0, balance: int = 0, gas_limit: int = 0) -> ExecResult:
    """Run validated code. Raises OutOfGas (gas_used == gas_limit) or Revert (gas_used set)."""
    store = dict(storage or {})
    argv = list(args)
    stack: list[int] = []
    payouts: list[tuple[int, int]] = []
    available = balance
    pc = gas = steps = 0
    n = len(code)

    def pop() -> int:
        if not stack:
            raise Revert(f"stack underflow at pc={pc - 1}")
        return stack.pop()

    def push(v: int) -> None:
        if len(stack) >= MAX_STACK:
            raise Revert(f"stack overflow at pc={pc - 1}")
        stack.append(v & MASK)

    def done(ret: int | None) -> ExecResult:
        return ExecResult(gas, ret, store, payouts, steps)

    try:
        while True:
            if pc >= n:
                return done(None)
            ins = code[pc]
            op = ins[0]
            cost = OPCODES[op][0]
            if gas + cost > gas_limit:
                raise OutOfGas(f"out of gas at pc={pc} ({op}) after {steps} steps")
            gas += cost
            steps += 1
            pc += 1
            if op == "PUSH":
                push(ins[1])
            elif op == "STOP":
                return done(None)
            elif op == "POP":
                pop()
            elif op == "DUP":
                v = pop()
                push(v)
                push(v)
            elif op == "SWAP":
                b = pop()
                a = pop()
                push(b)
                push(a)
            elif op == "OVER":
                b = pop()
                a = pop()
                push(a)
                push(b)
                push(a)
            elif op in _BINOPS:
                b = pop()
                a = pop()
                push(_binop(op, a, b))
            elif op == "NOT":
                push(0 if pop() else 1)
            elif op == "JUMP":
                pc = ins[1]
            elif op == "JZ":
                if pop() == 0:
                    pc = ins[1]
            elif op == "JNZ":
                if pop() != 0:
                    pc = ins[1]
            elif op == "ARG":
                push(argv[ins[1]] if ins[1] < len(argv) else 0)
            elif op == "NARGS":
                push(len(argv))
            elif op == "CALLER":
                push(caller)
            elif op == "VALUE":
                push(value)
            elif op == "BALANCE":
                push(available)
            elif op == "LOAD":
                push(store.get(pop(), 0))
            elif op == "STORE":
                v = pop()
                k = pop()
                if v == 0:
                    store.pop(k, None)
                else:
                    if k not in store and len(store) >= MAX_STORAGE_SLOTS:
                        raise Revert("storage slot limit reached")
                    store[k] = v
            elif op == "PAY":
                amount = pop()
                to = pop()
                if to == 0 or to >= ADDRESS_LIMIT:
                    raise Revert("PAY to invalid address")
                if amount > available:
                    raise Revert("PAY exceeds contract balance")
                available -= amount
                if amount:
                    payouts.append((to, amount))
            elif op == "ASSERT":
                if pop() == 0:
                    raise Revert(f"assertion failed at pc={pc - 1}")
            elif op == "RETURN":
                return done(pop())
            elif op == "REVERT":
                raise Revert(f"REVERT at pc={pc - 1}")
            else:  # pragma: no cover - validate_code prevents this
                raise Revert(f"unhandled opcode {op}")
    except OutOfGas as e:
        e.gas_used = gas_limit
        raise
    except Revert as e:
        e.gas_used = gas
        raise
