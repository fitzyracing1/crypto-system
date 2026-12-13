import pytest

from conftest import send
from crypto_system import vm
from crypto_system.contracts import SOURCES, builtin_code
from crypto_system.crypto import address_to_int, contract_id


def run(src_or_code, gas=10_000, **kw):
    code = vm.assemble(src_or_code) if isinstance(src_or_code, str) else src_or_code
    return vm.execute(code, gas_limit=gas, **kw)


@pytest.mark.parametrize("name", sorted(SOURCES))
def test_builtins_assemble_and_disassemble(name):
    code = builtin_code(name)
    text = vm.disassemble(code)
    assert len(text.splitlines()) == len(code)
    assert vm.validate_code(code) == code


@pytest.mark.parametrize("code", [[["FOO"]], [["JUMP", 9]], [["PUSH"]], [["ADD", 1]], [], [["ARG", 99]]])
def test_validate_rejects_bad_code(code):
    with pytest.raises(vm.CodeError):
        vm.validate_code(code)


def test_arithmetic_wraps_mod_2_256():
    assert run("PUSH 0\nPUSH 1\nSUB\nRETURN").return_value == vm.MASK
    assert run("PUSH 6\nPUSH 7\nMUL\nPUSH 5\nMOD\nRETURN").return_value == 2


def test_division_by_zero_reverts_with_gas_used():
    with pytest.raises(vm.Revert) as e:
        run("PUSH 1\nPUSH 0\nDIV\nRETURN")
    assert e.value.gas_used == 1 + 1 + 3


def test_counter_and_factorial():
    r = run(builtin_code("counter"), args=[0], storage={0: 41})
    assert r.return_value == 42 and r.storage == {0: 42}
    assert run(builtin_code("factorial"), args=[20]).return_value == 2432902008176640000


def test_out_of_gas_consumes_entire_limit():
    with pytest.raises(vm.OutOfGas) as e:
        run(builtin_code("spin"), gas=777)
    assert e.value.gas_used == 777


def test_gas_is_metered_exactly():
    r = run("PUSH 2\nPUSH 3\nADD\nRETURN", gas=5)
    assert r.gas_used == 5 and r.return_value == 5
    with pytest.raises(vm.OutOfGas):
        run("PUSH 2\nPUSH 3\nADD\nRETURN", gas=4)


def test_stack_underflow_and_assert_revert():
    with pytest.raises(vm.Revert, match="underflow"):
        run("ADD")
    with pytest.raises(vm.Revert, match="assertion"):
        run("PUSH 0\nASSERT")


def test_store_zero_deletes_slot_and_pay_is_bounded():
    r = run("PUSH 5\nPUSH 0\nSTORE\nSTOP", storage={5: 9})
    assert r.storage == {}
    with pytest.raises(vm.Revert, match="exceeds"):
        run("PUSH 1\nPUSH 100\nPAY", balance=50)
    r = run("PUSH 1\nPUSH 30\nPAY\nBALANCE\nRETURN", balance=50)
    assert r.payouts == [(1, 30)] and r.return_value == 20


def test_execution_is_deterministic():
    a = run(builtin_code("factorial"), args=[15])
    b = run(builtin_code("factorial"), args=[15])
    assert (a.gas_used, a.return_value, a.storage, a.steps) == (b.gas_used, b.return_value, b.storage, b.steps)


def test_onchain_counter(node, alice, bob):
    dep = send(node, alice, "DEPLOY", {"code": builtin_code("counter")})
    cid = contract_id(alice.address, dep.nonce)
    calls = [send(node, k, "CALL", {"contract": cid, "args": [0]}) for k in (alice, bob, bob)]
    node.mine()
    assert node.receipt(dep.txid).contract == cid
    assert [node.receipt(c.txid).return_value for c in calls] == [1, 2, 3]
    assert node.contract_storage(cid) == {0: 3}


def test_onchain_escrow_release_and_refund(node, alice, bob, carol):
    dep = send(node, alice, "DEPLOY", {"code": builtin_code("escrow")})
    cid = contract_id(alice.address, dep.nonce)
    node.mine()
    send(node, alice, "CALL", {"contract": cid, "args": [0, address_to_int(carol.address)], "value": 400})
    node.mine()
    assert node.balance(cid) == 400
    bad = send(node, bob, "CALL", {"contract": cid, "args": [1]})
    node.mine()
    assert node.receipt(bad.txid).status == "reverted" and node.balance(cid) == 400
    send(node, alice, "CALL", {"contract": cid, "args": [1]})
    node.mine()
    assert node.balance(carol.address) == 400 and node.balance(cid) == 0
    send(node, alice, "CALL", {"contract": cid, "args": [0, address_to_int(carol.address)], "value": 50})
    node.mine()
    before = node.balance(alice.address)
    ref = send(node, alice, "CALL", {"contract": cid, "args": [2]})
    node.mine()
    assert node.balance(alice.address) == before + 50 - node.receipt(ref.txid).fee_paid


def test_onchain_voting_rejects_double_vote_and_bad_option(node, alice, bob):
    dep = send(node, alice, "DEPLOY", {"code": builtin_code("voting")})
    cid = contract_id(alice.address, dep.nonce)
    node.mine()
    send(node, alice, "CALL", {"contract": cid, "args": [0, 3]})
    dbl = send(node, alice, "CALL", {"contract": cid, "args": [0, 3]})
    bad = send(node, bob, "CALL", {"contract": cid, "args": [0, 9]})
    node.mine()
    assert node.receipt(dbl.txid).status == "reverted" and node.receipt(bad.txid).status == "reverted"
    assert node.contract_storage(cid)[3] == 1


def test_onchain_out_of_gas_reverts_cleanly(node, alice):
    dep = send(node, alice, "DEPLOY", {"code": builtin_code("spin")})
    cid = contract_id(alice.address, dep.nonce)
    node.mine()
    bal = node.balance(alice.address)
    root_contracts = dict(node.chain.tip_state.contracts)
    tx = send(node, alice, "CALL", {"contract": cid, "args": [], "value": 250}, gas_limit=900, fee=2)
    node.mine()
    r = node.receipt(tx.txid)
    assert r.status == "reverted" and "out of gas" in r.error
    assert r.gas_used == 900 and r.fee_paid == 1800
    assert node.balance(alice.address) == bal - 1800 and node.balance(cid) == 0
    assert node.chain.tip_state.contracts == root_contracts
    assert node.nonce(alice.address) == tx.nonce + 1
