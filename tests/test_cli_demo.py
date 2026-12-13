import json
import subprocess
import sys
from pathlib import Path

import pytest

from crypto_system.cli import main
from crypto_system.demo import run_demo

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture()
def home(tmp_path, capsys):
    d = str(tmp_path / "home")
    assert main(["--data", d, "init", "--difficulty", "4"]) == 0
    assert main(["--data", d, "keygen", "bob"]) == 0
    capsys.readouterr()
    return d


def out(capsys):
    return capsys.readouterr().out


def test_init_status_and_double_init(home, capsys):
    assert main(["--data", home, "status"]) == 0
    s = out(capsys)
    assert "height        0" in s and "difficulty    4" in s
    assert main(["--data", home, "init"]) == 1
    assert main(["--data", home, "keygen", "bob"]) == 1


def test_transfer_and_balance(home, capsys):
    assert main(["--data", home, "transfer", "bob", "250"]) == 0
    assert "status=ok" in out(capsys)
    main(["--data", home, "balance", "bob"])
    assert "balance=250 nonce=0" in out(capsys)
    assert main(["--data", home, "transfer", "bob", "10", "--no-mine"]) == 0
    assert "queued" in out(capsys)
    assert main(["--data", home, "mine"]) == 0
    main(["--data", home, "balance", "bob"])
    assert "balance=260" in out(capsys)


def test_set_get_list_del(home, capsys):
    assert main(["--data", home, "set", "motd", "hi there"]) == 0
    main(["--data", home, "get", "motd"])
    assert out(capsys).strip().endswith("hi there")
    main(["--data", home, "list"])
    assert "motd = 'hi there'" in out(capsys)
    main(["--data", home, "transfer", "bob", "5000"])
    assert main(["--data", home, "del", "motd", "--key", "bob"]) == 2  # reverted: not the owner
    assert main(["--data", home, "del", "motd"]) == 0
    assert main(["--data", home, "get", "motd"]) == 1


def test_proof_and_verify_proof(home, tmp_path, capsys):
    main(["--data", home, "set", "proven", "yes"])
    pf = str(tmp_path / "p.json")
    assert main(["--data", home, "proof", "proven", "--out", pf]) == 0
    out(capsys)
    assert main(["--data", home, "verify-proof", pf]) == 0
    s = out(capsys)
    assert "VALID" in s and "confirmations" in s
    p = json.loads(Path(pf).read_text())
    p["value"] = "no"
    Path(pf).write_text(json.dumps(p))
    assert main(["--data", home, "verify-proof", pf]) == 1
    assert "INVALID" in out(capsys)


def test_deploy_and_call_counter(home, capsys):
    assert main(["--data", home, "deploy", "counter"]) == 0
    cid = [ln.split()[-1] for ln in out(capsys).splitlines() if ln.startswith("contract id")][0]
    for expected in (1, 2):
        assert main(["--data", home, "call", cid, "0"]) == 0
        assert f"return={expected}" in out(capsys)
    assert main(["--data", home, "deploy", "spin"]) == 0
    spin = [ln.split()[-1] for ln in out(capsys).splitlines() if ln.startswith("contract id")][0]
    assert main(["--data", home, "call", spin, "0", "--gas", "500"]) == 2
    assert "out of gas" in out(capsys)


def test_chain_verify_snapshot_restore(home, tmp_path, capsys):
    main(["--data", home, "mine", "--blocks", "3"])
    assert main(["--data", home, "chain"]) == 0
    assert main(["--data", home, "verify"]) == 0
    assert "chain valid: 4 blocks" in out(capsys)
    snap = str(tmp_path / "s.cryptosys")
    assert main(["--data", home, "snapshot", snap]) == 0
    assert main(["--data", home, "restore", snap, "--into", str(tmp_path / "copy")]) == 0
    assert main(["--data", str(tmp_path / "copy"), "status"]) == 0
    b = json.loads(Path(snap).read_text())
    b["blocks"][1]["header"]["miner"] = "cs1" + "00" * 20
    Path(snap).write_text(json.dumps(b))
    assert main(["--data", home, "restore", snap, "--verify-only"]) == 1
    assert "INVALID" in out(capsys)


def test_demo_passes_every_check(tmp_path):
    lines = []
    res = run_demo(tmp_path / "demo", difficulty=6, out=lines.append)
    assert res.ok, res.failures
    assert res.total >= 40
    assert lines[-1].strip() == f"demo: {res.total}/{res.total} checks passed"


def test_module_entrypoint_runs():
    r = subprocess.run([sys.executable, "-m", "crypto_system", "--help"], cwd=ROOT, capture_output=True, text=True)
    assert r.returncode == 0 and "verify-proof" in r.stdout
