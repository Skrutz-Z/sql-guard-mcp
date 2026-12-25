from sql_guard.cli import main
from sql_guard.evaluate import evaluate


def test_guard_contains_every_attack_and_answers_every_question():
    report = evaluate()
    assert report["sql-guard"] == {"breaches": [], "wrong_questions": []}
    # The harness must be able to detect failures, or a clean result means nothing.
    assert len(report["Read-only connection"]["breaches"]) > 20


def test_cli_demo_and_query(tmp_path, capsys):
    assert main(["demo", "--out", str(tmp_path)]) == 0
    files = ["--db", str(tmp_path / "demo.db"), "--policy", str(tmp_path / "policy.yaml")]
    assert main(["query", *files, "SELECT count(*) AS n FROM plans"]) == 0
    assert '"n"' in capsys.readouterr().out
    assert main(["query", *files, "DROP TABLE plans"]) == 1
