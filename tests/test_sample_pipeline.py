from soc_ai.cli import main


def test_sample_report_passes_its_own_qa(tmp_path):
    run_dir = str(tmp_path / "run")
    assert main(["pipeline-local", "--input", "sample_data/events.jsonl", "--run-dir", run_dir]) == 0
    assert main(["qa-run", "--run-dir", run_dir]) == 0
