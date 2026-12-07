import json

def load_dependency_report(report_file):

    with open(
        report_file,
        "r",
        encoding="utf-8"
    ) as f:

        return json.load(f)