"""Create a standalone data root containing only generated examples."""

import argparse
import json
from pathlib import Path
import shutil


SOURCE = Path(__file__).resolve().parents[1]
PROTECTED_PATH = "private/finance-review.md"
SECONDARY_PATH = "private/secondary-review.md"
PENDING_ROWS = (
    "| U-001 | Select demo sensor sampling interval | Candidate values are synthetic |",
    "| U-002 | Confirm demo batch threshold | Awaiting fixture decision |",
    "| U-003 | Set demo observation window | Awaiting fixture decision |",
)
PUBLIC_MARKER = "synthetic_public_sensor_note"
REFERENCE_MARKER = "synthetic_reference_note"
RESTRICTED_ROW_MARKER = "synthetic_restricted_ledger_note"
SECTION_MARKER = "synthetic_section_note"
L2_MARKER = "synthetic_authorized_document"
SECONDARY_MARKER = "synthetic_secondary_document"


def write_markdown(root, path, sensitivity, body):
    target = root / "brain" / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(
        f"---\nsensitivity: {sensitivity}\nversion: 1\nsource: synthetic-demo\n---\n\n{body}\n".encode()
    )


def create_demo(root):
    root.mkdir(parents=True, exist_ok=False)
    for rel in (
        "gateway/config/access_policy.json",
        "gateway/schemas/gateway_tools.schema.json",
        "gateway/schemas/proposal.schema.json",
    ):
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(SOURCE / rel, target)
    policy_file = root / "gateway/config/access_policy.json"
    policy = json.loads(policy_file.read_bytes())
    policy["read_projection"]["restricted_fact_ids"] = ["F-900"]
    policy_file.write_bytes((json.dumps(policy, ensure_ascii=False, indent=2) + "\n").encode())

    write_markdown(root, "AGENTS.md", "L0", "Generated demonstration collaboration policy.")
    write_markdown(
        root, "me.md", "L1",
        f"{PUBLIC_MARKER}\n\n"
        f"> {REFERENCE_MARKER}\n> See brain/{PROTECTED_PATH} for the generated case.\n\n"
        f"<!-- sensitivity: L2 -->\n{SECTION_MARKER}\n<!-- /sensitivity -->\n\n"
        "[metric:demo_interval] 5ms",
    )
    write_markdown(
        root, "facts.md", "L1",
        "| ID | Topic | Status |\n| --- | --- | --- |\n"
        f"| F-900 | {RESTRICTED_ROW_MARKER} | Generated case |\n"
        + "\n".join(PENDING_ROWS) + "\n\n[metric:demo_interval] 7ms",
    )
    write_markdown(root, PROTECTED_PATH, "L2", L2_MARKER)
    write_markdown(root, SECONDARY_PATH, "L2", SECONDARY_MARKER)
    return root


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True, type=Path, help="A new directory for generated data")
    args = parser.parse_args()
    created = create_demo(args.root.expanduser().resolve())
    print(f"Synthetic data root created: {created}")
