from pathlib import Path
from runpy import run_path


def action_extensions(_base_actions, project_path):
    guard = run_path(str(Path(project_path).parent / "deny_sdk_flash.py"))
    return guard["actions"](lambda _args: True)
