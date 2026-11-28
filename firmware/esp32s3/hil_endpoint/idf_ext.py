from pathlib import Path
from runpy import run_path


def action_extensions(_base_actions, project_path):
    guard = run_path(str(Path(project_path).parents[1] / "x4-classic/deny_sdk_flash.py"))
    return guard["actions"](guard["app_build"])
