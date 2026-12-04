"""检查产品发布候选的验收记录，不执行或代替实机验收。"""

import argparse
from datetime import datetime
import json
from pathlib import Path
import re
import sys
from urllib.parse import urlsplit


REQUIREMENTS = Path(__file__).resolve().parents[1] / "docs" / "acceptance.json"
STATUS = {"pass", "fail", "blocked", "pending"}
COMMIT = re.compile(r"[0-9a-f]{40}")
SHA256 = re.compile(r"[0-9a-f]{64}")
MESH_ARTIFACTS = {"server", "windows_installer", "linux_package"}


def read_json(path):
    """读入 JSON，拒绝重复键与默认解析器允许的非标准数值。"""
    def reject_duplicates(pairs):
        values = {}
        for key, value in pairs:
            if key in values:
                raise ValueError(f"JSON 键重复: {key}")
            values[key] = value
        return values

    def reject_constant(value):
        raise ValueError(f"无效 JSON 数值: {value}")

    return json.loads(Path(path).read_text(encoding="utf-8"),
                      object_pairs_hook=reject_duplicates, parse_constant=reject_constant)


def nonempty(value):
    """检查必填文本，不接受纯空白。"""
    return isinstance(value, str) and bool(value.strip())


def load_requirements(path):
    """返回固定要求清单，并在配置错误时停止。"""
    doc = read_json(path)
    if not isinstance(doc, dict) or doc.get("schema") != 1:
        raise ValueError("验收矩阵 schema 必须为 1")
    required = doc.get("required")
    if not isinstance(required, list) or not required:
        raise ValueError("验收矩阵不能为空")
    result = {}
    for item in required:
        if not isinstance(item, dict):
            raise ValueError("验收要求必须是对象")
        gate, env, criterion = (item.get(k) for k in ("id", "environment", "criterion"))
        if not all(nonempty(x) for x in (gate, env, criterion)) or gate in result:
            raise ValueError(f"矩阵条目无效或重复: {gate}")
        result[gate] = env
    return result


def verify_evidence(item, gate, environment, revision):
    """检查成功记录的版本、环境和证据引用。"""
    if item.get("revision") != revision or item.get("environment") != environment:
        raise ValueError(f"{gate}: 提交或测试环境与要求不一致")
    if not nonempty(item.get("notes")):
        raise ValueError(f"{gate}: 需要记录实际测试结果")
    stamp = item.get("tested_at")
    if not isinstance(stamp, str) or not stamp.endswith("Z"):
        raise ValueError(f"{gate}: tested_at 必须是 UTC 时间")
    try:
        datetime.fromisoformat(stamp[:-1] + "+00:00")
    except ValueError as exc:
        raise ValueError(f"{gate}: tested_at 无效") from exc
    source_value = item.get("evidence")
    if not nonempty(source_value):
        raise ValueError(f"{gate}: 缺少证据链接")
    source = urlsplit(source_value)
    if (source.scheme != "https" or not source.hostname or not source.path
            or source.username is not None or source.password is not None or source.query):
        raise ValueError(f"{gate}: 证据须为不含凭据或查询参数的 HTTPS 链接")


def verify_mesh_artifacts(candidate, tested, gate):
    """私有组网的每条证据必须绑定同一份候选产物清单。"""
    if (not isinstance(candidate, dict) or candidate.keys() != MESH_ARTIFACTS
            or any(not isinstance(value, str) or not SHA256.fullmatch(value)
                   for value in candidate.values())):
        raise ValueError(f"{gate}: 候选组网产物需要完整 SHA-256 清单")
    if tested != candidate:
        raise ValueError(f"{gate}: 验收产物 SHA-256 与候选不一致")


def evaluate(doc, requirements, revision):
    """校验记录，返回仍未通过的验收 ID 及状态。"""
    if not COMMIT.fullmatch(revision):
        raise ValueError("候选提交必须是完整的 40 位 Git SHA")
    if not isinstance(doc, dict) or doc.get("schema") != 1 or doc.get("revision") != revision:
        raise ValueError("记录 schema 或候选提交不匹配")
    items = doc.get("results")
    if not isinstance(items, list):
        raise ValueError("results 必须是列表")
    outcomes = dict.fromkeys(requirements, "pending")
    seen = set()
    for item in items:
        if not isinstance(item, dict):
            raise ValueError("验收记录必须是对象")
        gate, status = item.get("id"), item.get("status")
        if not isinstance(gate, str) or gate not in requirements or gate in seen:
            raise ValueError(f"未知或重复验收项: {gate}")
        if not isinstance(status, str) or status not in STATUS:
            raise ValueError(f"{gate}: 结果状态无效")
        seen.add(gate)
        if status == "pass":
            verify_evidence(item, gate, requirements[gate], revision)
            if gate.startswith("MESH_"):
                verify_mesh_artifacts(doc.get("artifacts"), item.get("artifacts"), gate)
        outcomes[gate] = status
    return {gate: status for gate, status in outcomes.items() if status != "pass"}


def main(argv=None):
    """命令行入口。0：通过；1：证据未齐；2：输入无效。"""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--requirements", type=Path, default=REQUIREMENTS)
    parser.add_argument("--evidence", type=Path)
    parser.add_argument("--revision")
    args = parser.parse_args(argv)
    if args.evidence is None or args.revision is None:
        parser.error("--evidence 与 --revision 均为必填")
    try:
        missing = evaluate(read_json(args.evidence), load_requirements(args.requirements), args.revision)
    except (OSError, ValueError) as exc:
        print(f"验收记录无效：{exc}", file=sys.stderr)
        return 2
    if missing:
        for gate, status in missing.items():
            print(f"{gate}: {status}")
        return 1
    print("记录齐全；必须人工核对证据，再决定发布。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
